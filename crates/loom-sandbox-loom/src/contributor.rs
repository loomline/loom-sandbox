//! Composable `loom-harness` contributor implementations for per-session
//! sandbox isolation.
//!
//! Implements both [`loom_runtime::SessionContributor`] (for tool-agnostic
//! hosts) and [`loom_embed::ExecutionContributor`] (for hosts decorating
//! `BaseToolsConfig` and `TaskBackend`), plus [`SandboxContributor::attach_into`]
//! so thin CLI wrappers such as `loom-coding-agent` reuse the exact same logic
//! without pulling `loom-coding-agent` into `loom-sandbox-loom`.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use loom_core::{ErrorKind, LoomError, UserInputBroker};
use loom_embed::{ExecutionAttachContext, ExecutionBackends, ExecutionContributor};
use loom_runtime::{
    AsyncShutdownHook, SessionAttachContext, SessionContribution, SessionContributor, UserInputSlot,
};
use loom_sandbox_core::{SandboxDriver, SandboxError, SandboxPolicy};
use loom_tasks::TaskBackend;
use loom_tools::BaseToolsConfig;

use crate::approval::SandboxApprovalRecorder;
use crate::session::SandboxSession;

/// Async factory creating or selecting a [`SandboxDriver`] for one attached
/// session (root or child/subagent).
#[async_trait]
pub trait SandboxDriverFactory: Send + Sync {
    async fn create(
        &self,
        ctx: &SessionAttachContext<'_>,
    ) -> Result<Arc<dyn SandboxDriver>, SandboxError>;
}

struct StaticDriverFactory(Arc<dyn SandboxDriver>);

#[async_trait]
impl SandboxDriverFactory for StaticDriverFactory {
    async fn create(
        &self,
        _ctx: &SessionAttachContext<'_>,
    ) -> Result<Arc<dyn SandboxDriver>, SandboxError> {
        Ok(Arc::clone(&self.0))
    }
}

/// [`UserInputBroker`] backed by a runtime [`UserInputSlot`]. Fails closed
/// whenever no interactive broker is installed in the slot.
#[derive(Clone)]
pub struct SlotUserInputBroker {
    slot: UserInputSlot,
}

impl SlotUserInputBroker {
    pub fn new(slot: UserInputSlot) -> Self {
        Self { slot }
    }

    fn broker(&self) -> Option<Arc<dyn UserInputBroker>> {
        self.slot
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    fn missing_broker_error() -> LoomError {
        LoomError::new(
            ErrorKind::InvalidRequest,
            "no interactive user-input broker is available (fail-closed)",
        )
    }
}

#[async_trait]
impl UserInputBroker for SlotUserInputBroker {
    async fn request_user_input(&self, prompt: &str) -> Result<String, LoomError> {
        let broker = self.broker().ok_or_else(Self::missing_broker_error)?;
        broker.request_user_input(prompt).await
    }

    async fn request_user_input_with_options(
        &self,
        prompt: &str,
        options: &[String],
    ) -> Result<String, LoomError> {
        let broker = self.broker().ok_or_else(Self::missing_broker_error)?;
        broker
            .request_user_input_with_options(prompt, options)
            .await
    }
}

struct SandboxSessionShutdown {
    session: Mutex<Option<SandboxSession>>,
}

impl SandboxSessionShutdown {
    fn new(session: SandboxSession) -> Self {
        Self {
            session: Mutex::new(Some(session)),
        }
    }
}

#[async_trait]
impl AsyncShutdownHook for SandboxSessionShutdown {
    async fn shutdown(&self) {
        let session = self
            .session
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .take();
        if let Some(session) = session {
            let _ = session.destroy().await;
        }
    }
}

/// Backends extracted from a freshly started [`SandboxSession`] before moving
/// ownership into its idempotent shutdown hook.
pub struct AttachedSandboxBackends {
    pub tools: BaseToolsConfig,
    pub task_backend: Arc<dyn TaskBackend>,
}

/// Per-session sandbox contributor shared by `loom-embed`, `loom-runtime`, and
/// derivative CLI hosts.
pub struct SandboxContributor {
    driver_factory: Arc<dyn SandboxDriverFactory>,
    base_policy: SandboxPolicy,
    strict: bool,
}

impl std::fmt::Debug for SandboxContributor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxContributor")
            .field("strict", &self.strict)
            .field("base_workspace", &self.base_policy.workspace_root)
            .finish()
    }
}

impl SandboxContributor {
    /// Build a contributor multiplexing sessions over a single driver instance.
    pub fn new(driver: Arc<dyn SandboxDriver>, base_policy: SandboxPolicy) -> Self {
        Self::with_driver_factory(Arc::new(StaticDriverFactory(driver)), base_policy)
    }

    /// Build a contributor that resolves a driver per attached session using
    /// `ctx.state_dir`, `ctx.interactive`, and `ctx.user_input_slot`.
    pub fn with_driver_factory(
        driver_factory: Arc<dyn SandboxDriverFactory>,
        base_policy: SandboxPolicy,
    ) -> Self {
        Self {
            driver_factory,
            base_policy,
            strict: false,
        }
    }

    /// Start attached sessions in strict permission mode (every tool call goes
    /// through base policy approval instead of permissive auto-allow).
    pub fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    /// Compute the session-scoped policy for `ctx`, rebasing workspace-relative
    /// deny rules onto `ctx.workspace` (for example child/subagent worktrees).
    pub fn policy_for_context(&self, ctx: &SessionAttachContext<'_>) -> SandboxPolicy {
        rebase_policy(&self.base_policy, ctx.workspace)
    }

    async fn start_for_context(
        &self,
        ctx: &SessionAttachContext<'_>,
    ) -> Result<(AttachedSandboxBackends, SessionContribution), LoomError> {
        let driver = self
            .driver_factory
            .create(ctx)
            .await
            .map_err(map_sandbox_error)?;
        let policy = self.policy_for_context(ctx);
        let confirmation = ctx.interactive.then(|| {
            Arc::new(SlotUserInputBroker::new(Arc::clone(&ctx.user_input_slot)))
                as Arc<dyn UserInputBroker>
        });
        let session = SandboxSession::start_with_confirmation(
            driver,
            policy,
            ctx.state_dir,
            ctx.session_id,
            confirmation,
        )
        .await
        .map_err(map_sandbox_error)?;
        if self.strict {
            session
                .control()
                .strict_flag()
                .store(true, Ordering::Relaxed);
        }
        let tools = session.base_tools_config();
        let task_backend = session.task_backend();
        let overlay = Arc::new(session.permission_overlay());
        let command = session.command_spec();
        let ui_provider = session.ui_descriptors_provider();
        let shutdown = Arc::new(SandboxSessionShutdown::new(session));

        let contribution = SessionContribution::new()
            .with_permission_overlay(overlay)
            .with_approval_recorder_wrapper(Arc::new(|inner| {
                Arc::new(SandboxApprovalRecorder::new(inner))
            }))
            .with_command(command)
            .with_ui_descriptors(ui_provider)
            .with_async_shutdown_hook(shutdown);

        Ok((
            AttachedSandboxBackends {
                tools,
                task_backend,
            },
            contribution,
        ))
    }

    /// Attach a sandbox session and decorate `tools` / `task_backend` in place,
    /// preserving non-backend configuration on `tools` (for example image
    /// processing settings). Shared by `loom-embed` and thin CLI adapters.
    pub async fn attach_into(
        &self,
        ctx: &SessionAttachContext<'_>,
        tools: &mut BaseToolsConfig,
        task_backend: &mut Option<Arc<dyn TaskBackend>>,
    ) -> Result<SessionContribution, LoomError> {
        let (attached, contribution) = self.start_for_context(ctx).await?;
        tools.confine_to_workspace = true;
        tools.file_backend = attached.tools.file_backend;
        tools.search_backend = attached.tools.search_backend;
        tools.shell_backend = attached.tools.shell_backend;
        *task_backend = Some(attached.task_backend);
        Ok(contribution)
    }
}

#[async_trait]
impl SessionContributor for SandboxContributor {
    async fn attach(
        &self,
        ctx: &SessionAttachContext<'_>,
    ) -> Result<SessionContribution, LoomError> {
        let (_backends, contribution) = self.start_for_context(ctx).await?;
        Ok(contribution)
    }
}

#[async_trait]
impl ExecutionContributor for SandboxContributor {
    async fn attach(
        &self,
        ctx: &ExecutionAttachContext<'_>,
        backends: &mut ExecutionBackends,
    ) -> Result<SessionContribution, LoomError> {
        self.attach_into(ctx, &mut backends.tools, &mut backends.task_backend)
            .await
    }
}

fn rebase_policy(base: &SandboxPolicy, workspace: &std::path::Path) -> SandboxPolicy {
    let mut policy = base.clone();
    if workspace == base.workspace_root {
        return policy;
    }
    let old_root = &base.workspace_root;
    policy.workspace_root = workspace.to_path_buf();
    policy.deny_read_paths = policy
        .deny_read_paths
        .into_iter()
        .map(|path| match path.strip_prefix(old_root) {
            Ok(rel) => workspace.join(rel),
            Err(_) => path,
        })
        .collect();
    policy.deny_write_paths = policy
        .deny_write_paths
        .into_iter()
        .map(|path| match path.strip_prefix(old_root) {
            Ok(rel) => workspace.join(rel),
            Err(_) => path,
        })
        .collect();
    policy
}

fn map_sandbox_error(err: SandboxError) -> LoomError {
    match err {
        SandboxError::Unavailable(msg) => {
            LoomError::new(ErrorKind::ToolUnavailable, msg).with_retryable(false)
        }
        SandboxError::Denied { .. } => {
            LoomError::new(ErrorKind::Permission, err.to_string()).with_retryable(false)
        }
        SandboxError::Execution(msg) => {
            LoomError::new(ErrorKind::Internal, msg).with_retryable(false)
        }
    }
}
