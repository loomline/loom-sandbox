//! `loom_tools::ShellBackend` adapter routing commands through a [`SandboxDriver`].

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use loom_core::CancellationToken;
use loom_sandbox_core::{
    AuditLog, AuditRecord, DenyKind, ExecEvent, ExecSpec, SandboxDriver, SandboxError,
    SandboxHandle, SandboxPolicy, effective_timeout,
};
use loom_tools::shell::{
    LocalShellBackend, ShellBackend, ShellExecOutput, ShellExecRequest, ShellOutputSink,
    ShellStream,
};

use crate::path_policy::SharedPolicy;
use crate::permission::UNSANDBOXED_REASON_PREFIX;
use crate::stats::SandboxStats;

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(0);
static NEXT_ESCALATION_ID: AtomicU64 = AtomicU64::new(1);

/// Move-only, single-use ticket authorizing one specific `(session_id, command,
/// workdir)` request to run outside the sandbox via
/// [`SandboxShellBackend::exec_unsandboxed_once`].
#[derive(Debug)]
pub struct EscalationTicket {
    id: u64,
    session_id: String,
    command: String,
    workdir: PathBuf,
    reason: String,
}

impl EscalationTicket {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn command(&self) -> &str {
        &self.command
    }

    pub fn workdir(&self) -> &Path {
        &self.workdir
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }
}

/// Shared handle slot used by both the shell backend and `/sandbox` control so
/// rebuilds and failed rollbacks can never leave stale handles behind.
#[derive(Debug, Clone, Default)]
pub struct SharedHandle {
    inner: Arc<std::sync::Mutex<Option<SandboxHandle>>>,
    lifecycle: Arc<tokio::sync::Mutex<()>>,
}

impl SharedHandle {
    pub fn new(handle: Option<SandboxHandle>) -> Self {
        Self {
            inner: Arc::new(std::sync::Mutex::new(handle)),
            lifecycle: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    pub fn get(&self) -> Option<SandboxHandle> {
        self.inner
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    pub fn set(&self, handle: Option<SandboxHandle>) {
        *self.inner.lock().unwrap_or_else(|err| err.into_inner()) = handle;
    }

    pub fn take(&self) -> Option<SandboxHandle> {
        self.inner
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .take()
    }

    /// Serialize `prepare`, `destroy`, and `rebuild_session` transitions so
    /// concurrent callers cannot observe a destroyed handle or race policies.
    pub async fn lock_lifecycle(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.lifecycle.lock().await
    }
}

/// `ShellBackend` executing every command inside a sandbox driver session.
pub struct SandboxShellBackend {
    driver: Arc<dyn SandboxDriver>,
    policy_store: SharedPolicy,
    handle: SharedHandle,
    session_id: String,
    audit: Option<Arc<AuditLog>>,
    stats: Option<Arc<SandboxStats>>,
    pending_escalations: std::sync::Mutex<HashSet<u64>>,
}

impl std::fmt::Debug for SandboxShellBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxShellBackend")
            .field("driver", &self.driver.name())
            .field("session_id", &self.session_id)
            .field(
                "workspace_root",
                &self.policy_store.snapshot().workspace_root,
            )
            .finish()
    }
}

impl SandboxShellBackend {
    pub fn new(driver: Arc<dyn SandboxDriver>, policy: SandboxPolicy) -> Self {
        let id = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
        Self::with_session_id(
            driver,
            policy,
            format!("sandbox-{}-{id}", std::process::id()),
        )
    }

    pub fn with_session_id(
        driver: Arc<dyn SandboxDriver>,
        policy: SandboxPolicy,
        session_id: impl Into<String>,
    ) -> Self {
        Self::with_shared_policy(driver, SharedPolicy::new(policy), session_id)
    }

    pub fn with_shared_policy(
        driver: Arc<dyn SandboxDriver>,
        policy_store: SharedPolicy,
        session_id: impl Into<String>,
    ) -> Self {
        Self {
            driver,
            policy_store,
            handle: SharedHandle::new(None),
            session_id: session_id.into(),
            audit: None,
            stats: None,
            pending_escalations: std::sync::Mutex::new(HashSet::new()),
        }
    }

    pub fn shared_policy(&self) -> SharedPolicy {
        self.policy_store.clone()
    }

    /// Shared handle slot for `/sandbox` control synchronization.
    pub fn handle_slot(&self) -> SharedHandle {
        self.handle.clone()
    }

    pub fn with_audit(mut self, audit: Arc<AuditLog>) -> Self {
        self.session_id = audit.session_id().to_string();
        if let Some(stats) = &self.stats {
            self.driver.set_denial_observer(
                &self.session_id,
                Arc::clone(stats) as Arc<dyn loom_sandbox_core::DenialObserver>,
            );
        }
        self.audit = Some(audit);
        self
    }

    pub fn with_stats(mut self, stats: Arc<SandboxStats>) -> Self {
        self.driver.set_denial_observer(
            &self.session_id,
            Arc::clone(&stats) as Arc<dyn loom_sandbox_core::DenialObserver>,
        );
        self.stats = Some(stats);
        self
    }

    pub fn driver_name(&self) -> &'static str {
        self.driver.name()
    }

    pub fn policy(&self) -> SandboxPolicy {
        self.policy_store.snapshot()
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Eagerly prepare the underlying sandbox session and return its handle.
    pub async fn prepare(&self) -> Result<SandboxHandle, SandboxError> {
        let _guard = self.handle.lock_lifecycle().await;
        if let Some(handle) = self.handle.get() {
            return Ok(handle);
        }
        if let Some(stats) = &self.stats {
            self.driver.set_denial_observer(
                &self.session_id,
                Arc::clone(stats) as Arc<dyn loom_sandbox_core::DenialObserver>,
            );
        }
        let policy = self.policy_store.snapshot();
        let handle = self
            .driver
            .prepare_session(&self.session_id, &policy)
            .await?;
        self.handle.set(Some(handle.clone()));
        Ok(handle)
    }

    /// Destroy the underlying sandbox session, releasing resources.
    pub async fn destroy(&self) -> Result<(), SandboxError> {
        let _guard = self.handle.lock_lifecycle().await;
        if let Some(handle) = self.handle.take() {
            self.driver.destroy(&handle).await?;
        }
        Ok(())
    }

    /// Access the active (or lazily created) handle for direct driver use.
    pub async fn handle(&self) -> Result<SandboxHandle, SandboxError> {
        self.prepare().await
    }

    fn record_denial(&self, kind: DenyKind, target: &str, hint: &str) {
        if let Some(stats) = &self.stats {
            stats.record(kind);
        }
        if let Some(audit) = &self.audit {
            let _ = audit.append(AuditRecord::denial(
                self.session_id.clone(),
                kind,
                target,
                hint,
            ));
        }
    }

    fn filtered_env(&self) -> BTreeMap<String, String> {
        let host: BTreeMap<String, String> = std::env::vars_os()
            .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)))
            .collect();
        self.policy_store
            .snapshot()
            .env
            .filter_env(&host, &BTreeMap::new())
    }
}

#[async_trait]
impl ShellBackend for SandboxShellBackend {
    async fn exec(
        &self,
        request: ShellExecRequest,
        cancel: CancellationToken,
        on_output: ShellOutputSink<'_>,
    ) -> Result<ShellExecOutput, String> {
        // Validate workdir against the sandbox read scope before spawning.
        let path_policy = self.policy_store.path_policy();
        let workdir = match path_policy.check_read(&request.workdir) {
            Ok(prepared) => prepared,
            Err((kind, target, hint)) => {
                let target_str = target.display().to_string();
                self.record_denial(kind, &target_str, &hint);
                return Err(SandboxError::denied(kind, target_str, hint).to_string());
            }
        };
        let canonical_workdir = match std::fs::canonicalize(&workdir) {
            Ok(path) if path == workdir => path,
            Ok(path) => {
                let hint = format!(
                    "workdir {} traverses a symlink to {}",
                    workdir.display(),
                    path.display()
                );
                self.record_denial(DenyKind::Read, &workdir.display().to_string(), &hint);
                return Err(SandboxError::denied(
                    DenyKind::Read,
                    workdir.display().to_string(),
                    hint,
                )
                .to_string());
            }
            Err(err) => {
                return Err(SandboxError::execution(format!(
                    "workdir {} is not accessible: {err}",
                    workdir.display()
                ))
                .to_string());
            }
        };
        let workdir = match path_policy.check_read(&canonical_workdir) {
            Ok(prepared) => prepared,
            Err((kind, target, hint)) => {
                let target_str = target.display().to_string();
                self.record_denial(kind, &target_str, &hint);
                return Err(SandboxError::denied(kind, target_str, hint).to_string());
            }
        };
        let handle = self.prepare().await.map_err(|err| err.to_string())?;
        let policy = self.policy_store.snapshot();
        let timeout = effective_timeout(&policy.limits, request.timeout);
        let spec = ExecSpec {
            command: request.command.clone(),
            workdir,
            env: self.filtered_env(),
            timeout,
        };
        let mut sink = |event: ExecEvent| match event {
            ExecEvent::Stdout(text) => on_output(ShellStream::Stdout, &text),
            ExecEvent::Stderr(text) => on_output(ShellStream::Stderr, &text),
        };
        let outcome = self
            .driver
            .exec(&handle, spec, cancel, &mut sink)
            .await
            .map_err(|err| {
                if let SandboxError::Denied {
                    kind,
                    path_or_host,
                    hint,
                } = &err
                {
                    self.record_denial(*kind, path_or_host, hint);
                }
                err.to_string()
            })?;
        if outcome.cancelled {
            return Ok(ShellExecOutput::Cancelled {
                partial_output: combine_output(&outcome),
            });
        }
        if outcome.timed_out {
            return Ok(ShellExecOutput::TimedOut {
                partial_output: combine_output(&outcome),
                timeout: timeout.unwrap_or_default(),
            });
        }
        Ok(ShellExecOutput::Exited {
            output: combine_output(&outcome),
            exit_code: outcome.exit_code,
            signal: outcome.signal,
        })
    }
}

impl SandboxShellBackend {
    /// Mint a single-use unsandboxed escalation ticket for one exact request
    /// after the host has obtained an explicit `UNSANDBOXED` user approval.
    ///
    /// Fails closed if `reason` does not carry the `UNSANDBOXED` approval
    /// marker. The returned ticket is move-only, bound to this backend
    /// instance, command, and workdir, and consumed atomically on use.
    pub fn approve_escalation_once(
        &self,
        request: &ShellExecRequest,
        reason: impl Into<String>,
    ) -> Result<EscalationTicket, String> {
        let reason = reason.into();
        if !reason
            .to_ascii_uppercase()
            .contains(UNSANDBOXED_REASON_PREFIX)
        {
            let hint = "escalation approval must carry the UNSANDBOXED marker";
            self.record_denial(
                DenyKind::Escalation,
                &request.workdir.display().to_string(),
                hint,
            );
            return Err(SandboxError::denied(
                DenyKind::Escalation,
                request.workdir.display().to_string(),
                hint,
            )
            .to_string());
        }
        let id = NEXT_ESCALATION_ID.fetch_add(1, Ordering::Relaxed);
        self.pending_escalations
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .insert(id);
        if let Some(audit) = &self.audit {
            let _ = audit.append(
                AuditRecord::now(self.session_id.clone(), "escalation_approved_once")
                    .with_kind(DenyKind::Escalation)
                    .with_target(request.workdir.display().to_string())
                    .with_detail(format!(
                        "ticket={id}; reason={reason}; command: {}",
                        request.command
                    )),
            );
        }
        Ok(EscalationTicket {
            id,
            session_id: self.session_id.clone(),
            command: request.command.clone(),
            workdir: request.workdir.clone(),
            reason,
        })
    }

    /// Execute a single command on the host outside the sandbox by consuming a
    /// matching single-use [`EscalationTicket`].
    ///
    /// Fails closed if the ticket was not issued by this backend instance, was
    /// already consumed, or does not match the request's session, command, and
    /// workdir. The session policy itself is never modified.
    pub async fn exec_unsandboxed_once(
        &self,
        ticket: EscalationTicket,
        request: ShellExecRequest,
        cancel: CancellationToken,
        on_output: ShellOutputSink<'_>,
    ) -> Result<ShellExecOutput, String> {
        let registered = self
            .pending_escalations
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .remove(&ticket.id);
        if !registered {
            let hint = format!(
                "unknown or already-consumed escalation ticket {}",
                ticket.id
            );
            self.record_denial(
                DenyKind::Escalation,
                &request.workdir.display().to_string(),
                &hint,
            );
            return Err(SandboxError::denied(
                DenyKind::Escalation,
                request.workdir.display().to_string(),
                hint,
            )
            .to_string());
        }
        if ticket.session_id != self.session_id
            || ticket.command != request.command
            || ticket.workdir != request.workdir
        {
            let hint = format!(
                "escalation ticket {} does not match requested session, command, or workdir",
                ticket.id
            );
            self.record_denial(
                DenyKind::Escalation,
                &request.workdir.display().to_string(),
                &hint,
            );
            return Err(SandboxError::denied(
                DenyKind::Escalation,
                request.workdir.display().to_string(),
                hint,
            )
            .to_string());
        }
        if let Some(audit) = &self.audit {
            let _ = audit.append(
                AuditRecord::now(self.session_id.clone(), "escalation_executed")
                    .with_kind(DenyKind::Escalation)
                    .with_target(request.workdir.display().to_string())
                    .with_detail(format!(
                        "ticket={}; command: {}",
                        ticket.id, request.command
                    )),
            );
        }
        LocalShellBackend::new()
            .exec(request, cancel, on_output)
            .await
    }

    /// Dispatch one command either inside the sandbox (`None`) or via an
    /// explicit single-use unsandboxed escalation ticket (`Some(ticket)`).
    pub async fn exec_with_escalation(
        &self,
        request: ShellExecRequest,
        ticket: Option<EscalationTicket>,
        cancel: CancellationToken,
        on_output: ShellOutputSink<'_>,
    ) -> Result<ShellExecOutput, String> {
        match ticket {
            Some(ticket) => {
                self.exec_unsandboxed_once(ticket, request, cancel, on_output)
                    .await
            }
            None => self.exec(request, cancel, on_output).await,
        }
    }
}

fn combine_output(outcome: &loom_sandbox_core::ExecOutcome) -> String {
    let mut output = outcome.stdout.clone();
    if !outcome.stderr.is_empty() {
        output.push_str(&outcome.stderr);
    }
    output
}

/// Convenience helper building a sandbox policy rooted at `workspace_root`.
pub fn default_policy(workspace_root: impl Into<PathBuf>) -> SandboxPolicy {
    SandboxPolicy::workspace_default(workspace_root)
}
