//! End-to-end integration of `SandboxContributor` with `loom-embed` (without
//! `loom-coding-agent`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use loom_core::interaction::{InteractionKind, PendingInteraction};
use loom_core::{
    ContentBlock, ErrorKind, LoomError, Message, ModelEvent, ModelProvider, ModelRequest,
    ModelStream, PermissionRequest,
};
use loom_embed::{
    BackendRequest, EmbeddingBuilder, ModelCapabilities, ModelCatalog, ModelInfo, RuntimeConfig,
    SessionAttachContext, SessionContributor,
};
use loom_runtime::UserInputSlot;
use loom_sandbox_core::{
    ExecEvent, ExecOutcome, ExecSpec, FsMetadata, MockDriver, SandboxDriver, SandboxError,
    SandboxHandle, SandboxPolicy,
};
use loom_sandbox_loom::SandboxContributor;
use loom_ui_contract::UiSlot;

struct ScriptedProvider {
    responses: Mutex<VecDeque<Vec<ModelEvent>>>,
    requests: Mutex<Vec<String>>,
}

impl ScriptedProvider {
    fn new(responses: Vec<Vec<ModelEvent>>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn requests(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }
}

impl ModelProvider for ScriptedProvider {
    fn name(&self) -> &str {
        "scripted"
    }

    fn stream(&self, request: ModelRequest) -> ModelStream {
        self.requests
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(format!("{request:?}"));
        let events = self
            .responses
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .pop_front()
            .unwrap_or_default();
        Box::pin(futures::stream::iter(events))
    }
}

struct TrackingDriver {
    inner: MockDriver,
    destroyed: Arc<AtomicUsize>,
    prepared_sessions: Arc<Mutex<Vec<String>>>,
}

impl TrackingDriver {
    fn new() -> (Self, Arc<AtomicUsize>, Arc<Mutex<Vec<String>>>) {
        let destroyed = Arc::new(AtomicUsize::new(0));
        let prepared = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                inner: MockDriver::new(),
                destroyed: Arc::clone(&destroyed),
                prepared_sessions: Arc::clone(&prepared),
            },
            destroyed,
            prepared,
        )
    }
}

#[async_trait]
impl SandboxDriver for TrackingDriver {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    async fn probe(&self) -> Result<(), SandboxError> {
        self.inner.probe().await
    }

    async fn prepare_session(
        &self,
        session_id: &str,
        policy: &SandboxPolicy,
    ) -> Result<SandboxHandle, SandboxError> {
        let handle = self.inner.prepare_session(session_id, policy).await?;
        self.prepared_sessions
            .lock()
            .unwrap()
            .push(session_id.to_string());
        Ok(handle)
    }

    async fn exec(
        &self,
        handle: &SandboxHandle,
        spec: ExecSpec,
        cancel: loom_core::CancellationToken,
        on_output: &mut (dyn FnMut(ExecEvent) + Send),
    ) -> Result<ExecOutcome, SandboxError> {
        self.inner.exec(handle, spec, cancel, on_output).await
    }

    async fn fs_read(
        &self,
        handle: &SandboxHandle,
        path: &std::path::Path,
        cancel: loom_core::CancellationToken,
    ) -> Result<Vec<u8>, SandboxError> {
        self.inner.fs_read(handle, path, cancel).await
    }

    async fn fs_write_atomic(
        &self,
        handle: &SandboxHandle,
        path: &std::path::Path,
        bytes: &[u8],
        cancel: loom_core::CancellationToken,
    ) -> Result<(), SandboxError> {
        self.inner
            .fs_write_atomic(handle, path, bytes, cancel)
            .await
    }

    async fn fs_metadata(
        &self,
        handle: &SandboxHandle,
        path: &std::path::Path,
        cancel: loom_core::CancellationToken,
    ) -> Result<FsMetadata, SandboxError> {
        self.inner.fs_metadata(handle, path, cancel).await
    }

    async fn destroy(&self, handle: &SandboxHandle) -> Result<(), SandboxError> {
        self.destroyed.fetch_add(1, Ordering::SeqCst);
        self.inner.destroy(handle).await
    }
}

fn capabilities() -> ModelCapabilities {
    ModelCapabilities {
        context_window: 32_000,
        max_output_tokens: 2_000,
        tool_call: true,
        ..Default::default()
    }
}

fn catalog() -> ModelCatalog {
    let mut catalog = ModelCatalog::new();
    catalog.insert(ModelInfo::new("sandbox-model", "scripted", capabilities()));
    catalog
}

#[tokio::test]
async fn execution_contributor_sandboxes_tools_exposes_surfaces_and_destroys_on_close() {
    let ws = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(ws.path().join(".git")).unwrap();
    let (driver, destroyed, prepared) = TrackingDriver::new();
    let contributor = Arc::new(SandboxContributor::new(
        Arc::new(driver),
        SandboxPolicy::workspace_default(ws.path()),
    ));

    let ssh_target = std::env::var_os("HOME")
        .map(|home| std::path::PathBuf::from(home).join(".ssh/id_rsa"))
        .unwrap_or_else(|| std::path::PathBuf::from("/root/.ssh/id_rsa"));

    let provider = Arc::new(ScriptedProvider::new(vec![
        vec![ModelEvent::Message(Message::assistant(vec![
            ContentBlock::tool_call(
                "call-write-ok",
                "write",
                serde_json::json!({"path": "ok.txt", "content": "hello"}),
            ),
            ContentBlock::tool_call(
                "call-write-git",
                "write",
                serde_json::json!({"path": ".git/HEAD", "content": "ref: bad"}),
            ),
            ContentBlock::tool_call(
                "call-read-ssh",
                "read",
                serde_json::json!({"path": ssh_target.display().to_string()}),
            ),
            ContentBlock::tool_call(
                "call-bash",
                "bash",
                serde_json::json!({"command": "echo via-contributor"}),
            ),
        ]))],
        vec![ModelEvent::Message(Message::assistant_text("done"))],
    ]));

    let mut embedded = EmbeddingBuilder::new(ws.path())
        .with_state_dir_name(".custom-app")
        .with_config(RuntimeConfig {
            model: Some("sandbox-model".into()),
            provider: Some("scripted".into()),
            ..RuntimeConfig::default()
        })
        .with_provider(provider.clone())
        .with_model_catalog(catalog())
        .with_execution_contributor(contributor)
        .build_session_async()
        .await
        .expect("embedded session builds with SandboxContributor");

    let session_id = embedded.session_id().to_string();
    assert_eq!(prepared.lock().unwrap().as_slice(), &[session_id]);

    embedded
        .run_prompt_with_events("exercise sandboxed tools", &mut |_event| {})
        .await
        .expect("prompt turn");

    // Regular workspace write succeeded.
    assert_eq!(
        std::fs::read_to_string(ws.path().join("ok.txt")).unwrap(),
        "hello"
    );
    assert!(!ws.path().join(".git/HEAD").exists());

    // Follow-up request carries tool results: .git write & ~/.ssh read denied
    // by the permission overlay in default mode, bash routed through mock driver.
    let requests = provider.requests();
    assert_eq!(requests.len(), 2, "expected tool-call turn plus final turn");
    let follow_up = &requests[1];
    assert!(
        follow_up.contains("tool call denied") && follow_up.contains("call-write-git"),
        "expected .git write denial: {follow_up}"
    );
    assert!(
        follow_up.contains("tool call denied") && follow_up.contains("call-read-ssh"),
        "expected ~/.ssh read denial: {follow_up}"
    );
    assert!(
        follow_up.contains("mock-exec: echo via-contributor"),
        "expected sandboxed bash execution: {follow_up}"
    );

    // /sandbox command is registered and executes against the attached session.
    let cmd_output = embedded
        .session_mut()
        .run_command("sandbox", "status")
        .await
        .expect("/sandbox status must be registered");
    assert!(cmd_output.contains("driver: mock"), "{cmd_output}");
    assert!(cmd_output.contains("mode: ws"), "{cmd_output}");

    // Footer UI descriptor is live on the session.
    let (descriptors, _) = embedded.session().ui_descriptor_state();
    assert!(
        descriptors
            .iter()
            .any(|d| d.slot == UiSlot::Footer && d.text.contains("[sandbox: mock | ws-write")),
        "missing sandbox footer descriptor: {descriptors:?}"
    );

    // Closing the embedded session runs async shutdown hooks and destroys the driver session.
    assert_eq!(destroyed.load(Ordering::SeqCst), 0);
    embedded.close().await;
    assert_eq!(destroyed.load(Ordering::SeqCst), 1);

    // Even under `bypass` permission mode, the sandboxed FS backend itself
    // enforces [sandbox-denied:write] and [sandbox-denied:read].
    let (bypass_driver, bypass_destroyed, _) = TrackingDriver::new();
    let bypass_contributor = Arc::new(SandboxContributor::new(
        Arc::new(bypass_driver),
        SandboxPolicy::workspace_default(ws.path()),
    ));
    let bypass_provider = Arc::new(ScriptedProvider::new(vec![
        vec![ModelEvent::Message(Message::assistant(vec![
            ContentBlock::tool_call(
                "call-write-git",
                "write",
                serde_json::json!({"path": ".git/HEAD", "content": "ref: bad"}),
            ),
            ContentBlock::tool_call(
                "call-read-ssh",
                "read",
                serde_json::json!({"path": ssh_target.display().to_string()}),
            ),
        ]))],
        vec![ModelEvent::Message(Message::assistant_text("done"))],
    ]));
    let mut bypass_embedded = EmbeddingBuilder::new(ws.path())
        .with_state_dir_name(".custom-app")
        .with_config(RuntimeConfig {
            model: Some("sandbox-model".into()),
            provider: Some("scripted".into()),
            permission_mode: Some("bypass".into()),
            ..RuntimeConfig::default()
        })
        .with_provider(bypass_provider.clone())
        .with_model_catalog(catalog())
        .with_execution_contributor(bypass_contributor)
        .build_session_async()
        .await
        .expect("bypass embedded session builds");
    bypass_embedded
        .run_prompt_with_events("try denied paths under bypass", &mut |_event| {})
        .await
        .expect("bypass prompt turn");
    let bypass_requests = bypass_provider.requests();
    assert_eq!(bypass_requests.len(), 2);
    assert!(
        bypass_requests[1].contains("[sandbox-denied:write]"),
        "backend must still block .git write under bypass mode: {}",
        bypass_requests[1]
    );
    assert!(
        bypass_requests[1].contains("[sandbox-denied:read]"),
        "backend must still block ~/.ssh read under bypass mode: {}",
        bypass_requests[1]
    );
    assert!(!ws.path().join(".git/HEAD").exists());
    bypass_embedded.close().await;
    assert_eq!(bypass_destroyed.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn execution_contributor_unavailable_driver_fails_closed() {
    let ws = tempfile::tempdir().unwrap();
    let contributor = Arc::new(SandboxContributor::new(
        Arc::new(MockDriver::unavailable("primitive missing")),
        SandboxPolicy::workspace_default(ws.path()),
    ));
    let provider = Arc::new(ScriptedProvider::new(vec![]));
    let result = EmbeddingBuilder::new(ws.path())
        .with_state_dir_name(".custom-app")
        .with_config(RuntimeConfig {
            model: Some("sandbox-model".into()),
            provider: Some("scripted".into()),
            ..RuntimeConfig::default()
        })
        .with_provider(provider)
        .with_model_catalog(catalog())
        .with_execution_contributor(contributor)
        .build_session_async()
        .await;
    let err = match result {
        Ok(_) => panic!("unavailable driver must fail session creation closed"),
        Err(err) => err,
    };
    assert_eq!(err.kind, ErrorKind::ToolUnavailable, "{err}");
    assert!(err.message.contains("primitive missing"), "{err}");
}

struct StubApprovalRecorder;
struct StubRemembered;

impl loom_app_server::RememberedApproval for StubRemembered {
    fn matches(&self, _request: &PermissionRequest) -> bool {
        true
    }
}

impl loom_app_server::ApprovalRecorder for StubApprovalRecorder {
    fn remember_tool_approval(
        &self,
        _interaction: &PendingInteraction,
    ) -> Result<Arc<dyn loom_app_server::RememberedApproval>, LoomError> {
        Ok(Arc::new(StubRemembered))
    }
}

#[tokio::test]
async fn app_server_async_wraps_approval_recorder_and_rebases_child_sessions() {
    let ws = tempfile::tempdir().unwrap();
    let child_ws = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let (driver, destroyed, _prepared) = TrackingDriver::new();
    let contributor = Arc::new(SandboxContributor::new(
        Arc::new(driver),
        SandboxPolicy::workspace_default(ws.path()),
    ));

    // Verify child worktree policy rebasing without touching parent rules.
    let child_ctx = SessionAttachContext {
        workspace: child_ws.path(),
        state_dir: state.path(),
        session_id: "child-1",
        parent_session_id: Some("root-1"),
        interactive: false,
        user_input_slot: UserInputSlot::default(),
    };
    let child_policy = contributor.policy_for_context(&child_ctx);
    assert_eq!(child_policy.workspace_root, child_ws.path());
    assert!(child_policy.is_write_denied(&child_ws.path().join(".git/HEAD")));

    // Tool-agnostic SessionContributor attaches and wraps ApprovalRecorder.
    let contribution = SessionContributor::attach(contributor.as_ref(), &child_ctx)
        .await
        .expect("SessionContributor attach");
    let wrapped = loom_embed::apply_approval_recorder_wrappers(
        Arc::new(StubApprovalRecorder),
        &contribution.approval_recorder_wrappers,
    );
    let escalation = PendingInteraction::new(
        "esc-1",
        InteractionKind::ToolApproval {
            call_id: "call-1".into(),
            tool_name: "bash".into(),
            arguments: serde_json::json!({"command": "id", "escalate": true}),
            reason: Some("UNSANDBOXED escalation".into()),
            annotations: Default::default(),
        },
    );
    assert!(wrapped.remember_tool_approval(&escalation).is_err());
    assert!(
        wrapped
            .always_allow_unavailable_reason(&escalation)
            .is_some()
    );
    for hook in &contribution.async_shutdown_hooks {
        hook.shutdown().await;
    }
    assert_eq!(destroyed.load(Ordering::SeqCst), 1);

    // Full app-server async factory path builds and closes cleanly.
    let provider = Arc::new(ScriptedProvider::new(vec![]));
    let (_server_config, factory) = EmbeddingBuilder::new(ws.path())
        .with_state_dir_name(".custom-app")
        .with_config(RuntimeConfig {
            model: Some("sandbox-model".into()),
            provider: Some("scripted".into()),
            ..RuntimeConfig::default()
        })
        .with_provider(provider)
        .with_model_catalog(catalog())
        .with_approval_recorder(Arc::new(StubApprovalRecorder))
        .with_execution_contributor(contributor)
        .build_app_server_async()
        .expect("build_app_server_async");

    let mut backend = factory(BackendRequest::default())
        .await
        .expect("create app-server backend");
    let recorder = backend
        .approval_recorder()
        .expect("app-server approval recorder present");
    assert!(recorder.remember_tool_approval(&escalation).is_err());
    assert!(
        recorder
            .always_allow_unavailable_reason(&escalation)
            .is_some()
    );
    let commands = backend
        .list_commands(&backend.session_id())
        .await
        .expect("list commands");
    assert!(
        commands.iter().any(|cmd| cmd.name == "sandbox"),
        "app-server backend must expose /sandbox command: {commands:?}"
    );
    let (descriptors, _) = backend.client_ui_state();
    assert!(
        descriptors
            .iter()
            .any(|d| d.slot == UiSlot::Footer && d.text.contains("[sandbox: mock")),
        "app-server backend must expose sandbox footer descriptor: {descriptors:?}"
    );
    backend.shutdown().await;
    assert_eq!(destroyed.load(Ordering::SeqCst), 2);
}
