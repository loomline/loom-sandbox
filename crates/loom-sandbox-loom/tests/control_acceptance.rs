//! Acceptance tests for permission overlay, escalation guards, `/sandbox`
//! control, approval recorder single-use rules, and TUI footer descriptors.

use std::sync::Arc;

use async_trait::async_trait;
use loom_app_server::{ApprovalRecorder, RememberedApproval};
use loom_core::interaction::{InteractionKind, PendingInteraction};
use loom_core::{
    LoomError, PermissionDecision, PermissionMode, PermissionRequest, UserInputBroker,
};
use loom_runtime::PermissionOverlay;
use loom_sandbox_core::{AuditLog, MockDriver, SandboxDriver, SandboxMode, SandboxPolicy};
use loom_sandbox_loom::{
    SandboxApprovalRecorder, SandboxControl, SandboxPermissionOverlay, SandboxSession,
    SandboxStats, requires_single_approval, sandbox_footer_descriptor,
};
use loom_ui_contract::UiSlot;

struct FixedInputBroker {
    answer: String,
}

#[async_trait]
impl UserInputBroker for FixedInputBroker {
    async fn request_user_input(&self, _prompt: &str) -> Result<String, LoomError> {
        Ok(self.answer.clone())
    }
}

fn request(tool: &str, arguments: serde_json::Value) -> PermissionRequest {
    PermissionRequest::new(
        "call-1",
        tool,
        arguments,
        PermissionMode::new(PermissionMode::DEFAULT),
        false,
    )
}

#[test]
fn overlay_auto_allows_safe_calls_and_preserves_guards() {
    let policy = SandboxPolicy::workspace_default("/tmp/ws");
    let overlay = SandboxPermissionOverlay::new(policy.clone());
    let ask = PermissionDecision::ask("base ask");

    let safe = request("bash", serde_json::json!({"command": "ls -la"}));
    assert_eq!(
        overlay.overlay(&safe, ask.clone(), false),
        PermissionDecision::Allow
    );

    // Dangerous commands stay behind approval.
    let dangerous = request("bash", serde_json::json!({"command": "rm -rf /tmp/x"}));
    assert!(matches!(
        overlay.overlay(&dangerous, ask.clone(), false),
        PermissionDecision::Ask { .. }
    ));

    // Explicit deny/ask rules from loom-policy are never weakened.
    let denied = PermissionDecision::Deny {
        reason: "user rule".into(),
    };
    assert_eq!(overlay.overlay(&safe, denied.clone(), true), denied);
    assert!(matches!(
        overlay.overlay(&safe, ask.clone(), true),
        PermissionDecision::Ask { .. }
    ));

    // Protected paths stay behind approval.
    let protected = request("write", serde_json::json!({"path": "/tmp/ws/.git/HEAD"}));
    assert!(matches!(
        overlay.overlay(&protected, ask.clone(), false),
        PermissionDecision::Ask { .. }
    ));

    // Calls outside the configured sandbox scope stay behind approval.
    let outside_write = request("write", serde_json::json!({"path": "/etc/passwd"}));
    assert!(matches!(
        overlay.overlay(&outside_write, ask.clone(), false),
        PermissionDecision::Ask { .. }
    ));
    let outside_read = request("read", serde_json::json!({"file_path": "/etc/passwd"}));
    assert!(matches!(
        overlay.overlay(&outside_read, ask.clone(), false),
        PermissionDecision::Ask { .. }
    ));
    let inside_write = request("write", serde_json::json!({"path": "src/lib.rs"}));
    assert_eq!(
        overlay.overlay(&inside_write, ask.clone(), false),
        PermissionDecision::Allow
    );

    // Escalation requests require explicit single-use UNSANDBOXED approval.
    let escalate = request(
        "bash",
        serde_json::json!({"command": "echo hi", "escalate": true}),
    );
    match overlay.overlay(&escalate, ask.clone(), false) {
        PermissionDecision::Ask {
            reason,
            approval_mode,
            ..
        } => {
            assert!(reason.contains("UNSANDBOXED"));
            assert!(
                approval_mode.is_user_once(),
                "escalation must be single-use"
            );
        }
        other => panic!("expected Ask, got {other:?}"),
    }

    // Strict mode disables auto-allow.
    let strict = SandboxPermissionOverlay::new(policy.clone()).with_strict(true);
    assert!(matches!(
        strict.overlay(&safe, ask.clone(), false),
        PermissionDecision::Ask { .. }
    ));

    // ReadOnly mode disables auto-allow.
    let read_only = SandboxPermissionOverlay::new(SandboxPolicy::read_only("/tmp/ws"));
    assert!(matches!(
        read_only.overlay(&safe, ask, false),
        PermissionDecision::Ask { .. }
    ));
}

struct RecordingRecorder;

struct DummyApproval;

impl RememberedApproval for DummyApproval {
    fn matches(&self, _request: &PermissionRequest) -> bool {
        true
    }
}

impl ApprovalRecorder for RecordingRecorder {
    fn remember_tool_approval(
        &self,
        _interaction: &PendingInteraction,
    ) -> Result<Arc<dyn RememberedApproval>, LoomError> {
        Ok(Arc::new(DummyApproval))
    }
}

#[test]
fn escalation_approvals_cannot_be_persisted_as_allow_always() {
    let recorder = SandboxApprovalRecorder::new(Arc::new(RecordingRecorder));
    let escalation = PendingInteraction::new(
        "int-1",
        InteractionKind::ToolApproval {
            call_id: "call-1".into(),
            tool_name: "bash".into(),
            arguments: serde_json::json!({"command": "id", "escalate": true}),
            reason: Some("UNSANDBOXED escalation".into()),
            annotations: Default::default(),
        },
    );
    assert!(requires_single_approval(&escalation));
    let reason = recorder
        .always_allow_unavailable_reason(&escalation)
        .expect("always allow must be disabled");
    assert!(reason.contains("UNSANDBOXED"));
    assert!(recorder.remember_tool_approval(&escalation).is_err());

    let normal = PendingInteraction::new(
        "int-2",
        InteractionKind::ToolApproval {
            call_id: "call-2".into(),
            tool_name: "bash".into(),
            arguments: serde_json::json!({"command": "ls"}),
            reason: Some("policy ask".into()),
            annotations: Default::default(),
        },
    );
    assert!(!requires_single_approval(&normal));
    assert!(recorder.always_allow_unavailable_reason(&normal).is_none());
    assert!(recorder.remember_tool_approval(&normal).is_ok());
}

#[tokio::test]
async fn sandbox_command_controls_modes_network_and_requires_confirmation() {
    let ws = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockDriver::new());
    let driver: Arc<dyn SandboxDriver> = mock.clone();
    let policy = SandboxPolicy::workspace_default(ws.path());
    let audit = Arc::new(AuditLog::new(state.path(), "control"));
    let stats = Arc::new(SandboxStats::new());
    let handle = driver.prepare_session("control", &policy).await.unwrap();
    let control = SandboxControl::new(driver, Some(handle), policy, stats, audit);

    let status = control.execute("status").await.unwrap();
    assert!(status.contains("driver: mock"), "{status}");
    assert!(status.contains("mode: ws"), "{status}");
    assert!(status.contains("network: deny"), "{status}");
    assert!(status.contains("read paths:"), "{status}");
    assert!(status.contains("write paths:"), "{status}");

    // Destructive mode switches require confirmation; non-interactive fails closed.
    let err = control.execute("mode ro").await.unwrap_err();
    assert!(err.to_string().contains("confirmation required"), "{err}");

    let confirmed = control.execute("mode ro --confirm").await.unwrap();
    assert!(confirmed.contains("ro"));
    assert_eq!(control.policy().mode, SandboxMode::ReadOnly);

    // Off/danger mode also requires confirmation.
    let err = control.execute("mode off").await.unwrap_err();
    assert!(err.to_string().contains("confirmation required"), "{err}");
    control.execute("mode off --confirm").await.unwrap();
    assert_eq!(control.policy().mode, SandboxMode::DangerFullAccess);

    // Network allowlist management.
    control.execute("net allow example.com").await.unwrap();
    assert_eq!(control.allowed_domains(), vec!["example.com".to_string()]);
    assert!(
        matches!(
            control.policy().network,
            loom_sandbox_core::NetworkPolicy::Allowlist { .. }
        ),
        "net allow on a deny session must promote to an allowlist proxy policy"
    );
    assert!(matches!(
        mock.session_policy("control").unwrap().network,
        loom_sandbox_core::NetworkPolicy::Allowlist { .. }
    ));
    assert_eq!(
        mock.network_allowlist("control"),
        vec!["example.com".to_string()]
    );
    let listed = control.execute("net list").await.unwrap();
    assert!(listed.contains("example.com"), "{listed}");
    control.execute("net revoke example.com").await.unwrap();
    assert!(control.allowed_domains().is_empty());

    // Audit output lists denied operations after FS denials.
    let fs = loom_sandbox_loom::SandboxFsBackend::new(SandboxPolicy::workspace_default(ws.path()))
        .with_audit(Arc::new(AuditLog::new(state.path(), "control")))
        .with_stats(Arc::new(SandboxStats::new()));
    use loom_tools::fs::{FsBackend, FsWriteOptions};
    let _ = fs
        .write_atomic(
            &ws.path().join(".git/HEAD"),
            b"x",
            FsWriteOptions::new(ws.path(), ".git/HEAD"),
            loom_core::CancellationToken::new(),
        )
        .await;
    let audit_text = control.execute("audit").await.unwrap();
    assert!(audit_text.contains("denied"), "{audit_text}");
}

#[tokio::test]
async fn interactive_confirmation_broker_controls_mode_switch() {
    let ws = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let driver: Arc<dyn SandboxDriver> = Arc::new(MockDriver::new());
    let policy = SandboxPolicy::workspace_default(ws.path());
    let audit = Arc::new(AuditLog::new(state.path(), "control-io"));
    let stats = Arc::new(SandboxStats::new());
    let handle = driver.prepare_session("control-io", &policy).await.unwrap();
    let control = SandboxControl::new(driver, Some(handle), policy, stats, audit)
        .with_confirmation(Arc::new(FixedInputBroker {
            answer: "Confirm".into(),
        }));
    control.execute("mode ro").await.unwrap();
    assert_eq!(control.policy().mode, SandboxMode::ReadOnly);

    let ws2 = tempfile::tempdir().unwrap();
    let state2 = tempfile::tempdir().unwrap();
    let driver2: Arc<dyn SandboxDriver> = Arc::new(MockDriver::new());
    let policy2 = SandboxPolicy::workspace_default(ws2.path());
    let audit2 = Arc::new(AuditLog::new(state2.path(), "control-cancel"));
    let stats2 = Arc::new(SandboxStats::new());
    let handle2 = driver2
        .prepare_session("control-cancel", &policy2)
        .await
        .unwrap();
    let control2 = SandboxControl::new(driver2, Some(handle2), policy2, stats2, audit2)
        .with_confirmation(Arc::new(FixedInputBroker {
            answer: "Cancel".into(),
        }));
    let err = control2.execute("mode off").await.unwrap_err();
    assert!(err.to_string().contains("cancelled"), "{err}");
    assert_eq!(control2.policy().mode, SandboxMode::WorkspaceWrite);
}

#[tokio::test]
async fn session_footer_descriptor_and_ui_provider() {
    let ws = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let driver: Arc<dyn SandboxDriver> = Arc::new(MockDriver::new());
    let policy = SandboxPolicy::workspace_default(ws.path());
    let session = SandboxSession::start(driver, policy, state.path(), "session-ui")
        .await
        .unwrap();
    session.stats().record(loom_sandbox_core::DenyKind::Read);
    session.stats().record(loom_sandbox_core::DenyKind::Network);
    let descriptor = session.footer_descriptor();
    assert_eq!(descriptor.slot, UiSlot::Footer);
    assert_eq!(
        descriptor.text,
        "[sandbox: mock | ws-write | net:deny | blocked: 2 (r:1 w:0 net:1)]"
    );

    let provider = session.ui_descriptors_provider();
    let (descriptors, _) = provider();
    assert_eq!(descriptors.len(), 1);
    assert_eq!(descriptors[0].slot, UiSlot::Footer);

    let spec = session.command_spec();
    assert_eq!(spec.descriptor.name, "sandbox");

    // Session orchestrator produces a working command spec and base tools config.
    let config = session.base_tools_config();
    assert!(config.file_backend.is_some());
    assert!(config.search_backend.is_some());
    assert!(config.shell_backend.is_some());

    // Direct footer helper respects mode/network labels.
    let readonly = sandbox_footer_descriptor(
        "seatbelt",
        &SandboxPolicy::read_only("/tmp/x"),
        &SandboxStats::new(),
    );
    assert!(
        readonly.text.contains("| ro | net:deny |"),
        "{}",
        readonly.text
    );

    session.destroy().await.unwrap();
}

#[tokio::test]
async fn mode_switch_propagates_to_shared_backends_and_footer() {
    use loom_tools::fs::FsWriteOptions;

    let ws = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let driver: Arc<dyn SandboxDriver> = Arc::new(MockDriver::new());
    let policy = SandboxPolicy::workspace_default(ws.path());
    let session = SandboxSession::start(driver, policy, state.path(), "shared-mode")
        .await
        .unwrap();

    // Backends obtained before the switch must observe the updated policy.
    let config = session.base_tools_config();
    let fs = config.file_backend.clone().expect("file backend");
    let target = ws.path().join("a.txt");
    fs.write_atomic(
        &target,
        b"ok",
        FsWriteOptions::new(ws.path(), "a.txt"),
        loom_core::CancellationToken::new(),
    )
    .await
    .unwrap();

    session
        .control()
        .execute("mode ro --confirm")
        .await
        .unwrap();
    assert_eq!(session.policy().mode, SandboxMode::ReadOnly);
    assert_eq!(session.control().policy().mode, SandboxMode::ReadOnly);
    assert!(
        session.footer_descriptor().text.contains("| ro |"),
        "{}",
        session.footer_descriptor().text
    );

    let err = fs
        .write_atomic(
            &target,
            b"blocked",
            FsWriteOptions::new(ws.path(), "a.txt"),
            loom_core::CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(
        err.message.contains("[sandbox-denied:write]"),
        "{}",
        err.message
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"ok");

    // Invalid domains are rejected; valid ones are recorded.
    assert!(
        session
            .control()
            .execute("net allow http://x")
            .await
            .is_err()
    );
    session
        .control()
        .execute("net allow Example.COM")
        .await
        .unwrap();
    assert_eq!(session.control().allowed_domains(), vec!["example.com"]);

    // Mode changes, including danger full access, are recorded.
    session
        .control()
        .execute("mode off --confirm")
        .await
        .unwrap();
    let records = session.audit().read_all().unwrap();
    assert!(
        records
            .iter()
            .any(|r| r.event == "mode_changed" && r.target.as_deref() == Some("off")),
        "{records:?}"
    );
    session.destroy().await.unwrap();
}

#[tokio::test]
async fn shared_overlay_tracks_mode_switch_and_preserves_base_restrictions() {
    use loom_runtime::PermissionOverlay;
    use loom_sandbox_core::DenyKind;

    let ws = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let driver: Arc<dyn SandboxDriver> = Arc::new(MockDriver::new());
    let session = SandboxSession::start(
        driver,
        SandboxPolicy::workspace_default(ws.path()),
        state.path(),
        "overlay-shared",
    )
    .await
    .unwrap();
    let overlay = session.permission_overlay();
    let safe = request("bash", serde_json::json!({"command": "ls"}));
    let ask = PermissionDecision::ask("tool `bash` requires approval");
    assert_eq!(
        overlay.overlay(&safe, ask.clone(), false),
        PermissionDecision::Allow
    );
    session.control().execute("strict on").await.unwrap();
    assert!(matches!(
        overlay.overlay(&safe, ask.clone(), false),
        PermissionDecision::Ask { .. }
    ));
    assert!(session.control().execute("strict maybe").await.is_err());
    session.control().execute("strict off").await.unwrap();
    assert_eq!(
        overlay.overlay(&safe, ask.clone(), false),
        PermissionDecision::Allow
    );

    let dangerous_base = PermissionDecision::ask("dangerous command: raw disk write with dd");
    assert!(matches!(
        overlay.overlay(&safe, dangerous_base.clone(), false),
        PermissionDecision::Ask { .. }
    ));

    let hard_deny = PermissionDecision::Deny {
        reason: "user rule".into(),
    };
    let escalate = request(
        "bash",
        serde_json::json!({"command": "echo hi", "escalate": true, "workdir": "/tmp"}),
    );
    assert_eq!(
        overlay.overlay(&escalate, hard_deny.clone(), false),
        hard_deny
    );
    match overlay.overlay(&escalate, ask.clone(), false) {
        PermissionDecision::Ask { reason, .. } => {
            assert!(reason.contains("UNSANDBOXED"), "{reason}");
            assert!(reason.contains("echo hi"), "{reason}");
            assert!(reason.contains("/tmp"), "{reason}");
        }
        other => panic!("expected escalation ask, got {other:?}"),
    }

    session
        .control()
        .execute("mode ro --confirm")
        .await
        .unwrap();
    assert!(matches!(
        overlay.overlay(&safe, ask, false),
        PermissionDecision::Ask { .. }
    ));
    let records = session.audit().read_all().unwrap();
    assert!(
        records.iter().any(|r| r.kind == Some(DenyKind::Escalation)),
        "{records:?}"
    );
    session.destroy().await.unwrap();
}

#[tokio::test]
async fn mode_switch_restores_default_denies_and_network_allowlist() {
    let ws = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let driver = Arc::new(MockDriver::new());
    let session = SandboxSession::start(
        driver.clone(),
        SandboxPolicy::danger_full_access(ws.path()),
        state.path(),
        "mode-normalize",
    )
    .await
    .unwrap();
    session
        .control()
        .execute("mode ws --confirm")
        .await
        .unwrap();
    assert!(
        matches!(
            session.policy().network,
            loom_sandbox_core::NetworkPolicy::Deny
        ),
        "leaving host-direct mode must restore fail-closed networking: {:?}",
        session.policy().network
    );
    let config = session.base_tools_config();
    let file_backend = config.file_backend.clone().unwrap();
    let err = file_backend
        .write_atomic(
            &ws.path().join(".git/HEAD"),
            b"x",
            loom_tools::fs::FsWriteOptions::new(ws.path(), ".git/HEAD"),
            loom_core::CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(err.message.contains("[sandbox-denied:write]"), "{err:?}");

    session
        .control()
        .execute("net allow example.com")
        .await
        .unwrap();
    assert_eq!(
        driver.network_allowlist("mode-normalize"),
        vec!["example.com".to_string()]
    );
    session
        .control()
        .execute("mode ro --confirm")
        .await
        .unwrap();
    assert_eq!(
        driver.network_allowlist("mode-normalize"),
        vec!["example.com".to_string()]
    );
    assert!(
        session.policy().env.is_denied("ANTHROPIC_API_KEY"),
        "normal modes must scrub host secrets"
    );
    session
        .control()
        .execute("mode off --confirm")
        .await
        .unwrap();
    assert!(
        !session.policy().env.is_denied("ANTHROPIC_API_KEY"),
        "host-direct mode must expose the real host environment"
    );
    session
        .control()
        .execute("mode ws --confirm")
        .await
        .unwrap();
    assert!(
        session.policy().env.is_denied("ANTHROPIC_API_KEY"),
        "switching back must restore host secret scrubbing"
    );
    session
        .control()
        .execute("mode off --confirm")
        .await
        .unwrap();
    let err = file_backend
        .write_atomic(
            &ws.path().join(".git/HEAD"),
            b"x",
            loom_tools::fs::FsWriteOptions::new(ws.path(), ".git/HEAD").with_create_parents(true),
            loom_core::CancellationToken::new(),
        )
        .await;
    assert!(err.is_ok(), "{err:?}");
    session.destroy().await.unwrap();
}

#[tokio::test]
async fn mode_off_cycle_restores_network_allowlist() {
    let ws = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let driver = Arc::new(MockDriver::new());
    let session = SandboxSession::start(
        driver.clone(),
        SandboxPolicy::workspace_default(ws.path()),
        state.path(),
        "mode-cycle",
    )
    .await
    .unwrap();
    session
        .control()
        .execute("net allow example.com")
        .await
        .unwrap();
    let original = session.policy().network.clone();
    session
        .control()
        .execute("mode off --confirm")
        .await
        .unwrap();
    assert!(matches!(
        session.policy().network,
        loom_sandbox_core::NetworkPolicy::Allow
    ));
    session
        .control()
        .execute("mode ws --confirm")
        .await
        .unwrap();
    assert_eq!(session.policy().network, original);
    assert_eq!(
        driver.network_allowlist("mode-cycle"),
        vec!["example.com".to_string()]
    );
    session.destroy().await.unwrap();
}

#[tokio::test]
async fn mode_off_cycle_preserves_custom_deny_paths() {
    let ws = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let driver = Arc::new(MockDriver::new());
    let custom_read = ws.path().join("private");
    let custom_write = ws.path().join("readonly");
    let policy = SandboxPolicy::workspace_default(ws.path())
        .with_deny_read_path(custom_read.clone())
        .with_deny_write_path(custom_write.clone());
    let session = SandboxSession::start(driver, policy, state.path(), "mode-off-custom")
        .await
        .unwrap();
    let original = session.policy();
    assert!(original.deny_read_paths.len() > 2);
    assert!(original.deny_write_paths.len() > 3);
    session
        .control()
        .execute("mode off --confirm")
        .await
        .unwrap();
    assert!(!session.policy().is_read_denied(&custom_read));
    session
        .control()
        .execute("mode ws --confirm")
        .await
        .unwrap();
    let restored = session.policy();
    assert_eq!(restored.deny_read_paths, original.deny_read_paths);
    assert_eq!(restored.deny_write_paths, original.deny_write_paths);
    assert!(restored.check_read(&custom_read).is_err());
    assert!(restored.check_write(&custom_write.join("x")).is_err());
    session.destroy().await.unwrap();
}

#[tokio::test]
async fn footer_reflects_session_dynamic_allowlist_entries() {
    let ws = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let driver: Arc<dyn SandboxDriver> = Arc::new(MockDriver::new());
    let session = SandboxSession::start(
        driver,
        SandboxPolicy::workspace_default(ws.path()),
        state.path(),
        "footer-session-net",
    )
    .await
    .unwrap();
    session
        .control()
        .execute("net allow Example.COM.")
        .await
        .unwrap();
    let text = session.footer_descriptor().text;
    assert!(
        text.contains("net:allowlist(1)"),
        "session allowlist must be counted in footer: {text}"
    );
    let provider = session.ui_descriptors_provider();
    let (descriptors, _) = provider();
    assert!(
        descriptors[0].text.contains("net:allowlist(1)"),
        "{}",
        descriptors[0].text
    );

    // Static + session entries are deduplicated in the footer count.
    let policy = SandboxPolicy::workspace_default(ws.path()).with_network(
        loom_sandbox_core::NetworkPolicy::Allowlist {
            domains: vec!["example.com".into(), "static.example".into()],
            dynamic_approval: false,
        },
    );
    let text = loom_sandbox_loom::sandbox_status_text_with_domains(
        "mock",
        &policy,
        &SandboxStats::new(),
        &["example.com".into(), "dynamic.example".into()],
    );
    assert!(text.contains("net:allowlist(3)"), "{text}");
    session.destroy().await.unwrap();
}

#[tokio::test]
async fn failed_rebuild_and_rollback_leaves_shared_handle_empty() {
    use loom_sandbox_core::{
        ExecEvent, ExecOutcome, ExecSpec, FsMetadata, SandboxError, SandboxHandle,
    };

    struct FlakyDriver {
        fail_prepare: std::sync::atomic::AtomicBool,
        destroyed: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl SandboxDriver for FlakyDriver {
        fn name(&self) -> &'static str {
            "flaky"
        }
        async fn probe(&self) -> Result<(), SandboxError> {
            Ok(())
        }
        async fn prepare_session(
            &self,
            session_id: &str,
            _policy: &SandboxPolicy,
        ) -> Result<SandboxHandle, SandboxError> {
            if self.fail_prepare.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(SandboxError::execution("prepare exploded"));
            }
            Ok(SandboxHandle {
                session_id: session_id.to_string(),
                driver_name: self.name().to_string(),
            })
        }
        async fn exec(
            &self,
            _handle: &SandboxHandle,
            _spec: ExecSpec,
            _cancel: loom_core::CancellationToken,
            _on_output: &mut (dyn FnMut(ExecEvent) + Send),
        ) -> Result<ExecOutcome, SandboxError> {
            Ok(ExecOutcome::exited(Some(0)))
        }
        async fn fs_read(
            &self,
            _handle: &SandboxHandle,
            _path: &std::path::Path,
            _cancel: loom_core::CancellationToken,
        ) -> Result<Vec<u8>, SandboxError> {
            Err(SandboxError::Unavailable("unused".into()))
        }
        async fn fs_write_atomic(
            &self,
            _handle: &SandboxHandle,
            _path: &std::path::Path,
            _bytes: &[u8],
            _cancel: loom_core::CancellationToken,
        ) -> Result<(), SandboxError> {
            Err(SandboxError::Unavailable("unused".into()))
        }
        async fn fs_metadata(
            &self,
            _handle: &SandboxHandle,
            _path: &std::path::Path,
            _cancel: loom_core::CancellationToken,
        ) -> Result<FsMetadata, SandboxError> {
            Err(SandboxError::Unavailable("unused".into()))
        }
        async fn destroy(&self, _handle: &SandboxHandle) -> Result<(), SandboxError> {
            self.destroyed
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    let ws = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let driver = Arc::new(FlakyDriver {
        fail_prepare: std::sync::atomic::AtomicBool::new(false),
        destroyed: std::sync::atomic::AtomicUsize::new(0),
    });
    let session = SandboxSession::start(
        driver.clone(),
        SandboxPolicy::workspace_default(ws.path()),
        state.path(),
        "flaky-control",
    )
    .await
    .unwrap();
    driver
        .fail_prepare
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let err = session
        .control()
        .execute("mode ro --confirm")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("prepare exploded"), "{err}");
    assert!(
        session.control().session_handle().is_none(),
        "control handle must be cleared when rollback also fails"
    );

    // The shell must not keep executing against a stale handle: clearing the
    // shared slot forces both surfaces to observe the same empty state.
    use loom_tools::shell::{ShellBackend, ShellExecRequest};
    let shell = session.shell_backend();
    fn sink(_stream: loom_tools::shell::ShellStream, _text: &str) {}
    let mut sink = sink;
    let err = shell
        .exec(
            ShellExecRequest {
                command: "echo hi".into(),
                workdir: ws.path().to_path_buf(),
                timeout: None,
            },
            loom_core::CancellationToken::new(),
            &mut sink,
        )
        .await
        .unwrap_err();
    assert!(err.contains("prepare exploded"), "{err}");
    let _ = session.destroy().await;
}

#[tokio::test]
async fn rebuild_rollback_and_reprepare_keep_denial_observer_registered() {
    use loom_sandbox_core::{
        DenialObserver, DenyKind, ExecEvent, ExecOutcome, ExecSpec, SandboxError, SandboxHandle,
    };

    struct ObservingDriver {
        observers: std::sync::Mutex<std::collections::HashMap<String, Arc<dyn DenialObserver>>>,
        fail_next_prepare: std::sync::atomic::AtomicBool,
    }

    impl ObservingDriver {
        fn emit_network_denial(&self, session_id: &str) {
            if let Some(observer) = self.observers.lock().unwrap().get(session_id).cloned() {
                observer.on_denial(DenyKind::Network, "blocked.example", "proxy denied");
            }
        }
    }

    #[async_trait]
    impl SandboxDriver for ObservingDriver {
        fn name(&self) -> &'static str {
            "observing"
        }
        async fn probe(&self) -> Result<(), SandboxError> {
            Ok(())
        }
        async fn prepare_session(
            &self,
            session_id: &str,
            _policy: &SandboxPolicy,
        ) -> Result<SandboxHandle, SandboxError> {
            if self
                .fail_next_prepare
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(SandboxError::execution("transient prepare failure"));
            }
            Ok(SandboxHandle {
                session_id: session_id.to_string(),
                driver_name: self.name().to_string(),
            })
        }
        async fn exec(
            &self,
            _handle: &SandboxHandle,
            _spec: ExecSpec,
            _cancel: loom_core::CancellationToken,
            _on_output: &mut (dyn FnMut(ExecEvent) + Send),
        ) -> Result<ExecOutcome, SandboxError> {
            Ok(ExecOutcome::exited(Some(0)))
        }
        async fn set_network_allowlist(
            &self,
            _handle: &SandboxHandle,
            _domains: &[String],
        ) -> Result<(), SandboxError> {
            Ok(())
        }
        fn set_denial_observer(&self, session_id: &str, observer: Arc<dyn DenialObserver>) {
            self.observers
                .lock()
                .unwrap()
                .insert(session_id.to_string(), observer);
        }
        async fn destroy(&self, handle: &SandboxHandle) -> Result<(), SandboxError> {
            // Mirror SeatbeltDriver/BubblewrapDriver cleanup on destroy.
            self.observers.lock().unwrap().remove(&handle.session_id);
            Ok(())
        }
    }

    let ws = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let driver = Arc::new(ObservingDriver {
        observers: std::sync::Mutex::new(std::collections::HashMap::new()),
        fail_next_prepare: std::sync::atomic::AtomicBool::new(false),
    });
    let session = SandboxSession::start(
        driver.clone(),
        SandboxPolicy::workspace_default(ws.path()),
        state.path(),
        "observer-rebuild",
    )
    .await
    .unwrap();

    // Promoting Deny -> Allowlist destroys and rebuilds the session.
    session
        .control()
        .execute("net allow example.com")
        .await
        .unwrap();
    driver.emit_network_denial("observer-rebuild");
    assert_eq!(session.stats().network(), 1);
    assert!(
        session.footer_descriptor().text.contains("net:1"),
        "{}",
        session.footer_descriptor().text
    );

    // Failed rebuild triggers destroy + restore_policy_session rollback.
    driver
        .fail_next_prepare
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(
        session
            .control()
            .execute("mode ro --confirm")
            .await
            .is_err()
    );
    driver.emit_network_denial("observer-rebuild");
    assert_eq!(session.stats().network(), 2);
    assert!(
        session.footer_descriptor().text.contains("net:2"),
        "{}",
        session.footer_descriptor().text
    );

    // Explicit shell destroy followed by lazy prepare re-registers observer.
    let shell = session.shell_backend();
    shell.destroy().await.unwrap();
    shell.prepare().await.unwrap();
    driver.emit_network_denial("observer-rebuild");
    assert_eq!(session.stats().network(), 3);
    assert!(
        session.footer_descriptor().text.contains("net:3"),
        "{}",
        session.footer_descriptor().text
    );

    session.destroy().await.unwrap();
}
