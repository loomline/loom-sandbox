//! `loom-harness` integration adapters: sandboxed FS/search/shell backends,
//! permission overlay, approval recorder guard, `/sandbox` command, and TUI
//! status descriptors.

pub mod approval;
pub mod command;
pub mod contributor;
pub mod driver_fs;
pub mod network_bridge;
pub mod path_policy;
pub mod permission;
pub mod sandbox_fs;
pub mod sandbox_search;
pub mod sandbox_shell;
pub mod session;
pub mod stats;
pub mod task;
pub mod ui;

pub use approval::{SandboxApprovalRecorder, requires_single_approval};
pub use command::{SandboxControl, sandbox_command_spec};
pub use contributor::{
    AttachedSandboxBackends, SandboxContributor, SandboxDriverFactory, SlotUserInputBroker,
};
pub use driver_fs::{DriverFsBackend, DriverSearchBackend};
pub use network_bridge::UserInputNetworkBroker;
pub use path_policy::{
    SandboxPathPolicy, SharedPolicy, canonicalize_preserving_final, canonicalize_with_missing,
};
pub use permission::{
    ESCALATION_ARG, SandboxPermissionOverlay, UNSANDBOXED_REASON_PREFIX, is_escalation_request,
};
pub use sandbox_fs::SandboxFsBackend;
pub use sandbox_search::SandboxSearchBackend;
pub use sandbox_shell::{EscalationTicket, SandboxShellBackend, SharedHandle, default_policy};
pub use session::SandboxSession;
pub use stats::SandboxStats;
pub use task::{SandboxTaskBackend, SandboxTaskPayload};
pub use ui::{
    sandbox_footer_descriptor, sandbox_footer_descriptor_with_domains, sandbox_status_text,
    sandbox_status_text_with_domains, sandbox_ui_descriptors_provider,
};

use async_trait::async_trait;
use loom_core::CancellationToken;
use loom_sandbox_core::SandboxPolicy;
use loom_tools::shell::{ShellBackend, ShellExecOutput, ShellExecRequest, ShellOutputSink};

#[derive(Debug, Default)]
struct FailClosedShellBackend;

#[async_trait]
impl ShellBackend for FailClosedShellBackend {
    async fn exec(
        &self,
        _request: ShellExecRequest,
        _cancel: CancellationToken,
        _on_output: ShellOutputSink<'_>,
    ) -> Result<ShellExecOutput, String> {
        Err("sandbox shell backend unavailable: use SandboxSession::base_tools_config or attach a SandboxShellBackend".into())
    }
}

/// Build a complete set of sandboxed base-tool backends for one session.
pub fn sandbox_base_tools_config(
    policy: SandboxPolicy,
    stats: std::sync::Arc<SandboxStats>,
    audit: std::sync::Arc<loom_sandbox_core::AuditLog>,
) -> loom_tools::BaseToolsConfig {
    loom_tools::BaseToolsConfig::new()
        .with_workspace_confinement(true)
        .with_file_backend(std::sync::Arc::new(
            SandboxFsBackend::new(policy.clone())
                .with_stats(std::sync::Arc::clone(&stats))
                .with_audit(std::sync::Arc::clone(&audit)),
        ))
        .with_search_backend(std::sync::Arc::new(
            SandboxSearchBackend::new(policy)
                .with_stats(stats)
                .with_audit(audit),
        ))
        .with_shell_backend(std::sync::Arc::new(FailClosedShellBackend))
}
