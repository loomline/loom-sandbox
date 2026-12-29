//! TUI footer status descriptor for the active sandbox session.

use loom_sandbox_core::{NetworkPolicy, SandboxMode, SandboxPolicy};
use loom_ui_contract::{UiDescriptor, UiDescriptorLevel, UiSlot};

use crate::stats::SandboxStats;

/// Render the footer text:
/// `[sandbox: seatbelt | ws-write | net:deny | blocked: 2 (r:1 w:0 net:1)]`.
pub fn sandbox_status_text(
    driver_name: &str,
    policy: &SandboxPolicy,
    stats: &SandboxStats,
) -> String {
    let mode = match policy.mode {
        SandboxMode::ReadOnly => "ro",
        SandboxMode::WorkspaceWrite => "ws-write",
        SandboxMode::DangerFullAccess => "off",
    };
    let network = match &policy.network {
        NetworkPolicy::Deny => "deny".to_string(),
        NetworkPolicy::Allow => "allow".to_string(),
        NetworkPolicy::Allowlist { domains, .. } => format!("allowlist({})", domains.len()),
    };
    format!(
        "[sandbox: {driver_name} | {mode} | net:{network} | blocked: {}]",
        stats.footer_count()
    )
}

/// Declarative footer descriptor for TUI hosts.
pub fn sandbox_footer_descriptor(
    driver_name: &str,
    policy: &SandboxPolicy,
    stats: &SandboxStats,
) -> UiDescriptor {
    let level = match policy.mode {
        SandboxMode::DangerFullAccess => UiDescriptorLevel::Warning,
        SandboxMode::ReadOnly => UiDescriptorLevel::Info,
        SandboxMode::WorkspaceWrite => UiDescriptorLevel::Success,
    };
    UiDescriptor {
        extension: "loom-sandbox".to_string(),
        id: "sandbox-status".to_string(),
        slot: UiSlot::Footer,
        text: sandbox_status_text(driver_name, policy, stats),
        title: Some("Sandbox".to_string()),
        detail: Some(format!("workspace: {}", policy.workspace_root.display())),
        level: Some(level),
        progress: None,
        custom_type: None,
        ephemeral: false,
        ttl_ms: None,
        lines: Vec::new(),
    }
}

/// Build a `HostUiDescriptorsProvider` publishing the live sandbox footer state.
pub fn sandbox_ui_descriptors_provider(
    control: std::sync::Arc<crate::command::SandboxControl>,
) -> loom_runtime::HostUiDescriptorsProvider {
    std::sync::Arc::new(move || {
        let descriptor =
            sandbox_footer_descriptor(control.driver_name(), &control.policy(), &control.stats());
        (vec![descriptor], Vec::new())
    })
}
