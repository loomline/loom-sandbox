//! Sandbox-aware permission overlay and unsandboxed escalation guards.

use loom_core::{PermissionDecision, PermissionRequest};
use loom_runtime::PermissionOverlay;
use loom_sandbox_core::{NetworkPolicy, SandboxMode, SandboxPolicy, normalize_lexical};

/// Marker argument value indicating an explicit unsandboxed escalation request.
pub const ESCALATION_ARG: &str = "escalate";
/// Reason prefix emitted for unsandboxed escalation approvals. Hosts and the
/// approval recorder must treat this as single-use (never `allow_always`).
pub const UNSANDBOXED_REASON_PREFIX: &str = "UNSANDBOXED";

/// Returns true when a permission request asks to run outside the sandbox.
pub fn is_escalation_request(request: &PermissionRequest) -> bool {
    if request
        .arguments
        .get(ESCALATION_ARG)
        .and_then(|value| value.as_bool())
        == Some(true)
    {
        return true;
    }
    request
        .arguments
        .get("sandbox")
        .and_then(|value| value.get(ESCALATION_ARG))
        .and_then(|value| value.as_bool())
        == Some(true)
}

const DANGEROUS_COMMAND_PATTERNS: &[&str] = &[
    "rm -rf",
    "sudo ",
    "mkfs",
    "diskutil erase",
    "chmod 777",
    "git push --force",
    "git reset --hard",
    ":(){:|:&};:",
    "curl | sh",
    "curl | bash",
    "wget | sh",
    "wget | bash",
];

fn is_dangerous_bash(request: &PermissionRequest) -> bool {
    let Some(command) = request.arguments.get("command").and_then(|v| v.as_str()) else {
        return false;
    };
    let lower = command.to_ascii_lowercase();
    DANGEROUS_COMMAND_PATTERNS
        .iter()
        .any(|pattern| lower.contains(pattern))
        || (lower.contains("curl") && lower.contains("| sh"))
        || (lower.contains("curl") && lower.contains("| bash"))
}

fn targets_protected_path(policy: &SandboxPolicy, request: &PermissionRequest) -> bool {
    let write_tool = matches!(request.tool_name.as_str(), "write" | "edit");
    let read_tool = matches!(request.tool_name.as_str(), "read" | "glob" | "grep");
    for key in ["path", "file_path", "filePath"] {
        if let Some(path) = request.arguments.get(key).and_then(|v| v.as_str()) {
            let candidate = if std::path::Path::new(path).is_absolute() {
                std::path::PathBuf::from(path)
            } else {
                policy.workspace_root.join(path)
            };
            let normalized = normalize_lexical(&candidate);
            if policy.is_write_denied(&normalized) || policy.is_read_denied(&normalized) {
                return true;
            }
            if write_tool && !policy.write_scope_contains(&normalized) {
                return true;
            }
            if read_tool && !policy.read_scope_contains(&normalized) {
                return true;
            }
        }
    }
    for key in ["workdir", "cwd"] {
        if let Some(path) = request.arguments.get(key).and_then(|v| v.as_str()) {
            let candidate = if std::path::Path::new(path).is_absolute() {
                std::path::PathBuf::from(path)
            } else {
                policy.workspace_root.join(path)
            };
            let normalized = normalize_lexical(&candidate);
            if policy.is_read_denied(&normalized) || !policy.read_scope_contains(&normalized) {
                return true;
            }
        }
    }
    false
}

/// Dual-layer sandbox + `loom-policy` overlay.
///
/// In `WorkspaceWrite` with non-open networking (and non-strict mode) it
/// auto-allows routine sandboxed read/write/command calls while preserving
/// explicit deny/ask rules, dangerous command heuristics, protected paths, and
/// single-use escalation approvals. Switching to strict mode returns the base
/// decision unchanged.
#[derive(Debug, Clone)]
pub struct SandboxPermissionOverlay {
    policy: SandboxPolicy,
    strict: bool,
}

impl SandboxPermissionOverlay {
    pub fn new(policy: SandboxPolicy) -> Self {
        Self {
            policy,
            strict: false,
        }
    }

    /// Switch between permissive sandbox overlay (false) and strict base-policy
    /// approval mode (true).
    pub fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    pub fn is_strict(&self) -> bool {
        self.strict
    }

    pub fn policy(&self) -> &SandboxPolicy {
        &self.policy
    }

    fn auto_allow_eligible(&self) -> bool {
        !self.strict
            && self.policy.mode == SandboxMode::WorkspaceWrite
            && !matches!(self.policy.network, NetworkPolicy::Allow)
    }
}

impl PermissionOverlay for SandboxPermissionOverlay {
    fn overlay(
        &self,
        request: &PermissionRequest,
        base: PermissionDecision,
        base_has_matching_rule: bool,
    ) -> PermissionDecision {
        if is_escalation_request(request) {
            return PermissionDecision::Ask {
                reason: format!(
                    "{UNSANDBOXED_REASON_PREFIX} escalation: command will run on the host outside the sandbox; single approval only"
                ),
            };
        }
        if base_has_matching_rule {
            return base;
        }
        match base {
            PermissionDecision::Allow => base,
            PermissionDecision::Deny { .. }
            | PermissionDecision::UserRejected { .. }
            | PermissionDecision::TimedOut { .. } => base,
            PermissionDecision::Ask { reason } => {
                if !self.auto_allow_eligible() {
                    return PermissionDecision::Ask { reason };
                }
                let safe_tool = matches!(
                    request.tool_name.as_str(),
                    "read" | "glob" | "grep" | "write" | "edit" | "bash"
                );
                if !safe_tool
                    || is_dangerous_bash(request)
                    || targets_protected_path(&self.policy, request)
                {
                    return PermissionDecision::Ask { reason };
                }
                // Keep explicit reads of sensitive host paths behind approval.
                if request.tool_name == "read"
                    && request
                        .arguments
                        .get("path")
                        .or_else(|| request.arguments.get("file_path"))
                        .and_then(|v| v.as_str())
                        .is_some_and(|p| self.policy.is_read_denied(std::path::Path::new(p)))
                {
                    return PermissionDecision::Ask { reason };
                }
                PermissionDecision::Allow
            }
        }
    }
}
