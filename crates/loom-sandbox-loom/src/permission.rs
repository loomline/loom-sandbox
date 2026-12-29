//! Sandbox-aware permission overlay and unsandboxed escalation guards.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use loom_core::{ApprovalMode, PermissionDecision, PermissionRequest};
use loom_runtime::PermissionOverlay;
use loom_sandbox_core::{
    AuditLog, AuditRecord, DenyKind, NetworkPolicy, SandboxMode, SandboxPolicy, normalize_lexical,
};

use crate::path_policy::{SandboxPathPolicy, SharedPolicy};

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

fn base_reason_is_restriction(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    lower.starts_with("dangerous command")
        || lower.starts_with("protected path")
        || lower.starts_with("target path")
        || lower.starts_with("path `")
        || lower.starts_with("working directory")
}

fn targets_protected_path(policy: &SandboxPolicy, request: &PermissionRequest) -> bool {
    let write_tool = matches!(request.tool_name.as_str(), "write" | "edit");
    let read_tool = matches!(request.tool_name.as_str(), "read" | "glob" | "grep");
    let path_policy = SandboxPathPolicy::new(policy.clone());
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
            if write_tool && path_policy.check_write(&candidate).is_err() {
                return true;
            }
            if read_tool && path_policy.check_read(&candidate).is_err() {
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
            if path_policy.check_read(&candidate).is_err() {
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
    policy: SharedPolicy,
    strict: bool,
    strict_flag: Option<Arc<AtomicBool>>,
    audit: Option<Arc<AuditLog>>,
}

impl SandboxPermissionOverlay {
    pub fn new(policy: SandboxPolicy) -> Self {
        Self::with_shared_policy(SharedPolicy::new(policy))
    }

    pub fn with_shared_policy(policy: SharedPolicy) -> Self {
        Self {
            policy,
            strict: false,
            strict_flag: None,
            audit: None,
        }
    }

    /// Switch between permissive sandbox overlay (false) and strict base-policy
    /// approval mode (true).
    pub fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    /// Share a live strict-mode toggle with `/sandbox strict` control state.
    pub fn with_strict_flag(mut self, flag: Arc<AtomicBool>) -> Self {
        self.strict_flag = Some(flag);
        self
    }

    pub fn with_audit(mut self, audit: Arc<AuditLog>) -> Self {
        self.audit = Some(audit);
        self
    }

    pub fn is_strict(&self) -> bool {
        self.strict_flag
            .as_ref()
            .map(|flag| flag.load(Ordering::Relaxed))
            .unwrap_or(self.strict)
    }

    pub fn policy(&self) -> SandboxPolicy {
        self.policy.snapshot()
    }

    fn auto_allow_eligible(&self, policy: &SandboxPolicy) -> bool {
        !self.is_strict()
            && policy.mode == SandboxMode::WorkspaceWrite
            && !matches!(policy.network, NetworkPolicy::Allow)
    }
}

impl PermissionOverlay for SandboxPermissionOverlay {
    fn overlay(
        &self,
        request: &PermissionRequest,
        base: PermissionDecision,
        base_has_matching_rule: bool,
    ) -> PermissionDecision {
        match &base {
            PermissionDecision::Deny { .. }
            | PermissionDecision::UserRejected { .. }
            | PermissionDecision::TimedOut { .. } => return base,
            _ => {}
        }
        if is_escalation_request(request) {
            let command = request
                .arguments
                .get("command")
                .and_then(|value| value.as_str())
                .unwrap_or("<unknown>");
            let workdir = request
                .arguments
                .get("workdir")
                .or_else(|| request.arguments.get("cwd"))
                .and_then(|value| value.as_str())
                .unwrap_or("<workspace>");
            let reason = format!(
                "{UNSANDBOXED_REASON_PREFIX} escalation: tool `{}` will run on the host outside the sandbox; command: {command}; workdir: {workdir}; single approval only",
                request.tool_name
            );
            if let Some(audit) = &self.audit {
                let _ = audit.append(
                    AuditRecord::now(audit.session_id(), "escalation_requested")
                        .with_kind(DenyKind::Escalation)
                        .with_target(request.tool_name.clone())
                        .with_detail(reason.clone()),
                );
            }
            return PermissionDecision::ask_with_mode(reason, ApprovalMode::UserOnce);
        }
        if base_has_matching_rule {
            return base;
        }
        match base {
            PermissionDecision::Allow => base,
            PermissionDecision::Deny { .. }
            | PermissionDecision::UserRejected { .. }
            | PermissionDecision::TimedOut { .. } => base,
            PermissionDecision::Ask {
                reason,
                approval_mode,
                execution_scope,
                execution_scope_label,
            } => {
                let ask = PermissionDecision::Ask {
                    reason,
                    approval_mode,
                    execution_scope,
                    execution_scope_label,
                };
                let reason = match &ask {
                    PermissionDecision::Ask { reason, .. } => reason.as_str(),
                    _ => unreachable!("ask was just constructed"),
                };
                let policy = self.policy.snapshot();
                if !self.auto_allow_eligible(&policy) {
                    return ask;
                }
                if base_reason_is_restriction(reason) {
                    return ask;
                }
                let safe_tool = matches!(
                    request.tool_name.as_str(),
                    "read" | "glob" | "grep" | "write" | "edit" | "bash"
                );
                if !safe_tool
                    || is_dangerous_bash(request)
                    || targets_protected_path(&policy, request)
                {
                    return ask;
                }
                if request.tool_name == "read"
                    && request
                        .arguments
                        .get("path")
                        .or_else(|| request.arguments.get("file_path"))
                        .and_then(|v| v.as_str())
                        .is_some_and(|p| policy.is_read_denied(std::path::Path::new(p)))
                {
                    return ask;
                }
                PermissionDecision::Allow
            }
        }
    }
}
