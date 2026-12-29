//! Approval recorder guard preventing `allow_always` persistence for
//! unsandboxed escalation approvals.

use std::sync::Arc;

use loom_app_server::{ApprovalRecorder, RememberedApproval};
use loom_core::interaction::{InteractionKind, PendingInteraction};
use loom_core::{ErrorKind, LoomError};

use crate::permission::UNSANDBOXED_REASON_PREFIX;

/// True when a pending approval is an unsandboxed escalation that must only be
/// approved once (never remembered as `allow_always`).
pub fn requires_single_approval(interaction: &PendingInteraction) -> bool {
    if let InteractionKind::ToolApproval {
        reason, arguments, ..
    } = &interaction.kind
    {
        if reason
            .as_deref()
            .is_some_and(reason_text_requires_single_approval)
        {
            return true;
        }
        if arguments.get("escalate").and_then(|v| v.as_bool()) == Some(true) {
            return true;
        }
        if arguments
            .get("sandbox")
            .and_then(|v| v.get("escalate"))
            .and_then(|v| v.as_bool())
            == Some(true)
        {
            return true;
        }
    }
    false
}

fn reason_text_requires_single_approval(reason: &str) -> bool {
    reason
        .to_ascii_uppercase()
        .contains(UNSANDBOXED_REASON_PREFIX)
}

/// Wrapping recorder that refuses to persist `allow_always` rules for
/// unsandboxed escalation interactions while delegating everything else.
pub struct SandboxApprovalRecorder {
    inner: Arc<dyn ApprovalRecorder>,
}

impl SandboxApprovalRecorder {
    pub fn new(inner: Arc<dyn ApprovalRecorder>) -> Self {
        Self { inner }
    }
}

impl ApprovalRecorder for SandboxApprovalRecorder {
    fn remember_tool_approval(
        &self,
        interaction: &PendingInteraction,
    ) -> Result<Arc<dyn RememberedApproval>, LoomError> {
        if requires_single_approval(interaction) {
            return Err(LoomError::new(
                ErrorKind::InvalidRequest,
                "UNSANDBOXED escalation approvals cannot be persisted (allow_always unavailable)",
            ));
        }
        self.inner.remember_tool_approval(interaction)
    }

    fn remember_tool_approval_with_scope(
        &self,
        interaction: &PendingInteraction,
        scope: &loom_core::GrantScope,
    ) -> Result<Arc<dyn RememberedApproval>, LoomError> {
        if requires_single_approval(interaction) {
            return Err(LoomError::new(
                ErrorKind::InvalidRequest,
                "UNSANDBOXED escalation approvals cannot be persisted (allow_always unavailable)",
            ));
        }
        self.inner
            .remember_tool_approval_with_scope(interaction, scope)
    }

    fn always_allow_unavailable_reason(&self, interaction: &PendingInteraction) -> Option<String> {
        if requires_single_approval(interaction) {
            return Some(
                "UNSANDBOXED escalation can only be approved once; allow_always is disabled"
                    .to_string(),
            );
        }
        self.inner.always_allow_unavailable_reason(interaction)
    }
}
