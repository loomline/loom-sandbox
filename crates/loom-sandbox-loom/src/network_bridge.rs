//! Bridges the proxy's `NetworkApprovalBroker` onto the harness `UserInputBroker`.

use std::sync::Arc;

use async_trait::async_trait;
use loom_core::UserInputBroker;
use loom_sandbox_proxy::{NetworkApprovalBroker, NetworkApprovalDecision, NetworkApprovalRequest};

/// Approval broker presenting domain requests through the host interactive UI
/// channel (`UserInputBroker`). Fail-closed on any error or unrecognized answer.
pub struct UserInputNetworkBroker {
    user_input: Arc<dyn UserInputBroker>,
}

impl UserInputNetworkBroker {
    pub fn new(user_input: Arc<dyn UserInputBroker>) -> Self {
        Self { user_input }
    }
}

#[async_trait]
impl NetworkApprovalBroker for UserInputNetworkBroker {
    async fn request_approval(
        &self,
        request: NetworkApprovalRequest,
    ) -> Result<NetworkApprovalDecision, String> {
        let prompt = format!(
            "[sandbox] Allow outbound connection to {}:{}{}?",
            request.host,
            request.port,
            request
                .context
                .as_deref()
                .map(|ctx| format!(" (context: {ctx})"))
                .unwrap_or_default()
        );
        let options = vec![
            "Allow once".to_string(),
            "Allow for session".to_string(),
            "Deny".to_string(),
        ];
        let answer = self
            .user_input
            .request_user_input_with_options(&prompt, &options)
            .await
            .map_err(|err| err.to_string())?;
        Ok(parse_decision(&answer))
    }
}

fn parse_decision(answer: &str) -> NetworkApprovalDecision {
    let normalized = answer.trim().to_ascii_lowercase();
    if normalized == "allow for session"
        || normalized == "session"
        || normalized == "allow_session"
        || normalized == "2"
    {
        NetworkApprovalDecision::AllowSession
    } else if normalized == "allow once"
        || normalized == "once"
        || normalized == "allow_once"
        || normalized == "1"
        || normalized == "yes"
        || normalized == "allow"
    {
        NetworkApprovalDecision::AllowOnce
    } else {
        NetworkApprovalDecision::Deny
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_answers_fail_closed() {
        assert_eq!(parse_decision("whatever"), NetworkApprovalDecision::Deny);
        assert_eq!(
            parse_decision("Allow once"),
            NetworkApprovalDecision::AllowOnce
        );
        assert_eq!(
            parse_decision("Allow for session"),
            NetworkApprovalDecision::AllowSession
        );
    }
}
