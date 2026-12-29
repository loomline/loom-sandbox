//! Dynamic domain approval broker contract for the filtering proxy.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

/// Decision returned by a host approval broker for an unknown outbound domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkApprovalDecision {
    AllowOnce,
    AllowSession,
    Deny,
}

/// Structured approval request presented to the host UI/broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkApprovalRequest {
    pub session_id: String,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

/// Host broker deciding outbound domain access (`AllowOnce` / `AllowSession` / `Deny`).
///
/// Kept independent from `loom_core::PermissionBroker` by design.
#[async_trait]
pub trait NetworkApprovalBroker: Send + Sync {
    async fn request_approval(
        &self,
        request: NetworkApprovalRequest,
    ) -> Result<NetworkApprovalDecision, String>;
}

/// Closure-backed broker adapter for tests and embedders.
pub struct NetworkApprovalBrokerFn<F>(pub F);

#[async_trait]
impl<F> NetworkApprovalBroker for NetworkApprovalBrokerFn<F>
where
    F: Fn(NetworkApprovalRequest) -> NetworkApprovalDecision + Send + Sync,
{
    async fn request_approval(
        &self,
        request: NetworkApprovalRequest,
    ) -> Result<NetworkApprovalDecision, String> {
        Ok((self.0)(request))
    }
}

/// Broker that always denies; used as the fail-closed default for non-interactive paths.
#[derive(Debug, Default)]
pub struct DenyAllBroker;

#[async_trait]
impl NetworkApprovalBroker for DenyAllBroker {
    async fn request_approval(
        &self,
        _request: NetworkApprovalRequest,
    ) -> Result<NetworkApprovalDecision, String> {
        Ok(NetworkApprovalDecision::Deny)
    }
}
