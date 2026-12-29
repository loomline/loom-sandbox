//! Local HTTP/CONNECT + SOCKS5 filtering proxy, dynamic domain approval,
//! and Credential Injection Proxy for `loom-sandbox`.

use serde::{Deserialize, Serialize};

/// Decision returned by a host approval broker for an unknown outbound domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkApprovalDecision {
    AllowOnce,
    AllowSession,
    Deny,
}

/// Mapping from a sandbox placeholder token to a real credential injected only for allowlisted hosts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialBinding {
    pub env_var: String,
    pub placeholder: String,
    pub allowed_hosts: Vec<String>,
}
