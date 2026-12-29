//! Local HTTP/CONNECT + SOCKS5 filtering proxy, dynamic domain approval, and
//! Credential Injection Proxy for `loom-sandbox`.

pub mod approval;
pub mod ca;
pub mod creds;
pub mod server;

pub use approval::{
    DenyAllBroker, NetworkApprovalBroker, NetworkApprovalBrokerFn, NetworkApprovalDecision,
    NetworkApprovalRequest,
};
pub use ca::{SessionCa, upstream_client_config};
pub use creds::{ActiveCredential, CredentialStore, host_allowed};
pub use loom_sandbox_core::CredentialBinding;
pub use server::{ProxyConfig, ProxyHandle, start_proxy};
