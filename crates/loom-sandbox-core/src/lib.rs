//! Core policy model, driver trait, fail-closed errors, and audit records for `loom-sandbox`.

use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Isolation mode for filesystem writes inside a sandbox session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxMode {
    ReadOnly,
    WorkspaceWrite,
    DangerFullAccess,
}

/// Strategy for exposing the host workspace into a container or micro-VM sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceMountMode {
    BindMount,
    IsolatedCopy,
    Overlay,
}

/// Outbound network policy enforced by OS proxies or container/OpenSandbox egress gateways.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum NetworkPolicy {
    Deny,
    Allow,
    Allowlist {
        domains: Vec<String>,
        #[serde(default)]
        dynamic_approval: bool,
    },
}

/// Environment variable scrubbing and placeholder credential binding policy.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EnvPolicy {
    pub allow_vars: Vec<String>,
    pub deny_patterns: Vec<String>,
}

/// Resource ceilings applied to sandboxed commands and sessions.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResourceLimits {
    pub max_memory_bytes: Option<u64>,
    pub max_pids: Option<u32>,
    pub default_timeout: Option<Duration>,
}

/// Complete declarative policy for one sandbox session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    pub mode: SandboxMode,
    pub workspace_root: PathBuf,
    pub mount_mode: WorkspaceMountMode,
    pub extra_read_paths: Vec<PathBuf>,
    pub extra_write_paths: Vec<PathBuf>,
    pub deny_read_paths: Vec<PathBuf>,
    pub deny_write_paths: Vec<PathBuf>,
    pub network: NetworkPolicy,
    pub env: EnvPolicy,
    pub limits: ResourceLimits,
}

impl SandboxPolicy {
    /// Conservative workspace-write default: denies network and protects `.git`/`.loom`.
    pub fn workspace_default(workspace_root: impl Into<PathBuf>) -> Self {
        let workspace_root = workspace_root.into();
        let deny_write_paths = vec![workspace_root.join(".git"), workspace_root.join(".loom")];
        Self {
            mode: SandboxMode::WorkspaceWrite,
            workspace_root,
            mount_mode: WorkspaceMountMode::BindMount,
            extra_read_paths: Vec::new(),
            extra_write_paths: Vec::new(),
            deny_read_paths: Vec::new(),
            deny_write_paths,
            network: NetworkPolicy::Deny,
            env: EnvPolicy::default(),
            limits: ResourceLimits::default(),
        }
    }
}

/// Opaque handle returned by [`SandboxDriver::prepare_session`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxHandle {
    pub session_id: String,
    pub driver_name: String,
}

/// Fail-closed error type for all sandbox operations.
#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("sandbox driver unavailable: {0}")]
    Unavailable(String),
    #[error("sandbox policy denied access: {0}")]
    Denied(String),
    #[error("sandbox execution error: {0}")]
    Execution(String),
}

/// Uniform driver contract implemented by native OS and container/micro-VM backends.
#[async_trait]
pub trait SandboxDriver: Send + Sync {
    fn name(&self) -> &'static str;

    async fn prepare_session(
        &self,
        session_id: &str,
        policy: &SandboxPolicy,
    ) -> Result<SandboxHandle, SandboxError>;

    async fn destroy(&self, handle: &SandboxHandle) -> Result<(), SandboxError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_default_protects_git_and_loom_and_denies_network() {
        let policy = SandboxPolicy::workspace_default("/tmp/demo");
        assert_eq!(policy.mode, SandboxMode::WorkspaceWrite);
        assert_eq!(policy.network, NetworkPolicy::Deny);
        assert!(policy.deny_write_paths.contains(&PathBuf::from("/tmp/demo/.git")));
        assert!(policy.deny_write_paths.contains(&PathBuf::from("/tmp/demo/.loom")));
    }
}
