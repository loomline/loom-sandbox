//! Container and micro-VM sandbox drivers (Docker and OpenSandbox).

use async_trait::async_trait;
use loom_sandbox_core::{SandboxDriver, SandboxError, SandboxHandle, SandboxPolicy};

/// Placeholder Docker sandbox driver; fails closed until container backend is implemented.
#[derive(Debug, Default)]
pub struct DockerDriver;

#[async_trait]
impl SandboxDriver for DockerDriver {
    fn name(&self) -> &'static str {
        "docker"
    }

    async fn prepare_session(
        &self,
        _session_id: &str,
        _policy: &SandboxPolicy,
    ) -> Result<SandboxHandle, SandboxError> {
        Err(SandboxError::Unavailable(
            "docker sandbox driver not yet implemented".to_string(),
        ))
    }

    async fn destroy(&self, _handle: &SandboxHandle) -> Result<(), SandboxError> {
        Ok(())
    }
}

/// Placeholder OpenSandbox (Docker/K8s/Firecracker) driver; fails closed until wired.
#[derive(Debug, Default)]
pub struct OpenSandboxDriver;

#[async_trait]
impl SandboxDriver for OpenSandboxDriver {
    fn name(&self) -> &'static str {
        "opensandbox"
    }

    async fn prepare_session(
        &self,
        _session_id: &str,
        _policy: &SandboxPolicy,
    ) -> Result<SandboxHandle, SandboxError> {
        Err(SandboxError::Unavailable(
            "opensandbox driver not yet implemented".to_string(),
        ))
    }

    async fn destroy(&self, _handle: &SandboxHandle) -> Result<(), SandboxError> {
        Ok(())
    }
}
