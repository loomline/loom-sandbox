//! Native OS sandbox drivers (macOS Seatbelt, Linux bubblewrap/Landlock, Windows AppContainer).

use async_trait::async_trait;
use loom_sandbox_core::{SandboxDriver, SandboxError, SandboxHandle, SandboxPolicy};

/// Placeholder native OS sandbox driver; fails closed until platform backend is implemented.
#[derive(Debug, Default)]
pub struct NativeOsDriver;

#[async_trait]
impl SandboxDriver for NativeOsDriver {
    fn name(&self) -> &'static str {
        "native-os"
    }

    async fn prepare_session(
        &self,
        _session_id: &str,
        _policy: &SandboxPolicy,
    ) -> Result<SandboxHandle, SandboxError> {
        Err(SandboxError::Unavailable(
            "native OS sandbox driver not yet implemented".to_string(),
        ))
    }

    async fn destroy(&self, _handle: &SandboxHandle) -> Result<(), SandboxError> {
        Ok(())
    }
}
