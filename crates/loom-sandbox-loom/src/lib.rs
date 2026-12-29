//! `loom-harness` integration adapters: `ShellBackend`, `FsBackend`, `SearchBackend`,
//! `TaskBackend`, `SandboxPermissionOverlay`, `/sandbox` command, and TUI status descriptors.

use std::sync::Arc;

use async_trait::async_trait;
use loom_core::CancellationToken;
use loom_sandbox_core::{SandboxDriver, SandboxPolicy};
use loom_tools::shell::{ShellBackend, ShellExecOutput, ShellExecRequest, ShellOutputSink};

/// `loom_tools::ShellBackend` adapter backed by a [`SandboxDriver`].
pub struct SandboxShellBackend {
    driver: Arc<dyn SandboxDriver>,
    policy: SandboxPolicy,
}

impl SandboxShellBackend {
    pub fn new(driver: Arc<dyn SandboxDriver>, policy: SandboxPolicy) -> Self {
        Self { driver, policy }
    }

    pub fn driver_name(&self) -> &'static str {
        self.driver.name()
    }

    pub fn policy(&self) -> &SandboxPolicy {
        &self.policy
    }
}

#[async_trait]
impl ShellBackend for SandboxShellBackend {
    async fn exec(
        &self,
        _request: ShellExecRequest,
        _cancel: CancellationToken,
        _on_output: ShellOutputSink<'_>,
    ) -> Result<ShellExecOutput, String> {
        Err(format!(
            "sandbox shell backend ({}) is fail-closed until driver execution is implemented",
            self.driver.name()
        ))
    }
}
