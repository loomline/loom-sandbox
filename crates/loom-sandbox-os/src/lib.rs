//! Native OS sandbox drivers: macOS Seatbelt (`sandbox-exec`), Linux
//! `bubblewrap`, and fail-closed stubs for unsupported platforms.

pub mod linux;
pub mod mount_registry;
pub mod process;
pub mod seatbelt;

pub use linux::{BubblewrapDriver, BwrapPlan, build_bwrap_args, plan_bwrap};
pub use mount_registry::{
    FileIdentity, MountCleanupGuard, SyntheticMountTarget, SyntheticMountTargetKind,
    default_registry_root,
};
pub use seatbelt::{SeatbeltDriver, build_seatbelt_profile, profile_for_policy};

/// Platform-selected native OS driver.
#[derive(Debug, Default)]
pub struct NativeOsDriver {
    #[cfg(target_os = "macos")]
    seatbelt: SeatbeltDriver,
    #[cfg(target_os = "linux")]
    bwrap: BubblewrapDriver,
}

impl NativeOsDriver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_state_dir(self, state_dir: impl Into<std::path::PathBuf>) -> Self {
        #[cfg(target_os = "macos")]
        {
            Self {
                seatbelt: self.seatbelt.with_state_dir(state_dir),
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = state_dir;
            self
        }
    }

    pub fn with_interactive(self, interactive: bool) -> Self {
        #[cfg(target_os = "macos")]
        {
            Self {
                seatbelt: self.seatbelt.with_interactive(interactive),
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = interactive;
            self
        }
    }

    pub fn with_approval_broker(
        self,
        broker: std::sync::Arc<dyn loom_sandbox_proxy::NetworkApprovalBroker>,
    ) -> Self {
        #[cfg(target_os = "macos")]
        {
            Self {
                seatbelt: self.seatbelt.with_approval_broker(broker),
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = broker;
            self
        }
    }
}

#[async_trait::async_trait]
impl loom_sandbox_core::SandboxDriver for NativeOsDriver {
    fn name(&self) -> &'static str {
        #[cfg(target_os = "macos")]
        {
            "seatbelt"
        }
        #[cfg(target_os = "linux")]
        {
            "bwrap"
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            "native-os-unsupported"
        }
    }

    async fn probe(&self) -> Result<(), loom_sandbox_core::SandboxError> {
        #[cfg(target_os = "macos")]
        {
            self.seatbelt.probe().await
        }
        #[cfg(target_os = "linux")]
        {
            self.bwrap.probe().await
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            Err(loom_sandbox_core::SandboxError::Unavailable(
                "native OS sandbox is not supported on this platform; use docker or opensandbox"
                    .into(),
            ))
        }
    }

    async fn prepare_session(
        &self,
        session_id: &str,
        policy: &loom_sandbox_core::SandboxPolicy,
    ) -> Result<loom_sandbox_core::SandboxHandle, loom_sandbox_core::SandboxError> {
        #[cfg(target_os = "macos")]
        {
            self.seatbelt.prepare_session(session_id, policy).await
        }
        #[cfg(target_os = "linux")]
        {
            self.bwrap.prepare_session(session_id, policy).await
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (session_id, policy);
            Err(loom_sandbox_core::SandboxError::Unavailable(
                "native OS sandbox is not supported on this platform; use docker or opensandbox"
                    .into(),
            ))
        }
    }

    async fn exec(
        &self,
        handle: &loom_sandbox_core::SandboxHandle,
        spec: loom_sandbox_core::ExecSpec,
        cancel: loom_core::CancellationToken,
        on_output: &mut (dyn FnMut(loom_sandbox_core::ExecEvent) + Send),
    ) -> Result<loom_sandbox_core::ExecOutcome, loom_sandbox_core::SandboxError> {
        #[cfg(target_os = "macos")]
        {
            self.seatbelt.exec(handle, spec, cancel, on_output).await
        }
        #[cfg(target_os = "linux")]
        {
            self.bwrap.exec(handle, spec, cancel, on_output).await
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (handle, spec, cancel, on_output);
            Err(loom_sandbox_core::SandboxError::Unavailable(
                "native OS sandbox is not supported on this platform".into(),
            ))
        }
    }

    async fn set_network_allowlist(
        &self,
        handle: &loom_sandbox_core::SandboxHandle,
        domains: &[String],
    ) -> Result<(), loom_sandbox_core::SandboxError> {
        #[cfg(target_os = "macos")]
        {
            self.seatbelt.set_network_allowlist(handle, domains).await
        }
        #[cfg(target_os = "linux")]
        {
            let _ = (handle, domains);
            Err(loom_sandbox_core::SandboxError::Unavailable(
                "bwrap driver does not support network allowlist updates".into(),
            ))
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (handle, domains);
            Err(loom_sandbox_core::SandboxError::Unavailable(
                "native OS driver does not support network allowlist updates".into(),
            ))
        }
    }

    fn set_denial_observer(
        &self,
        session_id: &str,
        observer: std::sync::Arc<dyn loom_sandbox_core::DenialObserver>,
    ) {
        #[cfg(target_os = "macos")]
        {
            self.seatbelt.set_denial_observer(session_id, observer);
        }
        #[cfg(target_os = "linux")]
        {
            self.bwrap.set_denial_observer(session_id, observer);
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (session_id, observer);
        }
    }

    async fn destroy(
        &self,
        handle: &loom_sandbox_core::SandboxHandle,
    ) -> Result<(), loom_sandbox_core::SandboxError> {
        #[cfg(target_os = "macos")]
        {
            self.seatbelt.destroy(handle).await
        }
        #[cfg(target_os = "linux")]
        {
            self.bwrap.destroy(handle).await
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = handle;
            Err(loom_sandbox_core::SandboxError::Unavailable(
                "native OS sandbox is not supported on this platform".into(),
            ))
        }
    }
}
