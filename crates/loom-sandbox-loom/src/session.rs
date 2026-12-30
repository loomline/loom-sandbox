//! `SandboxSession` orchestrator wiring driver, audit log, stats, base-tool
//! backends, `/sandbox` control, and TUI descriptors for one session.

use std::path::Path;
use std::sync::Arc;

use loom_core::UserInputBroker;
use loom_sandbox_core::{AuditLog, SandboxDriver, SandboxError, SandboxHandle, SandboxPolicy};
use loom_tools::BaseToolsConfig;
use loom_ui_contract::UiDescriptor;

use crate::command::{SandboxControl, sandbox_command_spec};
use crate::driver_fs::{DriverFsBackend, DriverSearchBackend};
use crate::path_policy::SharedPolicy;
use crate::sandbox_fs::SandboxFsBackend;
use crate::sandbox_search::SandboxSearchBackend;
use crate::sandbox_shell::SandboxShellBackend;
use crate::stats::SandboxStats;
use crate::ui::sandbox_footer_descriptor_with_domains;

/// Prepared sandbox session exposing harness-ready backends and control surfaces.
pub struct SandboxSession {
    session_id: String,
    driver: Arc<dyn SandboxDriver>,
    policy: SharedPolicy,
    handle: SandboxHandle,
    audit: Arc<AuditLog>,
    stats: Arc<SandboxStats>,
    shell: Arc<SandboxShellBackend>,
    control: Arc<SandboxControl>,
}

impl SandboxSession {
    /// Prepare the underlying driver session and build all pluggable backends.
    pub async fn start(
        driver: Arc<dyn SandboxDriver>,
        policy: SandboxPolicy,
        state_dir: impl AsRef<Path>,
        session_id: impl Into<String>,
    ) -> Result<Self, SandboxError> {
        Self::start_with_confirmation(driver, policy, state_dir, session_id, None).await
    }

    pub async fn start_with_confirmation(
        driver: Arc<dyn SandboxDriver>,
        policy: SandboxPolicy,
        state_dir: impl AsRef<Path>,
        session_id: impl Into<String>,
        confirmation: Option<Arc<dyn UserInputBroker>>,
    ) -> Result<Self, SandboxError> {
        driver.probe().await?;
        let session_id = session_id.into();
        let audit = Arc::new(AuditLog::new(state_dir, &session_id));
        let stats = Arc::new(SandboxStats::new());
        let shared = SharedPolicy::new(policy);
        let shell = Arc::new(
            SandboxShellBackend::with_shared_policy(
                Arc::clone(&driver),
                shared.clone(),
                session_id.clone(),
            )
            .with_audit(Arc::clone(&audit))
            .with_stats(Arc::clone(&stats)),
        );
        let handle = shell.prepare().await?;
        let mut control = SandboxControl::with_shared_policy(
            Arc::clone(&driver),
            Some(handle.clone()),
            shared.clone(),
            Arc::clone(&stats),
            Arc::clone(&audit),
        )
        .with_handle_slot(shell.handle_slot());
        if let Some(broker) = confirmation {
            control = control.with_confirmation(broker);
        }
        let control = Arc::new(control);
        Ok(Self {
            session_id,
            driver,
            policy: shared,
            handle,
            audit,
            stats,
            shell,
            control,
        })
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn driver_name(&self) -> &'static str {
        self.driver.name()
    }

    pub fn handle(&self) -> &SandboxHandle {
        &self.handle
    }

    pub fn policy(&self) -> SandboxPolicy {
        self.policy.snapshot()
    }

    pub fn shared_policy(&self) -> SharedPolicy {
        self.policy.clone()
    }

    pub fn audit(&self) -> &Arc<AuditLog> {
        &self.audit
    }

    pub fn stats(&self) -> &Arc<SandboxStats> {
        &self.stats
    }

    pub fn control(&self) -> &Arc<SandboxControl> {
        &self.control
    }

    pub fn shell_backend(&self) -> Arc<SandboxShellBackend> {
        Arc::clone(&self.shell)
    }

    /// `loom-tools` configuration with policy-enforcing FS and search backends
    /// plus the sandboxed shell backend.
    pub fn base_tools_config(&self) -> BaseToolsConfig {
        if self.driver.filesystem_via_driver() {
            return BaseToolsConfig::new()
                .with_workspace_confinement(true)
                .with_file_backend(Arc::new(DriverFsBackend::new(
                    Arc::clone(&self.driver),
                    Arc::clone(&self.shell),
                    self.policy.clone(),
                    Some(Arc::clone(&self.audit)),
                    Some(Arc::clone(&self.stats)),
                    self.session_id.clone(),
                )))
                .with_search_backend(Arc::new(DriverSearchBackend::new(
                    Arc::clone(&self.driver),
                    Arc::clone(&self.shell),
                    self.policy.clone(),
                    Some(Arc::clone(&self.audit)),
                    Some(Arc::clone(&self.stats)),
                    self.session_id.clone(),
                )))
                .with_shell_backend(Arc::clone(&self.shell) as Arc<dyn loom_tools::ShellBackend>);
        }
        BaseToolsConfig::new()
            .with_workspace_confinement(true)
            .with_file_backend(Arc::new(
                SandboxFsBackend::with_shared_policy(self.policy.clone())
                    .with_stats(Arc::clone(&self.stats))
                    .with_audit(Arc::clone(&self.audit)),
            ))
            .with_search_backend(Arc::new(
                SandboxSearchBackend::with_shared_policy(self.policy.clone())
                    .with_stats(Arc::clone(&self.stats))
                    .with_audit(Arc::clone(&self.audit)),
            ))
            .with_shell_backend(Arc::clone(&self.shell) as Arc<dyn loom_tools::ShellBackend>)
    }

    pub fn permission_overlay(&self) -> crate::permission::SandboxPermissionOverlay {
        crate::permission::SandboxPermissionOverlay::with_shared_policy(self.policy.clone())
            .with_strict_flag(self.control.strict_flag())
            .with_audit(Arc::clone(&self.audit))
    }

    pub fn footer_descriptor(&self) -> UiDescriptor {
        sandbox_footer_descriptor_with_domains(
            self.driver.name(),
            &self.control.policy(),
            &self.stats,
            &self.control.allowed_domains(),
        )
    }

    /// Background-task backend routing commands through this session's
    /// sandboxed shell backend.
    pub fn task_backend(&self) -> Arc<dyn loom_tasks::TaskBackend> {
        Arc::new(crate::task::SandboxTaskBackend::new(
            Arc::clone(&self.shell) as Arc<dyn loom_tools::ShellBackend>,
            self.policy.snapshot().workspace_root,
        ))
    }

    pub fn ui_descriptors_provider(&self) -> loom_runtime::HostUiDescriptorsProvider {
        crate::ui::sandbox_ui_descriptors_provider(Arc::clone(&self.control))
    }

    pub fn command_spec(&self) -> loom_runtime::CommandSpec {
        sandbox_command_spec(
            Arc::clone(&self.control) as Arc<dyn loom_runtime::RuntimeCommandHandler>
        )
    }

    /// Destroy the sandbox session and release driver resources.
    pub async fn destroy(self) -> Result<(), SandboxError> {
        self.shell.destroy().await
    }
}
