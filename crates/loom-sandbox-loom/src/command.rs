//! `/sandbox` slash-command handler and control surface.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use loom_core::{ErrorKind, LoomError, UserInputBroker};
use loom_protocol::results::{CommandInfo, CommandKind, CommandOutputAction};
use loom_runtime::{CommandContext, CommandExecutionOutcome, CommandSpec, RuntimeCommandHandler};
use loom_sandbox_core::{
    ApplyFilter, AuditLog, AuditRecord, EnvPolicy, NetworkPolicy, SandboxDriver, SandboxHandle,
    SandboxMode, SandboxPolicy,
};

use crate::path_policy::SharedPolicy;
use crate::sandbox_shell::SharedHandle;
use crate::stats::SandboxStats;

type DangerSavedPolicy = (
    Vec<std::path::PathBuf>,
    Vec<std::path::PathBuf>,
    Vec<String>,
    Vec<String>,
    NetworkPolicy,
);

const SANDBOX_COMMAND_DESCRIPTION: &str =
    "Inspect and control the sandbox session (status, mode, strict, net, audit, diff, apply)";

/// Shared control surface backing the `/sandbox` command.
pub struct SandboxControl {
    driver: Arc<dyn SandboxDriver>,
    handle: SharedHandle,
    policy: SharedPolicy,
    stats: Arc<SandboxStats>,
    audit: Arc<AuditLog>,
    domains: Mutex<BTreeSet<String>>,
    confirmation: Option<Arc<dyn UserInputBroker>>,
    env_before_danger: Mutex<Option<DangerSavedPolicy>>,
    strict: Arc<AtomicBool>,
}

impl SandboxControl {
    pub fn new(
        driver: Arc<dyn SandboxDriver>,
        handle: Option<SandboxHandle>,
        policy: SandboxPolicy,
        stats: Arc<SandboxStats>,
        audit: Arc<AuditLog>,
    ) -> Self {
        Self::with_shared_policy(driver, handle, SharedPolicy::new(policy), stats, audit)
    }

    pub fn with_shared_policy(
        driver: Arc<dyn SandboxDriver>,
        handle: Option<SandboxHandle>,
        policy: SharedPolicy,
        stats: Arc<SandboxStats>,
        audit: Arc<AuditLog>,
    ) -> Self {
        if let Some(handle) = &handle {
            driver.set_denial_observer(
                &handle.session_id,
                Arc::clone(&stats) as Arc<dyn loom_sandbox_core::DenialObserver>,
            );
        }
        Self {
            driver,
            handle: SharedHandle::new(handle),
            policy,
            stats,
            audit,
            domains: Mutex::new(BTreeSet::new()),
            confirmation: None,
            env_before_danger: Mutex::new(None),
            strict: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn with_confirmation(mut self, broker: Arc<dyn UserInputBroker>) -> Self {
        self.confirmation = Some(broker);
        self
    }

    /// Share the shell backend's handle slot so rebuilds stay in sync.
    pub fn with_handle_slot(mut self, slot: SharedHandle) -> Self {
        self.handle = slot;
        self
    }

    pub fn policy(&self) -> SandboxPolicy {
        self.policy.snapshot()
    }

    pub fn shared_policy(&self) -> SharedPolicy {
        self.policy.clone()
    }

    pub fn allowed_domains(&self) -> Vec<String> {
        self.domains
            .lock()
            .expect("domains lock")
            .iter()
            .cloned()
            .collect()
    }

    pub fn session_handle(&self) -> Option<SandboxHandle> {
        self.handle.get()
    }

    pub fn driver_name(&self) -> &'static str {
        self.driver.name()
    }

    pub fn strict_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.strict)
    }

    pub fn is_strict(&self) -> bool {
        self.strict.load(Ordering::Relaxed)
    }

    /// Execute a `/sandbox ...` argument string and return the display output.
    pub fn stats(&self) -> Arc<SandboxStats> {
        Arc::clone(&self.stats)
    }

    pub async fn execute(&self, args: &str) -> Result<String, LoomError> {
        let mut tokens: Vec<&str> = args.split_whitespace().collect();
        let explicit_confirm = tokens.last().copied() == Some("--confirm");
        if explicit_confirm {
            tokens.pop();
        }
        match tokens.as_slice() {
            [] | ["status"] => Ok(self.status_text()),
            ["mode", mode] => self.set_mode(mode, explicit_confirm).await,
            ["mode"] => Err(invalid("usage: /sandbox mode <ro|ws|off>")),
            ["strict", value] => self.set_strict(value).await,
            ["strict"] => Err(invalid("usage: /sandbox strict <on|off>")),
            ["net", "allow", domain] => {
                let domain = self.validate_domain(domain).map_err(invalid)?;
                let inserted = self
                    .domains
                    .lock()
                    .expect("domains lock")
                    .insert(domain.clone());
                if inserted && let Err(err) = self.sync_network_allowlist().await {
                    self.domains.lock().expect("domains lock").remove(&domain);
                    return Err(err);
                }
                if inserted {
                    let _ = self.audit.append(
                        AuditRecord::now(self.audit.session_id(), "network_allowlisted")
                            .with_target(domain.clone()),
                    );
                }
                Ok(format!(
                    "sandbox network: allowlisted {domain} for this session"
                ))
            }
            ["net", "revoke", domain] => {
                let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
                let removed = self.domains.lock().expect("domains lock").remove(&domain);
                if removed {
                    if let Err(err) = self.sync_network_allowlist().await {
                        self.domains
                            .lock()
                            .expect("domains lock")
                            .insert(domain.clone());
                        return Err(err);
                    }
                    let _ = self.audit.append(
                        AuditRecord::now(self.audit.session_id(), "network_revoked")
                            .with_target(domain.clone()),
                    );
                    Ok(format!("sandbox network: revoked {domain}"))
                } else {
                    Ok(format!("sandbox network: {domain} was not allowlisted"))
                }
            }
            ["net", "list"] => {
                let domains = self.allowed_domains();
                if domains.is_empty() {
                    Ok("sandbox network: no session allowlist entries".to_string())
                } else {
                    Ok(format!("sandbox network allowlist: {}", domains.join(", ")))
                }
            }
            ["net"] => Err(invalid("usage: /sandbox net <allow|revoke|list> [domain]")),
            ["audit"] => self
                .audit_text()
                .map_err(|err| LoomError::new(ErrorKind::Internal, err)),
            ["diff"] => self.diff().await,
            ["apply"] => self.apply(explicit_confirm).await,
            _ => Err(invalid(
                "usage: /sandbox <status|mode|strict|net|audit|diff|apply> [args]",
            )),
        }
    }

    fn status_text(&self) -> String {
        let policy = self.policy();
        let network = match &policy.network {
            NetworkPolicy::Deny => "deny".to_string(),
            NetworkPolicy::Allow => "allow".to_string(),
            NetworkPolicy::Allowlist {
                domains,
                dynamic_approval,
            } => format!(
                "allowlist(static:[{}] dynamic:{} session:[{}])",
                domains.join(", "),
                dynamic_approval,
                self.allowed_domains().join(", ")
            ),
        };
        let read_paths = std::iter::once(policy.workspace_root.clone())
            .chain(policy.extra_read_paths.iter().cloned())
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let write_paths = std::iter::once(policy.workspace_root.clone())
            .chain(policy.extra_write_paths.iter().cloned())
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let deny_read = policy
            .deny_read_paths
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let deny_write = policy
            .deny_write_paths
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let proxy_state = if matches!(policy.network, NetworkPolicy::Allowlist { .. }) {
            "active"
        } else if policy.env.credentials.is_empty() {
            "inactive: no bindings"
        } else {
            "inactive: network policy is not allowlist"
        };
        format!(
            "sandbox status\n  driver: {}\n  mount: {}\n  mode: {}\n  permissions: {}\n  workspace: {}\n  read paths: [{}]\n  write paths: [{}]\n  deny read paths: [{}]\n  deny write paths: [{}]\n  network: {}\n  session allowlist: [{}]\n  credentials: {} binding(s) via host proxy ({proxy_state})\n  blocked: {}",
            self.driver.name(),
            policy.mount_mode.as_str(),
            policy.mode.as_str(),
            if self.is_strict() {
                "strict"
            } else {
                "permissive"
            },
            policy.workspace_root.display(),
            read_paths,
            write_paths,
            deny_read,
            deny_write,
            network,
            self.allowed_domains().join(", "),
            policy.env.credentials.len(),
            self.stats.footer_count()
        )
    }

    fn validate_domain(&self, domain: &str) -> Result<String, &'static str> {
        let trimmed = domain.trim().trim_end_matches('.');
        if trimmed.is_empty()
            || trimmed.contains('/')
            || trimmed.contains(' ')
            || trimmed.contains("://")
        {
            return Err("invalid domain name");
        }
        Ok(trimmed.to_ascii_lowercase())
    }

    async fn sync_network_allowlist(&self) -> Result<(), LoomError> {
        let policy = self.policy.snapshot();
        if !matches!(policy.network, NetworkPolicy::Allowlist { .. }) {
            let mut next = policy.clone();
            next.network = NetworkPolicy::Allowlist {
                domains: Vec::new(),
                dynamic_approval: false,
            };
            self.rebuild_session(next).await?;
        }
        let handle = self.session_handle();
        let Some(handle) = handle else {
            return Ok(());
        };
        let domains = self.allowed_domains();
        match self.driver.set_network_allowlist(&handle, &domains).await {
            Ok(()) => Ok(()),
            Err(_) if matches!(policy.network, NetworkPolicy::Allow) => Ok(()),
            Err(err) => Err(LoomError::new(ErrorKind::ToolUnavailable, err.to_string())),
        }
    }

    async fn restore_policy_session(&self, session_id: &str, old_policy: &SandboxPolicy) {
        self.driver.set_denial_observer(
            session_id,
            Arc::clone(&self.stats) as Arc<dyn loom_sandbox_core::DenialObserver>,
        );
        match self.driver.prepare_session(session_id, old_policy).await {
            Ok(restored) => {
                self.handle.set(Some(restored.clone()));
                let _ = self.reapply_domains(&restored).await;
            }
            Err(_) => {
                self.handle.set(None);
            }
        }
    }

    async fn rebuild_session(&self, new_policy: SandboxPolicy) -> Result<(), LoomError> {
        let _guard = self.handle.lock_lifecycle().await;
        let old_policy = self.policy.snapshot();
        if let Some(handle) = self.session_handle() {
            self.driver
                .destroy(&handle)
                .await
                .map_err(|err| LoomError::new(ErrorKind::Internal, err.to_string()))?;
            self.handle.set(None);
            // Re-register the observer after destroy so rebuilt proxies keep
            // reporting network denials to SandboxStats.
            self.driver.set_denial_observer(
                &handle.session_id,
                Arc::clone(&self.stats) as Arc<dyn loom_sandbox_core::DenialObserver>,
            );
            match self
                .driver
                .prepare_session(&handle.session_id, &new_policy)
                .await
            {
                Ok(new_handle) => {
                    self.handle.set(Some(new_handle.clone()));
                    if let Err(err) = self.reapply_domains(&new_handle).await {
                        let _ = self.driver.destroy(&new_handle).await;
                        self.handle.set(None);
                        self.restore_policy_session(&handle.session_id, &old_policy)
                            .await;
                        return Err(err);
                    }
                }
                Err(err) => {
                    self.restore_policy_session(&handle.session_id, &old_policy)
                        .await;
                    return Err(LoomError::new(ErrorKind::Internal, err.to_string()));
                }
            }
        }
        self.policy.set(new_policy);
        Ok(())
    }

    async fn confirm(&self, prompt: &str, explicit_confirm: bool) -> Result<(), LoomError> {
        if explicit_confirm {
            return Ok(());
        }
        let Some(broker) = &self.confirmation else {
            return Err(LoomError::new(
                ErrorKind::InvalidRequest,
                format!("{prompt}: confirmation required (non-interactive session fails closed)"),
            ));
        };
        let answer = broker
            .request_user_input_with_options(prompt, &["Confirm".into(), "Cancel".into()])
            .await?;
        let normalized = answer.trim().to_ascii_lowercase();
        if normalized == "confirm" || normalized == "yes" || normalized == "y" {
            Ok(())
        } else {
            Err(LoomError::new(
                ErrorKind::UserRejected,
                "sandbox operation cancelled by user",
            ))
        }
    }

    async fn set_strict(&self, value: &str) -> Result<String, LoomError> {
        let strict = match value.trim().to_ascii_lowercase().as_str() {
            "on" | "true" | "1" | "strict" => true,
            "off" | "false" | "0" | "default" | "permissive" => false,
            _ => return Err(invalid("usage: /sandbox strict <on|off>")),
        };
        self.strict.store(strict, Ordering::Relaxed);
        let state = if strict { "strict" } else { "permissive" };
        let _ = self.audit.append(
            AuditRecord::now(self.audit.session_id(), "permission_mode_changed")
                .with_target(state)
                .with_detail("sandbox permission overlay mode changed"),
        );
        Ok(format!(
            "sandbox permissions switched to {state} ({})",
            if strict {
                "every tool call goes through default policy approval"
            } else {
                "routine sandboxed calls auto-allowed"
            }
        ))
    }

    async fn set_mode(&self, mode: &str, explicit_confirm: bool) -> Result<String, LoomError> {
        let Some(parsed) = SandboxMode::parse(mode) else {
            return Err(invalid("usage: /sandbox mode <ro|ws|off>"));
        };
        if parsed == SandboxMode::DangerFullAccess {
            self.confirm(
                "Switch sandbox to DangerFullAccess (unsandboxed host execution)?",
                explicit_confirm,
            )
            .await?;
        } else {
            self.confirm(
                &format!("Switch sandbox mode to {}?", parsed.as_str()),
                explicit_confirm,
            )
            .await?;
        }
        let old_policy = self.policy.snapshot();
        let new_policy = normalize_mode_policy(&old_policy, parsed, &self.env_before_danger);
        self.rebuild_session(new_policy).await?;
        let detail = if parsed == SandboxMode::DangerFullAccess {
            "mode switched to off (unsandboxed host execution)".to_string()
        } else {
            format!("mode switched to {}", parsed.as_str())
        };
        let _ = self.audit.append(
            AuditRecord::now(self.audit.session_id(), "mode_changed")
                .with_target(parsed.as_str())
                .with_detail(detail.clone()),
        );
        Ok(format!("sandbox {}", detail))
    }

    async fn reapply_domains(&self, handle: &SandboxHandle) -> Result<(), LoomError> {
        let domains = self.allowed_domains();
        if domains.is_empty() {
            return Ok(());
        }
        self.driver
            .set_network_allowlist(handle, &domains)
            .await
            .map_err(|err| LoomError::new(ErrorKind::ToolUnavailable, err.to_string()))
    }

    fn audit_text(&self) -> Result<String, String> {
        let records = self.audit.read_all().map_err(|err| err.to_string())?;
        if records.is_empty() {
            return Ok("sandbox audit: no denied operations recorded".to_string());
        }
        let mut lines = vec![format!("sandbox audit: {} record(s)", records.len())];
        for record in records {
            let detail = record
                .detail
                .as_deref()
                .map(|d| format!(" ({d})"))
                .unwrap_or_default();
            lines.push(format!(
                "  [{}] {} {} {}{}",
                record.timestamp_ms,
                record.event,
                record.kind.map(|k| k.as_str()).unwrap_or("-"),
                record.target.unwrap_or_default(),
                detail
            ));
        }
        Ok(lines.join("\n"))
    }

    async fn diff(&self) -> Result<String, LoomError> {
        let Some(handle) = self.session_handle() else {
            return Err(LoomError::new(
                ErrorKind::ToolUnavailable,
                "sandbox session is not prepared",
            ));
        };
        self.driver
            .diff_workspace(&handle)
            .await
            .map_err(|err| LoomError::new(ErrorKind::ToolUnavailable, err.to_string()))
    }

    async fn apply(&self, explicit_confirm: bool) -> Result<String, LoomError> {
        self.confirm(
            "Apply isolated sandbox workspace changes back to the host workspace?",
            explicit_confirm,
        )
        .await?;
        let Some(handle) = self.session_handle() else {
            return Err(LoomError::new(
                ErrorKind::ToolUnavailable,
                "sandbox session is not prepared",
            ));
        };
        self.driver
            .apply_workspace_diff(
                &handle,
                ApplyFilter {
                    paths: Vec::new(),
                    confirmed: true,
                },
            )
            .await
            .map_err(|err| LoomError::new(ErrorKind::ToolUnavailable, err.to_string()))
    }
}

fn normalize_mode_policy(
    policy: &SandboxPolicy,
    mode: SandboxMode,
    env_before_danger: &Mutex<Option<DangerSavedPolicy>>,
) -> SandboxPolicy {
    let mut next = policy.clone();
    next.mode = mode;
    if mode == SandboxMode::DangerFullAccess {
        if policy.mode != SandboxMode::DangerFullAccess
            && let Ok(mut saved) = env_before_danger.lock()
        {
            *saved = Some((
                policy.deny_read_paths.clone(),
                policy.deny_write_paths.clone(),
                policy.env.allow_vars.clone(),
                policy.env.deny_patterns.clone(),
                policy.network.clone(),
            ));
        }
        next.deny_read_paths.clear();
        next.deny_write_paths.clear();
        // Host-direct mode must not silently scrub the real host environment
        // or enforce a sandboxed network policy the host process can ignore.
        next.env.allow_vars = vec!["*".to_string()];
        next.env.deny_patterns.clear();
        next.network = NetworkPolicy::Allow;
    } else {
        if policy.mode == SandboxMode::DangerFullAccess {
            let saved = env_before_danger
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .take();
            if let Some((deny_read_paths, deny_write_paths, allow_vars, deny_patterns, network)) =
                saved
            {
                next.deny_read_paths = deny_read_paths;
                next.deny_write_paths = deny_write_paths;
                next.env.allow_vars = allow_vars;
                next.env.deny_patterns = deny_patterns;
                next.network = network;
            } else {
                let defaults = EnvPolicy::default();
                next.env.allow_vars = defaults.allow_vars;
                next.env.deny_patterns = defaults.deny_patterns;
                // Re-entering the sandbox must never inherit the open host
                // network policy from DangerFullAccess.
                next.network = NetworkPolicy::Deny;
            }
        }
        let defaults = SandboxPolicy::workspace_default(&next.workspace_root);
        for path in defaults.deny_read_paths {
            if !next.deny_read_paths.contains(&path) {
                next.deny_read_paths.push(path);
            }
        }
        for path in defaults.deny_write_paths {
            if !next.deny_write_paths.contains(&path) {
                next.deny_write_paths.push(path);
            }
        }
    }
    next
}

fn invalid(message: &str) -> LoomError {
    LoomError::new(ErrorKind::InvalidRequest, message.to_string())
}

#[async_trait]
impl RuntimeCommandHandler for SandboxControl {
    async fn handle(
        &self,
        _ctx: &mut CommandContext<'_>,
        args: &str,
    ) -> Result<CommandExecutionOutcome, LoomError> {
        let output = self.execute(args).await?;
        Ok(CommandExecutionOutcome::new(output))
    }
}

/// Descriptor and handler registration for the `/sandbox` command.
pub fn sandbox_command_spec(handler: Arc<dyn RuntimeCommandHandler>) -> CommandSpec {
    let descriptor = CommandInfo {
        name: "sandbox".to_string(),
        description: SANDBOX_COMMAND_DESCRIPTION.to_string(),
        kind: CommandKind::Extension,
        source: Some("loom-sandbox".to_string()),
        argument_hint: Some("<status|mode|strict|net|audit|diff|apply>".to_string()),
        output_action: CommandOutputAction::Display,
        action: None,
        hidden: false,
        overrides_local: false,
        aliases: Vec::new(),
        has_completions: false,
        keybinding_hint: None,
    };
    CommandSpec::handler(descriptor, handler)
}
