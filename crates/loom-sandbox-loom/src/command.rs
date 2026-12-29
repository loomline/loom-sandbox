//! `/sandbox` slash-command handler and control surface.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use loom_core::{ErrorKind, LoomError, UserInputBroker};
use loom_protocol::results::{CommandInfo, CommandKind, CommandOutputAction};
use loom_runtime::{CommandContext, CommandExecutionOutcome, CommandSpec, RuntimeCommandHandler};
use loom_sandbox_core::{
    ApplyFilter, AuditLog, NetworkPolicy, SandboxDriver, SandboxHandle, SandboxMode, SandboxPolicy,
};

use crate::stats::SandboxStats;

const SANDBOX_COMMAND_DESCRIPTION: &str =
    "Inspect and control the sandbox session (status, mode, net, audit, diff, apply)";

/// Shared control surface backing the `/sandbox` command.
pub struct SandboxControl {
    driver: Arc<dyn SandboxDriver>,
    handle: Mutex<Option<SandboxHandle>>,
    policy: Mutex<SandboxPolicy>,
    stats: Arc<SandboxStats>,
    audit: Arc<AuditLog>,
    domains: Mutex<BTreeSet<String>>,
    confirmation: Option<Arc<dyn UserInputBroker>>,
}

impl SandboxControl {
    pub fn new(
        driver: Arc<dyn SandboxDriver>,
        handle: Option<SandboxHandle>,
        policy: SandboxPolicy,
        stats: Arc<SandboxStats>,
        audit: Arc<AuditLog>,
    ) -> Self {
        Self {
            driver,
            handle: Mutex::new(handle),
            policy: Mutex::new(policy),
            stats,
            audit,
            domains: Mutex::new(BTreeSet::new()),
            confirmation: None,
        }
    }

    pub fn with_confirmation(mut self, broker: Arc<dyn UserInputBroker>) -> Self {
        self.confirmation = Some(broker);
        self
    }

    pub fn policy(&self) -> SandboxPolicy {
        self.policy.lock().expect("policy lock").clone()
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
        self.handle.lock().expect("handle lock").clone()
    }

    pub fn driver_name(&self) -> &'static str {
        self.driver.name()
    }

    /// Execute a `/sandbox ...` argument string and return the display output.
    pub fn stats(&self) -> Arc<SandboxStats> {
        Arc::clone(&self.stats)
    }

    pub async fn execute(&self, args: &str) -> Result<String, LoomError> {
        let (args, explicit_confirm) = match args.trim().strip_suffix("--confirm") {
            Some(rest) => (rest.trim(), true),
            None => (args.trim(), false),
        };
        let tokens: Vec<&str> = args.split_whitespace().collect();
        match tokens.as_slice() {
            [] | ["status"] => Ok(self.status_text()),
            ["mode", mode] => self.set_mode(mode, explicit_confirm).await,
            ["mode"] => Err(invalid("usage: /sandbox mode <ro|ws|off>")),
            ["net", "allow", domain] => {
                let domain = domain.to_ascii_lowercase();
                self.domains
                    .lock()
                    .expect("domains lock")
                    .insert(domain.clone());
                Ok(format!(
                    "sandbox network: allowlisted {domain} for this session"
                ))
            }
            ["net", "revoke", domain] => {
                let domain = domain.to_ascii_lowercase();
                let removed = self.domains.lock().expect("domains lock").remove(&domain);
                if removed {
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
                "usage: /sandbox <status|mode|net|audit|diff|apply> [args]",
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
                "allowlist(static:{} dynamic:{} session:{})",
                domains.len(),
                dynamic_approval,
                self.allowed_domains().len()
            ),
        };
        format!(
            "sandbox status\n  driver: {}\n  mount: {}\n  mode: {}\n  workspace: {}\n  network: {}\n  session allowlist: [{}]\n  credentials: {} binding(s) via host proxy\n  blocked: {}",
            self.driver.name(),
            policy.mount_mode.as_str(),
            policy.mode.as_str(),
            policy.workspace_root.display(),
            network,
            self.allowed_domains().join(", "),
            policy.env.credentials.len(),
            self.stats.footer_count()
        )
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
        let mut policy = self.policy.lock().expect("policy lock");
        policy.mode = parsed;
        Ok(format!("sandbox mode switched to {}", parsed.as_str()))
    }

    fn audit_text(&self) -> Result<String, String> {
        let records = self.audit.read_all().map_err(|err| err.to_string())?;
        if records.is_empty() {
            return Ok("sandbox audit: no denied operations recorded".to_string());
        }
        let mut lines = vec![format!("sandbox audit: {} record(s)", records.len())];
        for record in records {
            lines.push(format!(
                "  [{}] {} {} {}",
                record.timestamp_ms,
                record.event,
                record.kind.map(|k| k.as_str()).unwrap_or("-"),
                record.target.unwrap_or_default()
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
        argument_hint: Some("<status|mode|net|audit|diff|apply>".to_string()),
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
