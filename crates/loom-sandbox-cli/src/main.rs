//! Thin CLI wrapper for `loom-coding-agent` with sandbox config parsing,
//! driver selection (fail-closed), and command execution through the sandbox.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use loom_core::CancellationToken;
use loom_sandbox_container::{DockerDriver, OpenSandboxDriver};
use loom_sandbox_core::{
    AuditLog, AuditRecord, CredentialBinding, NetworkPolicy, SandboxDriver, SandboxError,
    SandboxMode, SandboxPolicy, WorkspaceMountMode,
};
use loom_sandbox_loom::{SandboxShellBackend, SandboxStats};
use loom_sandbox_os::{BubblewrapDriver, SeatbeltDriver};
use loom_tools::shell::{ShellBackend, ShellExecOutput, ShellExecRequest};
use serde::Deserialize;

/// Fully resolved CLI configuration (CLI args > config file > env > defaults).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxCliConfig {
    pub driver: String,
    pub mode: SandboxMode,
    pub mount_mode: WorkspaceMountMode,
    pub workspace: PathBuf,
    pub state_dir: PathBuf,
    pub network_mode: String,
    pub allow_domains: Vec<String>,
    pub dynamic_approval: bool,
    pub strict_permissions: bool,
    pub confirm: bool,
    pub credentials: Vec<CredentialBinding>,
    pub command: Vec<String>,
}

impl Default for SandboxCliConfig {
    fn default() -> Self {
        Self {
            driver: "auto".to_string(),
            mode: SandboxMode::WorkspaceWrite,
            mount_mode: WorkspaceMountMode::BindMount,
            workspace: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            state_dir: default_state_dir(),
            network_mode: "deny".to_string(),
            allow_domains: Vec::new(),
            dynamic_approval: false,
            strict_permissions: false,
            confirm: false,
            credentials: Vec::new(),
            command: Vec::new(),
        }
    }
}

fn default_state_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("LOOM_STATE_DIR") {
        return PathBuf::from(dir);
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".loom").join("state");
    }
    std::env::temp_dir().join("loom-state")
}

#[derive(Debug, Default, Deserialize)]
struct FileConfig {
    #[serde(default)]
    sandbox: FileSandbox,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct FileSandbox {
    driver: Option<String>,
    mode: Option<String>,
    mount_mode: Option<String>,
    workspace: Option<String>,
    state_dir: Option<String>,
    network: Option<String>,
    allow_domains: Vec<String>,
    dynamic_approval: Option<bool>,
    strict_permissions: Option<bool>,
    credentials: Vec<CredentialBinding>,
}

/// Parse CLI args with deterministic priority: CLI > config file > env > defaults.
pub fn parse_config(
    args: &[String],
    env: &BTreeMap<String, String>,
    config_text: Option<&str>,
    cwd: &Path,
) -> Result<SandboxCliConfig, String> {
    let mut config = SandboxCliConfig {
        workspace: cwd.to_path_buf(),
        ..SandboxCliConfig::default()
    };

    // 1. Environment variables (lowest precedence after defaults).
    if let Some(value) = env.get("SANDBOX_DRIVER") {
        config.driver = value.clone();
    }
    if let Some(value) = env.get("SANDBOX_MODE") {
        config.mode =
            SandboxMode::parse(value).ok_or_else(|| format!("invalid SANDBOX_MODE: {value}"))?;
    }
    if let Some(value) = env.get("SANDBOX_MOUNT") {
        config.mount_mode = parse_mount(value)?;
    }
    if let Some(value) = env.get("SANDBOX_WORKSPACE") {
        config.workspace = resolve_against(cwd, value);
    }
    if let Some(value) = env.get("SANDBOX_STATE_DIR") {
        config.state_dir = resolve_against(cwd, value);
    }
    if let Some(value) = env.get("SANDBOX_NETWORK") {
        config.network_mode = value.to_ascii_lowercase();
    }
    if let Some(value) = env.get("SANDBOX_ALLOW_DOMAINS") {
        config.allow_domains = value
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(value) = env.get("SANDBOX_DYNAMIC_APPROVAL") {
        config.dynamic_approval = parse_bool(value)?;
    }
    if let Some(value) = env.get("SANDBOX_STRICT_PERMISSIONS") {
        config.strict_permissions = parse_bool(value)?;
    }

    // 2. Config file `[sandbox]` section.
    if let Some(text) = config_text {
        let parsed: FileConfig =
            toml::from_str(text).map_err(|err| format!("invalid sandbox config: {err}"))?;
        let section = parsed.sandbox;
        if let Some(value) = section.driver {
            config.driver = value;
        }
        if let Some(value) = section.mode {
            config.mode = SandboxMode::parse(&value)
                .ok_or_else(|| format!("invalid sandbox.mode: {value}"))?;
        }
        if let Some(value) = section.mount_mode {
            config.mount_mode = parse_mount(&value)?;
        }
        if let Some(value) = section.workspace {
            config.workspace = resolve_against(cwd, &value);
        }
        if let Some(value) = section.state_dir {
            config.state_dir = resolve_against(cwd, &value);
        }
        if let Some(value) = section.network {
            config.network_mode = value.to_ascii_lowercase();
        }
        if !section.allow_domains.is_empty() {
            config.allow_domains = section.allow_domains;
        }
        if let Some(value) = section.dynamic_approval {
            config.dynamic_approval = value;
        }
        if let Some(value) = section.strict_permissions {
            config.strict_permissions = value;
        }
        if !section.credentials.is_empty() {
            config.credentials = section.credentials;
        }
    }

    // 3. CLI arguments (highest precedence).
    let mut index = 0;
    let mut pending_overrides: Vec<(String, Option<String>)> = Vec::new();
    while index < args.len() {
        let arg = &args[index];
        if arg == "--" {
            config.command = args[index + 1..].to_vec();
            break;
        }
        index += 1;
    }
    index = 0;
    while index < args.len() {
        let arg = &args[index];
        match arg.as_str() {
            "--" => break,
            "--sandbox-config" => {
                index += 1;
                if args.get(index).is_none() {
                    return Err("--sandbox-config requires a value".into());
                }
            }
            other if other.starts_with("--sandbox-config=") => {
                if other.len() <= "--sandbox-config=".len() {
                    return Err("--sandbox-config requires a value".into());
                }
            }
            "--sandbox-driver" => {
                index += 1;
                let value = args.get(index).ok_or("--sandbox-driver requires a value")?;
                pending_overrides.push(("driver".into(), Some(value.clone())));
            }
            "--sandbox-mode" => {
                index += 1;
                let value = args.get(index).ok_or("--sandbox-mode requires a value")?;
                pending_overrides.push(("mode".into(), Some(value.clone())));
            }
            "--sandbox-mount" => {
                index += 1;
                let value = args.get(index).ok_or("--sandbox-mount requires a value")?;
                pending_overrides.push(("mount".into(), Some(value.clone())));
            }
            "--sandbox-workspace" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or("--sandbox-workspace requires a value")?;
                pending_overrides.push(("workspace".into(), Some(value.clone())));
            }
            "--sandbox-state-dir" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or("--sandbox-state-dir requires a value")?;
                pending_overrides.push(("state_dir".into(), Some(value.clone())));
            }
            "--sandbox-network" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or("--sandbox-network requires a value")?;
                pending_overrides.push(("network".into(), Some(value.clone())));
            }
            "--sandbox-allow-domain" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or("--sandbox-allow-domain requires a value")?;
                pending_overrides.push(("allow_domain".into(), Some(value.clone())));
            }
            "--sandbox-dynamic-approval" => {
                pending_overrides.push(("dynamic_approval".into(), None));
            }
            "--sandbox-strict-permissions" => {
                pending_overrides.push(("strict_permissions".into(), None));
            }
            "--sandbox-escalate" => {
                pending_overrides.push(("escalate".into(), None));
            }
            "--sandbox-confirm" => {
                pending_overrides.push(("confirm".into(), None));
            }
            other if other.starts_with("--sandbox-") => {
                return Err(format!("unknown sandbox flag: {other}"));
            }
            other => {
                config.command.push(other.to_string());
            }
        }
        index += 1;
    }
    let mut cli_domains: Vec<String> = Vec::new();
    for (key, value) in pending_overrides {
        match key.as_str() {
            "driver" => config.driver = value.unwrap_or_default(),
            "mode" => {
                let value = value.unwrap_or_default();
                config.mode = SandboxMode::parse(&value)
                    .ok_or_else(|| format!("invalid --sandbox-mode: {value}"))?;
            }
            "mount" => config.mount_mode = parse_mount(&value.unwrap_or_default())?,
            "workspace" => config.workspace = resolve_against(cwd, &value.unwrap_or_default()),
            "state_dir" => config.state_dir = resolve_against(cwd, &value.unwrap_or_default()),
            "network" => config.network_mode = value.unwrap_or_default().to_ascii_lowercase(),
            "allow_domain" => cli_domains.push(value.unwrap_or_default()),
            "dynamic_approval" => config.dynamic_approval = true,
            "strict_permissions" => config.strict_permissions = true,
            "confirm" => config.confirm = true,
            "escalate" => {
                // Explicit unsandboxed escalation; requires --sandbox-confirm.
                config.mode = SandboxMode::DangerFullAccess;
            }
            _ => {}
        }
    }
    if !cli_domains.is_empty() {
        config.allow_domains = cli_domains;
    }
    if !matches!(config.network_mode.as_str(), "deny" | "allow" | "allowlist") {
        return Err(format!("invalid network mode: {}", config.network_mode));
    }
    if config.mode == SandboxMode::DangerFullAccess && !config.confirm {
        return Err(
            "DangerFullAccess/off requires explicit --sandbox-confirm (never allow_always)".into(),
        );
    }
    Ok(config)
}

fn parse_bool(value: &str) -> Result<bool, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(format!("invalid boolean value: {other}")),
    }
}

fn parse_mount(value: &str) -> Result<WorkspaceMountMode, String> {
    match value.to_ascii_lowercase().as_str() {
        "bind" | "bind_mount" | "bind-mount" => Ok(WorkspaceMountMode::BindMount),
        "copy" | "isolated" | "isolated_copy" | "isolated-copy" => {
            Ok(WorkspaceMountMode::IsolatedCopy)
        }
        "overlay" => Ok(WorkspaceMountMode::Overlay),
        other => Err(format!("invalid mount mode: {other}")),
    }
}

fn resolve_against(cwd: &Path, value: &str) -> PathBuf {
    let path = Path::new(value);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

impl SandboxCliConfig {
    pub fn policy(&self) -> SandboxPolicy {
        let mut policy = if self.mode == SandboxMode::DangerFullAccess {
            SandboxPolicy::danger_full_access(&self.workspace)
        } else {
            SandboxPolicy::workspace_default(&self.workspace)
        };
        policy.mode = self.mode;
        policy.mount_mode = self.mount_mode;
        policy.network = match self.network_mode.as_str() {
            "allow" => NetworkPolicy::Allow,
            "allowlist" => NetworkPolicy::Allowlist {
                domains: self.allow_domains.clone(),
                dynamic_approval: self.dynamic_approval,
            },
            _ => NetworkPolicy::Deny,
        };
        policy.env.credentials = self.credentials.clone();
        policy
    }
}

/// Resolve a driver by name (`auto` probes seatbelt -> bwrap -> docker -> opensandbox).
pub async fn resolve_driver(
    name: &str,
    state_dir: &Path,
) -> Result<Arc<dyn SandboxDriver>, SandboxError> {
    match name {
        "auto" => {
            let mut failures = Vec::new();
            let candidates: Vec<Arc<dyn SandboxDriver>> = vec![
                Arc::new(
                    SeatbeltDriver::new()
                        .with_state_dir(state_dir)
                        .with_interactive(false),
                ),
                Arc::new(BubblewrapDriver::new()),
                Arc::new(DockerDriver::new().with_state_dir(state_dir)),
                Arc::new(OpenSandboxDriver),
            ];
            for candidate in candidates {
                match candidate.probe().await {
                    Ok(()) => return Ok(candidate),
                    Err(err) => failures.push(format!("{}: {err}", candidate.name())),
                }
            }
            Err(SandboxError::Unavailable(format!(
                "no sandbox driver available (fail-closed): {}",
                failures.join("; ")
            )))
        }
        "seatbelt" => {
            let driver = SeatbeltDriver::new().with_state_dir(state_dir);
            driver.probe().await?;
            Ok(Arc::new(driver))
        }
        "bwrap" | "bubblewrap" => {
            let driver = BubblewrapDriver::new();
            driver.probe().await?;
            Ok(Arc::new(driver))
        }
        "docker" => {
            let driver = DockerDriver::new().with_state_dir(state_dir);
            driver.probe().await?;
            Ok(Arc::new(driver))
        }
        "opensandbox" => {
            let driver = OpenSandboxDriver;
            driver.probe().await?;
            Ok(Arc::new(driver))
        }
        other => Err(SandboxError::Unavailable(format!(
            "unknown sandbox driver: {other}"
        ))),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let env: BTreeMap<String, String> = std::env::vars().collect();
    let config_path = find_config_path(&args);
    let config_text = match config_path
        .as_ref()
        .map(std::fs::read_to_string)
        .transpose()
    {
        Ok(text) => text,
        Err(err) => {
            eprintln!("loom-sandbox: failed to read config: {err}");
            return ExitCode::from(2);
        }
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let config = match parse_config(&args, &env, config_text.as_deref(), &cwd) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("loom-sandbox: {err}");
            return ExitCode::from(2);
        }
    };
    let driver = match resolve_driver(&config.driver, &config.state_dir).await {
        Ok(driver) => driver,
        Err(err) => {
            eprintln!("loom-sandbox: {err}");
            return ExitCode::from(1);
        }
    };
    let policy = config.policy();
    if config.command.is_empty() {
        println!(
            "loom-sandbox: driver={} mode={} mount={} network={} workspace={}",
            driver.name(),
            policy.mode.as_str(),
            policy.mount_mode.as_str(),
            config.network_mode,
            policy.workspace_root.display()
        );
        return ExitCode::SUCCESS;
    }
    let session_id = format!(
        "cli-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0)
    );
    let audit = Arc::new(AuditLog::new(&config.state_dir, &session_id));
    if policy.mode == SandboxMode::DangerFullAccess {
        let _ = audit.append(
            AuditRecord::now(session_id.clone(), "mode_changed")
                .with_target("off")
                .with_detail("explicit --sandbox-confirm"),
        );
    }
    let command = config.command.join(" ");
    let shell = SandboxShellBackend::with_session_id(Arc::clone(&driver), policy, session_id)
        .with_audit(Arc::clone(&audit))
        .with_stats(Arc::new(SandboxStats::new()));
    let mut sink = |_stream, text: &str| print!("{text}");
    let outcome = shell
        .exec(
            ShellExecRequest {
                command,
                workdir: config.workspace.clone(),
                timeout: None,
            },
            CancellationToken::new(),
            &mut sink,
        )
        .await;
    let result = match outcome {
        Ok(ShellExecOutput::Exited { exit_code, .. }) => exit_code.unwrap_or(0),
        Ok(ShellExecOutput::TimedOut { .. }) => {
            eprintln!("loom-sandbox: command timed out");
            124
        }
        Ok(ShellExecOutput::Cancelled { .. }) => 130,
        Err(err) => {
            eprintln!("loom-sandbox: {err}");
            1
        }
    };
    let _ = shell.destroy().await;
    ExitCode::from(result as u8)
}

fn find_config_path(args: &[String]) -> Option<PathBuf> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--sandbox-config" {
            return iter.next().map(PathBuf::from);
        }
        if let Some(value) = arg.strip_prefix("--sandbox-config=") {
            return Some(PathBuf::from(value));
        }
    }
    let default = std::env::current_dir().ok()?.join(".loom-sandbox.toml");
    default.is_file().then_some(default)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn precedence_cli_over_config_over_env() {
        let env = BTreeMap::from([
            ("SANDBOX_DRIVER".to_string(), "docker".to_string()),
            ("SANDBOX_MODE".to_string(), "ro".to_string()),
        ]);
        let config = r#"
[sandbox]
driver = "bwrap"
mode = "ws"
workspace = "/from/config"
network = "allowlist"
allow_domains = ["config.example"]
"#;
        let cli = args(&[
            "--sandbox-driver",
            "seatbelt",
            "--sandbox-mode",
            "ws",
            "--sandbox-workspace",
            "/from/cli",
            "--sandbox-allow-domain",
            "cli.example",
        ]);
        let parsed = parse_config(&cli, &env, Some(config), Path::new("/cwd")).unwrap();
        assert_eq!(parsed.driver, "seatbelt");
        assert_eq!(parsed.mode, SandboxMode::WorkspaceWrite);
        assert_eq!(parsed.workspace, PathBuf::from("/from/cli"));
        assert_eq!(parsed.allow_domains, vec!["cli.example".to_string()]);
        assert_eq!(parsed.network_mode, "allowlist");

        // Without CLI flags, config file beats env.
        let parsed = parse_config(&[], &env, Some(config), Path::new("/cwd")).unwrap();
        assert_eq!(parsed.driver, "bwrap");
        assert_eq!(parsed.mode, SandboxMode::WorkspaceWrite);
        assert_eq!(parsed.workspace, PathBuf::from("/from/config"));

        // Without config file, env applies.
        let parsed = parse_config(&[], &env, None, Path::new("/cwd")).unwrap();
        assert_eq!(parsed.driver, "docker");
        assert_eq!(parsed.mode, SandboxMode::ReadOnly);
    }

    #[test]
    fn off_mode_requires_explicit_confirmation() {
        let err = parse_config(
            &args(&["--sandbox-mode", "off"]),
            &BTreeMap::new(),
            None,
            Path::new("/cwd"),
        )
        .unwrap_err();
        assert!(err.contains("confirm"), "{err}");
        let parsed = parse_config(
            &args(&["--sandbox-mode", "off", "--sandbox-confirm"]),
            &BTreeMap::new(),
            None,
            Path::new("/cwd"),
        )
        .unwrap();
        assert_eq!(parsed.mode, SandboxMode::DangerFullAccess);
    }

    #[test]
    fn config_eq_flag_missing_value_and_credentials_are_parsed() {
        let config = r#"
[sandbox]
driver = "seatbelt"
credentials = [{ env_var = "OPENAI_API_KEY", placeholder = "ph", allowed_hosts = ["api.openai.com"] }]
"#;
        let parsed = parse_config(
            &args(&["--sandbox-config=custom.toml"]),
            &BTreeMap::new(),
            Some(config),
            Path::new("/cwd"),
        )
        .unwrap();
        assert_eq!(parsed.driver, "seatbelt");
        assert_eq!(parsed.credentials.len(), 1);
        assert_eq!(
            parsed.policy().env.credentials[0].allowed_hosts,
            vec!["api.openai.com".to_string()]
        );

        let err = parse_config(
            &args(&["--sandbox-config"]),
            &BTreeMap::new(),
            None,
            Path::new("/cwd"),
        )
        .unwrap_err();
        assert!(err.contains("--sandbox-config"), "{err}");
    }

    #[test]
    fn boolean_env_overrides_are_validated() {
        let env = BTreeMap::from([
            ("SANDBOX_DYNAMIC_APPROVAL".to_string(), "true".to_string()),
            ("SANDBOX_STRICT_PERMISSIONS".to_string(), "1".to_string()),
        ]);
        let parsed = parse_config(&[], &env, None, Path::new("/cwd")).unwrap();
        assert!(parsed.dynamic_approval);
        assert!(parsed.strict_permissions);

        let env = BTreeMap::from([("SANDBOX_DYNAMIC_APPROVAL".to_string(), "maybe".to_string())]);
        assert!(parse_config(&[], &env, None, Path::new("/cwd")).is_err());
    }

    #[tokio::test]
    async fn explicit_unavailable_driver_fails_closed() {
        let err = match resolve_driver("opensandbox", Path::new("/tmp")).await {
            Ok(_) => panic!("unavailable driver must fail closed"),
            Err(err) => err,
        };
        assert!(matches!(err, SandboxError::Unavailable(_)));
        let err = match resolve_driver("nope", Path::new("/tmp")).await {
            Ok(_) => panic!("unknown driver must fail closed"),
            Err(err) => err,
        };
        assert!(matches!(err, SandboxError::Unavailable(_)));
    }
}
