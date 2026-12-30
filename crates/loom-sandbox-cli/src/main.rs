//! Thin CLI wrapper for `loom-coding-agent` with sandbox config parsing,
//! driver selection (fail-closed), and command execution through the sandbox.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use async_trait::async_trait;
use loom_core::CancellationToken;
use loom_sandbox_container::{DockerDriver, OpenSandboxDriver};
use loom_sandbox_core::{
    AuditLog, AuditRecord, CredentialBinding, NetworkPolicy, SandboxDriver, SandboxError,
    SandboxMode, SandboxPolicy, WorkspaceMountMode,
};
use loom_sandbox_loom::{
    SandboxContributor, SandboxDriverFactory, SandboxShellBackend, SandboxStats,
    SlotUserInputBroker, UserInputNetworkBroker,
};
use loom_sandbox_os::{BubblewrapDriver, SeatbeltDriver};
use loom_sandbox_proxy::{NetworkApprovalBroker, NetworkApprovalDecision, NetworkApprovalRequest};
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
    pub network_explicit: bool,
    pub allow_domains: Vec<String>,
    pub dynamic_approval: bool,
    pub strict_permissions: bool,
    pub confirm: bool,
    /// Explicit single-command unsandboxed escalation (`--escalate`).
    pub escalate: bool,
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
            network_explicit: false,
            allow_domains: Vec::new(),
            dynamic_approval: false,
            strict_permissions: false,
            confirm: false,
            escalate: false,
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
#[serde(default, deny_unknown_fields)]
struct FileConfig {
    #[serde(default)]
    sandbox: FileSandbox,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileSandbox {
    driver: Option<String>,
    mode: Option<String>,
    mount_mode: Option<String>,
    workspace: Option<String>,
    state_dir: Option<String>,
    network: Option<String>,
    allow_domains: Option<Vec<String>>,
    dynamic_approval: Option<bool>,
    strict_permissions: Option<bool>,
    credentials: Option<Vec<CredentialBinding>>,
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
    let mut raw_mode: Option<String> = None;
    let mut raw_mount: Option<String> = None;
    let mut raw_network: Option<String> = None;
    let mut network_explicit = false;

    // Environment variables.
    if let Some(value) = env.get("SANDBOX_DRIVER") {
        config.driver = value.clone();
    }
    if let Some(value) = env.get("SANDBOX_MODE") {
        raw_mode = Some(value.clone());
    }
    if let Some(value) = env.get("SANDBOX_MOUNT") {
        raw_mount = Some(value.clone());
    }
    if let Some(value) = env.get("SANDBOX_WORKSPACE") {
        config.workspace = resolve_against(cwd, value);
    }
    if let Some(value) = env.get("SANDBOX_STATE_DIR") {
        config.state_dir = resolve_against(cwd, value);
    }
    if let Some(value) = env.get("SANDBOX_NETWORK") {
        raw_network = Some(value.clone());
        network_explicit = true;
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

    // Config file `[sandbox]` section.
    if let Some(text) = config_text {
        let parsed: FileConfig =
            toml::from_str(text).map_err(|err| format!("invalid sandbox config: {err}"))?;
        let section = parsed.sandbox;
        if let Some(value) = section.driver {
            config.driver = value;
        }
        if let Some(value) = section.mode {
            raw_mode = Some(value);
        }
        if let Some(value) = section.mount_mode {
            raw_mount = Some(value);
        }
        if let Some(value) = section.workspace {
            config.workspace = resolve_against(cwd, &value);
        }
        if let Some(value) = section.state_dir {
            config.state_dir = resolve_against(cwd, &value);
        }
        if let Some(value) = section.network {
            raw_network = Some(value);
            network_explicit = true;
        }
        if let Some(value) = section.allow_domains {
            config.allow_domains = value;
        }
        if let Some(value) = section.dynamic_approval {
            config.dynamic_approval = value;
        }
        if let Some(value) = section.strict_permissions {
            config.strict_permissions = value;
        }
        if let Some(value) = section.credentials {
            config.credentials = value;
        }
    }

    // CLI arguments override all lower-precedence sources.
    let mut index = 0;
    let mut after_separator = false;
    let mut cli_domains: Option<Vec<String>> = None;
    let mut cli_mode: Option<String> = None;
    let mut cli_mount: Option<String> = None;
    let mut cli_network: Option<String> = None;
    let mut cli_escalate = false;
    while index < args.len() {
        let arg = &args[index];
        index += 1;
        if after_separator {
            config.command.push(arg.clone());
            continue;
        }
        if arg == "--" {
            after_separator = true;
            continue;
        }
        let (flag, inline_value) = match arg.split_once('=') {
            Some((flag, value)) if flag.starts_with("--sandbox-") => {
                (flag, Some(value.to_string()))
            }
            _ => (arg.as_str(), None),
        };
        let mut take_value = |flag_name: &str| -> Result<String, String> {
            if let Some(value) = inline_value.clone() {
                if value.is_empty() {
                    return Err(format!("{flag_name} requires a value"));
                }
                return Ok(value);
            }
            let value = args
                .get(index)
                .ok_or_else(|| format!("{flag_name} requires a value"))?;
            if value.starts_with("--sandbox-") {
                return Err(format!("{flag_name} requires a value"));
            }
            index += 1;
            Ok(value.clone())
        };
        match flag {
            "--sandbox-config" => {
                let value = take_value("--sandbox-config")?;
                if value.is_empty() {
                    return Err("--sandbox-config requires a value".into());
                }
            }
            "--sandbox-driver" => config.driver = take_value("--sandbox-driver")?,
            "--sandbox-mode" => cli_mode = Some(take_value("--sandbox-mode")?),
            "--sandbox-mount" => cli_mount = Some(take_value("--sandbox-mount")?),
            "--sandbox-workspace" => {
                config.workspace = resolve_against(cwd, &take_value("--sandbox-workspace")?);
            }
            "--sandbox-state-dir" => {
                config.state_dir = resolve_against(cwd, &take_value("--sandbox-state-dir")?);
            }
            "--sandbox-network" => {
                cli_network = Some(take_value("--sandbox-network")?.to_ascii_lowercase());
            }
            "--sandbox-allow-domain" => {
                cli_domains
                    .get_or_insert_with(Vec::new)
                    .push(take_value("--sandbox-allow-domain")?);
            }
            "--sandbox-dynamic-approval" => {
                config.dynamic_approval = match inline_value.as_deref() {
                    Some(value) => parse_bool(value)?,
                    None => {
                        if let Some(next) = args.get(index)
                            && let Ok(parsed) = parse_bool(next)
                        {
                            index += 1;
                            parsed
                        } else {
                            true
                        }
                    }
                };
            }
            "--sandbox-strict-permissions" => {
                config.strict_permissions = match inline_value.as_deref() {
                    Some(value) => parse_bool(value)?,
                    None => {
                        if let Some(next) = args.get(index)
                            && let Ok(parsed) = parse_bool(next)
                        {
                            index += 1;
                            parsed
                        } else {
                            true
                        }
                    }
                };
            }
            "--sandbox-escalate" | "--escalate" => {
                if inline_value.is_some() {
                    return Err(format!("{flag} does not take a value"));
                }
                cli_escalate = true;
            }
            "--sandbox-confirm" | "--confirm" => {
                if inline_value.is_some() {
                    return Err(format!("{flag} does not take a value"));
                }
                config.confirm = true;
            }
            other if other.starts_with("--sandbox-") => {
                return Err(format!("unknown sandbox flag: {other}"));
            }
            other => config.command.push(other.to_string()),
        }
    }
    if let Some(values) = cli_domains {
        config.allow_domains = values;
    }
    if let Some(value) = cli_mode {
        raw_mode = Some(value);
    }
    if let Some(value) = cli_mount {
        raw_mount = Some(value);
    }
    if let Some(value) = cli_network {
        raw_network = Some(value);
    }
    if network_explicit || raw_network.is_some() {
        config.network_explicit = true;
    }
    config.mode = match raw_mode {
        Some(value) => {
            SandboxMode::parse(&value).ok_or_else(|| format!("invalid sandbox mode: {value}"))?
        }
        None => config.mode,
    };
    config.mount_mode = match raw_mount {
        Some(value) => parse_mount(&value)?,
        None => config.mount_mode,
    };
    if let Some(value) = raw_network {
        config.network_mode = value.to_ascii_lowercase();
    }
    if cli_escalate {
        config.escalate = true;
    }
    if !matches!(config.network_mode.as_str(), "deny" | "allow" | "allowlist") {
        return Err(format!("invalid network mode: {}", config.network_mode));
    }
    if config.mode == SandboxMode::DangerFullAccess && !config.confirm {
        return Err(
            "DangerFullAccess/off requires explicit --sandbox-confirm (never allow_always)".into(),
        );
    }
    if config.escalate && !config.confirm {
        return Err(
            "unsandboxed escalation requires explicit --sandbox-confirm (single command, never allow_always)"
                .into(),
        );
    }
    validate_credentials(&config.credentials)?;
    Ok(config)
}

fn validate_credentials(bindings: &[CredentialBinding]) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    for binding in bindings {
        if binding.env_var.trim().is_empty()
            || binding
                .env_var
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || b == b'_'))
        {
            return Err(format!("invalid credential env_var: {:?}", binding.env_var));
        }
        if !seen.insert(binding.env_var.as_str()) {
            return Err(format!(
                "duplicate credential binding for env_var {}",
                binding.env_var
            ));
        }
        if binding.allowed_hosts.is_empty()
            || binding
                .allowed_hosts
                .iter()
                .any(|host| host.trim().is_empty())
        {
            return Err(format!(
                "credential binding {} requires non-empty allowed_hosts",
                binding.env_var
            ));
        }
        if !binding.placeholder.is_empty() && binding.placeholder.chars().any(char::is_whitespace) {
            return Err(format!(
                "credential placeholder for {} must not contain whitespace",
                binding.env_var
            ));
        }
    }
    Ok(())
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
        if self.mode != SandboxMode::DangerFullAccess || self.network_explicit {
            policy.network = match self.network_mode.as_str() {
                "allow" => NetworkPolicy::Allow,
                "allowlist" => NetworkPolicy::Allowlist {
                    domains: self.allow_domains.clone(),
                    dynamic_approval: self.dynamic_approval,
                },
                _ => NetworkPolicy::Deny,
            };
        }
        policy.env.credentials = self.credentials.clone();
        policy
    }
}

impl SandboxCliConfig {
    pub fn permission_overlay(&self) -> loom_sandbox_loom::SandboxPermissionOverlay {
        loom_sandbox_loom::SandboxPermissionOverlay::new(self.policy())
            .with_strict(self.strict_permissions)
    }
}

fn shell_quote_argument(arg: &str) -> String {
    if !arg.is_empty()
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_+-./:=@%,".contains(&b))
    {
        return arg.to_string();
    }
    format!("'{}'", arg.replace('\'', "'\\''"))
}

fn build_shell_command(args: &[String]) -> String {
    if args.len() == 1 {
        return args[0].clone();
    }
    args.iter()
        .map(|arg| shell_quote_argument(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

fn exit_status_code(exit_code: Option<i32>, signal: Option<i32>) -> i32 {
    match (exit_code, signal) {
        (Some(code), _) => code,
        (None, Some(signal)) => 128 + signal,
        (None, None) => 1,
    }
}

fn seatbelt_with_network(
    state_dir: &Path,
    interactive: bool,
    broker: &Option<Arc<dyn NetworkApprovalBroker>>,
) -> SeatbeltDriver {
    let mut driver = SeatbeltDriver::new()
        .with_state_dir(state_dir)
        .with_interactive(interactive);
    if let Some(broker) = broker {
        driver = driver.with_approval_broker(Arc::clone(broker));
    }
    driver
}

/// Resolve a driver by name (`auto` probes seatbelt -> bwrap -> docker -> opensandbox).
pub async fn resolve_driver(
    name: &str,
    state_dir: &Path,
) -> Result<Arc<dyn SandboxDriver>, SandboxError> {
    resolve_driver_with_network(name, state_dir, false, None).await
}

/// Resolve a driver with an optional interactive network-approval channel.
pub async fn resolve_driver_with_network(
    name: &str,
    state_dir: &Path,
    interactive: bool,
    broker: Option<Arc<dyn NetworkApprovalBroker>>,
) -> Result<Arc<dyn SandboxDriver>, SandboxError> {
    match name {
        "auto" => {
            let mut failures = Vec::new();
            let candidates: Vec<Arc<dyn SandboxDriver>> = vec![
                Arc::new(seatbelt_with_network(state_dir, interactive, &broker)),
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
            let driver = seatbelt_with_network(state_dir, interactive, &broker);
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

/// Interactive terminal broker for dynamic outbound-domain approval. Any
/// non-interactive invocation or unrecognized answer fails closed as `Deny`.
#[derive(Debug, Default)]
struct TerminalNetworkBroker;

#[async_trait]
impl NetworkApprovalBroker for TerminalNetworkBroker {
    async fn request_approval(
        &self,
        request: NetworkApprovalRequest,
    ) -> Result<NetworkApprovalDecision, String> {
        tokio::task::spawn_blocking(move || prompt_terminal(request))
            .await
            .map_err(|err| format!("approval prompt task failed: {err}"))?
    }
}

fn prompt_terminal(request: NetworkApprovalRequest) -> Result<NetworkApprovalDecision, String> {
    use std::io::{BufRead, IsTerminal, Write};
    if !std::io::stdin().is_terminal() {
        return Ok(NetworkApprovalDecision::Deny);
    }
    let mut stderr = std::io::stderr().lock();
    writeln!(
        stderr,
        "[sandbox] Allow outbound connection to {}:{}?",
        request.host, request.port
    )
    .map_err(|err| err.to_string())?;
    write!(
        stderr,
        "Choose [1] Allow once, [2] Allow for session, [3] Deny (default deny): "
    )
    .map_err(|err| err.to_string())?;
    stderr.flush().map_err(|err| err.to_string())?;
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|err| err.to_string())?;
    Ok(parse_terminal_decision(&line))
}

fn parse_terminal_decision(answer: &str) -> NetworkApprovalDecision {
    match answer.trim().to_ascii_lowercase().as_str() {
        "1" | "allow once" | "once" | "allow_once" => NetworkApprovalDecision::AllowOnce,
        "2" | "allow for session" | "session" | "allow_session" => {
            NetworkApprovalDecision::AllowSession
        }
        _ => NetworkApprovalDecision::Deny,
    }
}

/// Thin adapter exposing [`SandboxContributor`] through
/// `loom-coding-agent`'s [`ExecutionContributor`](loom_coding_agent::ExecutionContributor)
/// contract.
struct CodingAgentSandboxContributor {
    inner: Arc<SandboxContributor>,
}

#[async_trait]
impl loom_coding_agent::ExecutionContributor for CodingAgentSandboxContributor {
    async fn attach(
        &self,
        ctx: &loom_coding_agent::ExecutionAttachContext<'_>,
        backends: &mut loom_coding_agent::ExecutionBackends,
    ) -> Result<loom_runtime::SessionContribution, loom_core::LoomError> {
        self.inner
            .attach_into(ctx, &mut backends.tools, &mut backends.task_backend)
            .await
    }
}

struct CliDriverFactory {
    driver_name: String,
    dynamic_approval: bool,
}

#[async_trait]
impl SandboxDriverFactory for CliDriverFactory {
    async fn create(
        &self,
        ctx: &loom_runtime::SessionAttachContext<'_>,
    ) -> Result<Arc<dyn SandboxDriver>, SandboxError> {
        let interactive = ctx.interactive && self.dynamic_approval;
        let broker: Option<Arc<dyn NetworkApprovalBroker>> = interactive.then(|| {
            Arc::new(UserInputNetworkBroker::new(Arc::new(
                SlotUserInputBroker::new(Arc::clone(&ctx.user_input_slot)),
            ))) as Arc<dyn NetworkApprovalBroker>
        });
        resolve_driver_with_network(&self.driver_name, ctx.state_dir, interactive, broker).await
    }
}

/// Split CLI args into `(sandbox_args, harness_args, has_separator)`.
///
/// When `--` is present, everything runs through the direct single-command
/// sandbox shell path so existing `-- <cmd>` semantics stay unchanged.
/// Otherwise `--sandbox-*` flags (plus `--escalate` / `--confirm`) are parsed
/// for the sandbox contributor and remaining flags are forwarded verbatim to
/// `loom_coding_agent::frontend::cli::run_with`.
fn split_sandbox_and_harness_args(args: &[String]) -> (Vec<String>, Vec<String>, bool) {
    if args.iter().any(|arg| arg == "--") {
        return (args.to_vec(), Vec::new(), true);
    }
    let mut sandbox_args = Vec::new();
    let mut harness_args = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        index += 1;
        let (flag, has_inline) = match arg.split_once('=') {
            Some((flag, _)) if flag.starts_with("--sandbox-") => (flag, true),
            _ => (arg.as_str(), false),
        };
        match flag {
            "--sandbox-config"
            | "--sandbox-driver"
            | "--sandbox-mode"
            | "--sandbox-mount"
            | "--sandbox-workspace"
            | "--sandbox-state-dir"
            | "--sandbox-network"
            | "--sandbox-allow-domain" => {
                sandbox_args.push(arg.clone());
                if !has_inline
                    && let Some(next) = args.get(index)
                    && !next.starts_with("--sandbox-")
                {
                    sandbox_args.push(next.clone());
                    index += 1;
                }
            }
            "--sandbox-dynamic-approval" | "--sandbox-strict-permissions" => {
                sandbox_args.push(arg.clone());
                if !has_inline
                    && let Some(next) = args.get(index)
                    && parse_bool(next).is_ok()
                {
                    sandbox_args.push(next.clone());
                    index += 1;
                }
            }
            "--sandbox-escalate" | "--escalate" | "--sandbox-confirm" | "--confirm" => {
                sandbox_args.push(arg.clone());
            }
            other if other.starts_with("--sandbox-") => {
                sandbox_args.push(arg.clone());
            }
            _ => harness_args.push(arg.clone()),
        }
    }
    (sandbox_args, harness_args, false)
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let env: BTreeMap<String, String> = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect();
    let (sandbox_args, harness_args, has_separator) = split_sandbox_and_harness_args(&args);
    let config_path = match find_config_path(&sandbox_args) {
        Ok(path) => path,
        Err(err) => {
            eprintln!("loom-sandbox: {err}");
            return ExitCode::from(2);
        }
    };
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
    let config = match parse_config(&sandbox_args, &env, config_text.as_deref(), &cwd) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("loom-sandbox: {err}");
            return ExitCode::from(2);
        }
    };

    // Thin harness CLI path: delegate non-`-- <cmd>` invocations (TUI, REPL,
    // headless `-p`, `--app-server`, `--version`, `--help`) to
    // `loom_coding_agent::frontend::cli::run_with` with the sandbox contributor
    // attached.
    let use_harness = !has_separator
        && (!harness_args.is_empty() || std::io::IsTerminal::is_terminal(&std::io::stdin()));
    if use_harness {
        if config.escalate {
            eprintln!(
                "loom-sandbox: --sandbox-escalate only applies to single-command `-- <cmd>` execution"
            );
            return ExitCode::from(2);
        }
        let policy = config.policy();
        let factory = Arc::new(CliDriverFactory {
            driver_name: config.driver.clone(),
            dynamic_approval: config.dynamic_approval,
        });
        let contributor = Arc::new(
            SandboxContributor::with_driver_factory(factory, policy)
                .with_strict(config.strict_permissions),
        );
        let adapter = Arc::new(CodingAgentSandboxContributor { inner: contributor });
        let options =
            loom_coding_agent::SessionOptions::default().with_execution_contributor(adapter);
        let code = loom_coding_agent::frontend::cli::run_with(harness_args, options).await;
        return ExitCode::from(code.clamp(0, 255) as u8);
    }

    let interactive =
        config.dynamic_approval && std::io::IsTerminal::is_terminal(&std::io::stdin());
    let broker: Option<Arc<dyn NetworkApprovalBroker>> = if interactive {
        Some(Arc::new(TerminalNetworkBroker))
    } else {
        None
    };
    let driver =
        match resolve_driver_with_network(&config.driver, &config.state_dir, interactive, broker)
            .await
        {
            Ok(driver) => driver,
            Err(err) => {
                eprintln!("loom-sandbox: {err}");
                return ExitCode::from(1);
            }
        };
    let policy = config.policy();
    let session_id = format!(
        "cli-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0)
    );
    let audit = Arc::new(AuditLog::new(&config.state_dir, &session_id));
    if policy.mode == SandboxMode::DangerFullAccess
        && let Err(err) = audit.append(
            AuditRecord::now(session_id.clone(), "mode_changed")
                .with_target("off")
                .with_detail("explicit host execution confirmation"),
        )
    {
        eprintln!("loom-sandbox: failed to write required mode-change record: {err}");
        return ExitCode::from(1);
    }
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
    let command = build_shell_command(&config.command);
    let stats = Arc::new(SandboxStats::new());
    let shell = SandboxShellBackend::with_session_id(Arc::clone(&driver), policy, session_id)
        .with_audit(Arc::clone(&audit))
        .with_stats(Arc::clone(&stats));
    let mut sink = |_stream, text: &str| print!("{text}");
    let request = ShellExecRequest {
        command,
        workdir: config.workspace.clone(),
        timeout: None,
    };
    let outcome = if config.escalate {
        match shell.approve_escalation_once(&request, "UNSANDBOXED cli --escalate --confirm") {
            Ok(ticket) => {
                shell
                    .exec_unsandboxed_once(ticket, request, CancellationToken::new(), &mut sink)
                    .await
            }
            Err(err) => Err(err),
        }
    } else {
        shell
            .exec(request, CancellationToken::new(), &mut sink)
            .await
    };
    let result = match outcome {
        Ok(ShellExecOutput::Exited {
            exit_code, signal, ..
        }) => exit_status_code(exit_code, signal),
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

fn find_config_path(args: &[String]) -> Result<Option<PathBuf>, String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        if arg == "--sandbox-config" {
            let value = iter
                .next()
                .ok_or_else(|| "--sandbox-config requires a value".to_string())?;
            if value.is_empty() || value.starts_with("--sandbox-") {
                return Err("--sandbox-config requires a value".into());
            }
            return Ok(Some(PathBuf::from(value)));
        }
        if let Some(value) = arg.strip_prefix("--sandbox-config=") {
            if value.is_empty() {
                return Err("--sandbox-config requires a value".into());
            }
            return Ok(Some(PathBuf::from(value)));
        }
    }
    let default = std::env::current_dir()
        .ok()
        .map(|cwd| cwd.join(".loom-sandbox.toml"));
    Ok(default.filter(|path| path.is_file()))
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

    #[test]
    fn separator_preserves_order_and_multi_arg_command_quoting() {
        let parsed = parse_config(
            &args(&["echo", "--", "hi"]),
            &BTreeMap::new(),
            None,
            Path::new("/cwd"),
        )
        .unwrap();
        assert_eq!(parsed.command, vec!["echo".to_string(), "hi".to_string()]);

        let parsed = parse_config(
            &args(&["--", "printf", "%s\n", "a b"]),
            &BTreeMap::new(),
            None,
            Path::new("/cwd"),
        )
        .unwrap();
        assert_eq!(build_shell_command(&parsed.command), "printf '%s\n' 'a b'");

        let parsed = parse_config(
            &args(&["--", "echo hello"]),
            &BTreeMap::new(),
            None,
            Path::new("/cwd"),
        )
        .unwrap();
        assert_eq!(build_shell_command(&parsed.command), "echo hello");
    }

    #[test]
    fn config_path_after_separator_is_not_loaded() {
        assert_eq!(
            find_config_path(&args(&["--", "echo", "--sandbox-config", "/tmp/x.toml"])).unwrap(),
            None
        );
        assert!(find_config_path(&args(&["--sandbox-config="])).is_err());
    }

    #[test]
    fn equals_flags_aliases_and_fail_closed_config_parsing() {
        let parsed = parse_config(
            &args(&[
                "--sandbox-driver=seatbelt",
                "--sandbox-mode=ws",
                "--sandbox-confirm",
            ]),
            &BTreeMap::new(),
            None,
            Path::new("/cwd"),
        )
        .unwrap();
        assert_eq!(parsed.driver, "seatbelt");
        assert_eq!(parsed.mode, SandboxMode::WorkspaceWrite);

        let parsed = parse_config(
            &args(&["--sandbox-mode=off", "--confirm"]),
            &BTreeMap::new(),
            None,
            Path::new("/cwd"),
        )
        .unwrap();
        assert_eq!(parsed.mode, SandboxMode::DangerFullAccess);

        let err = parse_config(
            &args(&[]),
            &BTreeMap::new(),
            Some("[sandbox]\ndrive = \"seatbelt\"\n"),
            Path::new("/cwd"),
        )
        .unwrap_err();
        assert!(err.contains("invalid sandbox config"), "{err}");
    }

    #[test]
    fn empty_config_list_overrides_env_and_higher_layer_wins_invalid_lower() {
        let env = BTreeMap::from([
            (
                "SANDBOX_ALLOW_DOMAINS".to_string(),
                "env.example".to_string(),
            ),
            ("SANDBOX_MODE".to_string(), "bogus".to_string()),
        ]);
        let parsed = parse_config(
            &args(&["--sandbox-mode", "ws"]),
            &env,
            Some("[sandbox]\nallow_domains = []\n"),
            Path::new("/cwd"),
        )
        .unwrap();
        assert_eq!(parsed.mode, SandboxMode::WorkspaceWrite);
        assert!(parsed.allow_domains.is_empty());
    }

    #[test]
    fn danger_policy_keeps_host_network_default_unless_explicit() {
        let parsed = parse_config(
            &args(&["--sandbox-mode", "off", "--sandbox-confirm"]),
            &BTreeMap::new(),
            None,
            Path::new("/cwd"),
        )
        .unwrap();
        assert!(matches!(parsed.policy().network, NetworkPolicy::Allow));
        assert!(!parsed.policy().env.is_denied("ANTHROPIC_API_KEY"));
        let parsed = parse_config(
            &args(&[
                "--sandbox-mode",
                "off",
                "--sandbox-confirm",
                "--sandbox-network",
                "deny",
            ]),
            &BTreeMap::new(),
            None,
            Path::new("/cwd"),
        )
        .unwrap();
        assert!(matches!(parsed.policy().network, NetworkPolicy::Deny));
    }

    #[test]
    fn boolean_flags_accept_space_separated_values_without_swallowing_commands() {
        let parsed = parse_config(
            &args(&["--sandbox-dynamic-approval", "false", "--", "echo", "hi"]),
            &BTreeMap::new(),
            None,
            Path::new("/cwd"),
        )
        .unwrap();
        assert!(!parsed.dynamic_approval);
        assert_eq!(parsed.command, vec!["echo".to_string(), "hi".to_string()]);

        let parsed = parse_config(
            &args(&["--sandbox-strict-permissions", "true", "--", "echo"]),
            &BTreeMap::new(),
            None,
            Path::new("/cwd"),
        )
        .unwrap();
        assert!(parsed.strict_permissions);
        assert_eq!(parsed.command, vec!["echo".to_string()]);
    }

    #[test]
    fn credential_bindings_are_validated() {
        let config = r#"
[sandbox]
credentials = [{ env_var = "API_KEY", allowed_hosts = [] }]
"#;
        assert!(parse_config(&[], &BTreeMap::new(), Some(config), Path::new("/cwd")).is_err());

        let config = r#"
[sandbox]
credentials = [
  { env_var = "API_KEY", allowed_hosts = ["api.example.com"] },
  { env_var = "API_KEY", allowed_hosts = ["api.example.com"] },
]
"#;
        assert!(parse_config(&[], &BTreeMap::new(), Some(config), Path::new("/cwd")).is_err());
    }

    #[test]
    fn terminal_network_decisions_fail_closed() {
        assert_eq!(
            parse_terminal_decision("1"),
            NetworkApprovalDecision::AllowOnce
        );
        assert_eq!(
            parse_terminal_decision(" Account "),
            NetworkApprovalDecision::Deny
        );
        assert_eq!(
            parse_terminal_decision("2\n"),
            NetworkApprovalDecision::AllowSession
        );
        assert_eq!(
            parse_terminal_decision("yes"),
            NetworkApprovalDecision::Deny
        );
    }

    #[test]
    fn signal_termination_maps_to_non_zero_status() {
        assert_eq!(exit_status_code(None, Some(15)), 143);
        assert_eq!(exit_status_code(None, None), 1);
        assert_eq!(exit_status_code(Some(0), Some(9)), 0);
    }

    #[test]
    fn escalation_requires_confirmation_and_keeps_session_policy() {
        let err = parse_config(
            &args(&["--sandbox-escalate", "--", "echo", "hi"]),
            &BTreeMap::new(),
            None,
            Path::new("/cwd"),
        )
        .unwrap_err();
        assert!(err.contains("confirm"), "{err}");

        let parsed = parse_config(
            &args(&["--sandbox-escalate", "--confirm", "--", "echo", "hi"]),
            &BTreeMap::new(),
            None,
            Path::new("/cwd"),
        )
        .unwrap();
        assert!(parsed.escalate);
        assert_eq!(parsed.mode, SandboxMode::WorkspaceWrite);
        assert_eq!(parsed.command, vec!["echo".to_string(), "hi".to_string()]);
    }

    #[test]
    fn split_args_routes_harness_flags_separately_from_sandbox_flags() {
        let (sandbox, harness, sep) = split_sandbox_and_harness_args(&args(&[
            "--sandbox-driver",
            "seatbelt",
            "-p",
            "/sandbox status",
            "--sandbox-strict-permissions=true",
        ]));
        assert!(!sep);
        assert_eq!(
            sandbox,
            args(&[
                "--sandbox-driver",
                "seatbelt",
                "--sandbox-strict-permissions=true"
            ])
        );
        assert_eq!(harness, args(&["-p", "/sandbox status"]));

        let (sandbox, harness, sep) = split_sandbox_and_harness_args(&args(&[
            "--sandbox-driver",
            "seatbelt",
            "--",
            "echo",
            "hi",
        ]));
        assert!(sep);
        assert!(harness.is_empty());
        assert_eq!(sandbox.len(), 5);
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
