//! macOS Seatbelt (`sandbox-exec`) driver generating per-session SBPL profiles.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use loom_core::CancellationToken;
use loom_sandbox_core::{
    AuditLog, DenialObserver, ExecEvent, ExecOutcome, ExecSpec, NetworkPolicy, SandboxDriver,
    SandboxError, SandboxHandle, SandboxMode, SandboxPolicy, WorkspaceMountMode,
    cleanup_orphaned_dirs, cleanup_orphaned_dirs_with_name_fallback, effective_timeout,
    mark_owned_dir, safe_session_component,
};
use loom_sandbox_proxy::{
    CredentialStore, NetworkApprovalBroker, ProxyConfig, ProxyHandle, start_proxy,
};

use crate::process::{
    SpawnedCommand, canonicalize_preserving_final, canonicalize_with_missing, run_command,
};

static NEXT_OS_SESSION: AtomicU64 = AtomicU64::new(0);

struct SeatbeltSession {
    policy: SandboxPolicy,
    profile_path: PathBuf,
    dir: PathBuf,
    workdir: PathBuf,
    tracked_pids: Arc<Mutex<Vec<u32>>>,
    proxy: Option<ProxyHandle>,
    extra_env: BTreeMap<String, String>,
}

/// macOS Seatbelt driver; fails closed when `sandbox-exec` is unavailable.
#[derive(Default)]
pub struct SeatbeltDriver {
    sessions: Mutex<HashMap<String, SeatbeltSession>>,
    state_dir: Option<PathBuf>,
    broker: Option<Arc<dyn NetworkApprovalBroker>>,
    interactive: bool,
    approval_timeout: Option<Duration>,
    denial_observers: Mutex<HashMap<String, Arc<dyn DenialObserver>>>,
}

impl std::fmt::Debug for SeatbeltDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeatbeltDriver").finish()
    }
}

impl SeatbeltDriver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Configure the state directory used for per-session audit logs and proxy CA files.
    pub fn with_state_dir(mut self, state_dir: impl Into<PathBuf>) -> Self {
        self.state_dir = Some(state_dir.into());
        self
    }

    /// Configure the dynamic domain approval broker (interactive host UI channel).
    pub fn with_approval_broker(mut self, broker: Arc<dyn NetworkApprovalBroker>) -> Self {
        self.broker = Some(broker);
        self
    }

    /// Mark whether the session has an interactive approval channel. Non-interactive
    /// sessions fail closed for unknown domains.
    pub fn with_interactive(mut self, interactive: bool) -> Self {
        self.interactive = interactive;
        self
    }

    pub fn with_approval_timeout(mut self, timeout: Duration) -> Self {
        self.approval_timeout = Some(timeout);
        self
    }

    fn session<T>(
        &self,
        handle: &SandboxHandle,
        f: impl FnOnce(&SeatbeltSession) -> Result<T, SandboxError>,
    ) -> Result<T, SandboxError> {
        let guard = self
            .sessions
            .lock()
            .map_err(|_| SandboxError::execution("seatbelt session lock poisoned"))?;
        let session = guard.get(&handle.session_id).ok_or_else(|| {
            SandboxError::execution(format!("unknown seatbelt session {}", handle.session_id))
        })?;
        f(session)
    }
}

#[cfg(target_os = "macos")]
fn sandbox_exec_path() -> Option<PathBuf> {
    // Never discover the security boundary launcher through a
    // process-controlled PATH: only fixed, root-owned system locations are
    // trusted, otherwise we fail closed.
    for candidate in ["/usr/bin/sandbox-exec", "/bin/sandbox-exec"] {
        let path = PathBuf::from(candidate);
        if is_trusted_launcher(&path) {
            return Some(path);
        }
    }
    None
}

#[cfg(unix)]
fn is_trusted_launcher(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    meta.is_file() && meta.uid() == 0 && (meta.mode() & 0o022) == 0
}

#[cfg(not(unix))]
fn is_trusted_launcher(path: &Path) -> bool {
    path.is_file()
}

#[cfg(not(target_os = "macos"))]
fn sandbox_exec_path() -> Option<PathBuf> {
    None
}

#[async_trait]
impl SandboxDriver for SeatbeltDriver {
    fn name(&self) -> &'static str {
        "seatbelt"
    }

    async fn probe(&self) -> Result<(), SandboxError> {
        if !cfg!(target_os = "macos") {
            return Err(SandboxError::Unavailable(
                "seatbelt driver is only available on macOS".into(),
            ));
        }
        if sandbox_exec_path().is_none() {
            return Err(SandboxError::Unavailable(
                "sandbox-exec binary not found; seatbelt driver unavailable".into(),
            ));
        }
        Ok(())
    }

    async fn prepare_session(
        &self,
        session_id: &str,
        policy: &SandboxPolicy,
    ) -> Result<SandboxHandle, SandboxError> {
        self.probe().await?;
        if !matches!(policy.mount_mode, WorkspaceMountMode::BindMount) {
            return Err(SandboxError::Unavailable(format!(
                "seatbelt driver only supports bind mount workspaces, not {}",
                policy.mount_mode.as_str()
            )));
        }
        let workspace_root = canonicalize_with_missing(&policy.workspace_root);
        if !workspace_root.is_dir() {
            return Err(SandboxError::execution(format!(
                "workspace root {} does not exist",
                workspace_root.display()
            )));
        }
        let canonical_policy = canonicalize_policy(policy);
        // Tear down any previous session for this id before allocating a proxy
        // CA directory, otherwise cleanup of the old session would delete the
        // newly written session CA bundle.
        let mut previous_session = {
            let mut guard = self
                .sessions
                .lock()
                .map_err(|_| SandboxError::execution("seatbelt session lock poisoned"))?;
            guard.remove(session_id)
        };
        if let Some(previous) = previous_session.take() {
            cleanup_seatbelt_session(previous);
        }
        let mut proxy: Option<ProxyHandle> = None;
        let mut extra_env = BTreeMap::new();
        if let NetworkPolicy::Allowlist { .. } = &canonical_policy.network {
            let state_dir = self
                .state_dir
                .clone()
                .unwrap_or_else(|| std::env::temp_dir().join("loom-sandbox-state"));
            let audit = Arc::new(AuditLog::new(&state_dir, session_id));
            let credentials = CredentialStore::from_bindings(&canonical_policy.env.credentials);
            let denial_observer = self
                .denial_observers
                .lock()
                .ok()
                .and_then(|observers| observers.get(session_id).cloned());
            let config = ProxyConfig {
                session_id: session_id.to_string(),
                network: canonical_policy.network.clone(),
                broker: self.broker.clone(),
                approval_timeout: self.approval_timeout.unwrap_or(Duration::from_secs(60)),
                interactive: self.interactive,
                audit,
                credentials,
                state_dir: state_dir
                    .join("sandbox")
                    .join(safe_session_component(session_id))
                    .join("proxy"),
                extra_upstream_ca_pem: None,
                denial_observer,
            };
            let handle = start_proxy(config).await?;
            extra_env = handle.env_overrides();
            proxy = Some(handle);
        }
        let proxy_port = proxy.as_ref().map(|handle| handle.port());
        let mut extra_read_literals = Vec::new();
        if let Some(handle) = &proxy {
            extra_read_literals.push(handle.ca_pem_path().to_path_buf());
        }
        let profile = build_seatbelt_profile_with_read_paths(
            &canonical_policy,
            &workspace_root,
            proxy_port,
            &extra_read_literals,
        );
        let base_dir = std::env::temp_dir().join("loom-sandbox-os");
        let _ = cleanup_orphaned_dirs_with_name_fallback(&base_dir);
        if let Some(state_dir) = &self.state_dir {
            let _ = cleanup_orphaned_dirs(&state_dir.join("sandbox"));
        }
        let id = NEXT_OS_SESSION.fetch_add(1, Ordering::Relaxed);
        let safe_session: String = session_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let dir = base_dir.join(format!("{safe_session}-{}-{id}", std::process::id()));
        mark_owned_dir(&dir, std::process::id())?;
        let profile_path = dir.join("profile.sb");
        std::fs::write(&profile_path, profile).map_err(|err| {
            SandboxError::execution(format!(
                "write seatbelt profile {}: {err}",
                profile_path.display()
            ))
        })?;
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| SandboxError::execution("seatbelt session lock poisoned"))?;
        guard.insert(
            session_id.to_string(),
            SeatbeltSession {
                policy: canonical_policy,
                profile_path,
                dir,
                workdir: workspace_root,
                tracked_pids: Arc::new(Mutex::new(Vec::new())),
                proxy,
                extra_env,
            },
        );
        Ok(SandboxHandle {
            session_id: session_id.to_string(),
            driver_name: self.name().to_string(),
        })
    }

    async fn exec(
        &self,
        handle: &SandboxHandle,
        spec: ExecSpec,
        cancel: CancellationToken,
        on_output: &mut (dyn FnMut(ExecEvent) + Send),
    ) -> Result<ExecOutcome, SandboxError> {
        let sandbox_exec = sandbox_exec_path()
            .ok_or_else(|| SandboxError::Unavailable("sandbox-exec binary not found".into()))?;
        let (profile_path, session_policy, workdir, env, tracked_pids) =
            self.session(handle, |session| {
                let workdir = if spec.workdir.as_os_str().is_empty() {
                    session.workdir.clone()
                } else if spec.workdir.is_absolute() {
                    canonicalize_with_missing(&spec.workdir)
                } else {
                    canonicalize_with_missing(&session.workdir.join(&spec.workdir))
                };
                if !workdir.is_dir() {
                    return Err(SandboxError::execution(format!(
                        "workdir {} does not exist",
                        workdir.display()
                    )));
                }
                session
                    .policy
                    .check_read(&workdir)
                    .map_err(|(kind, hint)| {
                        SandboxError::denied(kind, workdir.display().to_string(), hint)
                    })?;
                let host_env: BTreeMap<String, String> = std::env::vars_os()
                    .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
                    .collect();
                let mut filtered = policy_env(&session.policy, &spec.env, &host_env);
                for (key, value) in &session.extra_env {
                    filtered.insert(key.clone(), value.clone());
                }
                Ok((
                    session.profile_path.clone(),
                    session.policy.clone(),
                    workdir,
                    filtered,
                    Arc::clone(&session.tracked_pids),
                ))
            })?;
        let timeout = effective_timeout(&session_policy.limits, spec.timeout);
        let command = if session_policy.mode == SandboxMode::DangerFullAccess {
            SpawnedCommand {
                program: "/bin/bash".into(),
                args: vec!["-c".into(), spec.command],
                workdir,
                env,
                timeout,
                max_output_bytes: session_policy.limits.max_output_bytes,
                max_cpu_seconds: session_policy.limits.max_cpu_seconds,
                max_memory_bytes: session_policy.limits.max_memory_bytes,
                max_pids: session_policy.limits.max_pids,
            }
        } else {
            SpawnedCommand {
                program: sandbox_exec.to_string_lossy().into_owned(),
                args: vec![
                    "-f".into(),
                    profile_path.to_string_lossy().into_owned(),
                    "/bin/bash".into(),
                    "-c".into(),
                    spec.command,
                ],
                workdir,
                env,
                timeout,
                max_output_bytes: session_policy.limits.max_output_bytes,
                max_cpu_seconds: session_policy.limits.max_cpu_seconds,
                max_memory_bytes: session_policy.limits.max_memory_bytes,
                max_pids: session_policy.limits.max_pids,
            }
        };
        run_command(command, cancel, tracked_pids, on_output).await
    }

    async fn set_network_allowlist(
        &self,
        handle: &SandboxHandle,
        domains: &[String],
    ) -> Result<(), SandboxError> {
        self.session(handle, |session| {
            let Some(proxy) = &session.proxy else {
                return Err(SandboxError::execution(
                    "seatbelt session was not started with an allowlist proxy",
                ));
            };
            proxy.set_session_domains(domains);
            Ok(())
        })
    }

    fn set_denial_observer(&self, session_id: &str, observer: Arc<dyn DenialObserver>) {
        if let Ok(mut observers) = self.denial_observers.lock() {
            observers.insert(session_id.to_string(), observer);
        }
    }

    async fn destroy(&self, handle: &SandboxHandle) -> Result<(), SandboxError> {
        if let Ok(mut observers) = self.denial_observers.lock() {
            observers.remove(&handle.session_id);
        }
        let session = {
            let mut guard = self
                .sessions
                .lock()
                .map_err(|_| SandboxError::execution("seatbelt session lock poisoned"))?;
            guard.remove(&handle.session_id)
        };
        if let Some(session) = session {
            cleanup_seatbelt_session(session);
        }
        Ok(())
    }
}

fn cleanup_seatbelt_session(session: SeatbeltSession) {
    if let Some(proxy) = &session.proxy {
        proxy.shutdown();
        if let Some(dir) = proxy.ca_pem_path().parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
    if let Ok(mut pids) = session.tracked_pids.lock() {
        for pid in pids.drain(..) {
            #[cfg(unix)]
            unsafe {
                libc::kill(-(pid as i32), libc::SIGKILL);
            }
        }
    }
    let _ = std::fs::remove_dir_all(&session.dir);
}

fn policy_env(
    policy: &SandboxPolicy,
    spec_env: &BTreeMap<String, String>,
    host_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut env = policy.env.filter_env(host_env, spec_env);
    if !env.contains_key("PATH") && !policy.env.is_denied("PATH") {
        env.insert(
            "PATH".into(),
            "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin".into(),
        );
    }
    env
}

/// Keep both the lexical entry and its resolved symlink target so a workspace
/// symlink (for example `.git -> .real_git`) cannot retarget a protected path.
fn expand_deny_paths(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for path in paths {
        let preserved = canonicalize_preserving_final(path);
        let resolved = canonicalize_with_missing(path);
        if !out.contains(&preserved) {
            out.push(preserved);
        }
        if !out.contains(&resolved) {
            out.push(resolved);
        }
    }
    out
}

fn canonicalize_policy(policy: &SandboxPolicy) -> SandboxPolicy {
    let mut out = policy.clone();
    out.workspace_root = canonicalize_with_missing(&policy.workspace_root);
    out.extra_read_paths = policy
        .extra_read_paths
        .iter()
        .map(|p| canonicalize_with_missing(p))
        .collect();
    out.extra_write_paths = policy
        .extra_write_paths
        .iter()
        .map(|p| canonicalize_with_missing(p))
        .collect();
    out.deny_read_paths = expand_deny_paths(&policy.deny_read_paths);
    out.deny_write_paths = expand_deny_paths(&policy.deny_write_paths);
    out
}

fn escape_sbpl(path: &str) -> String {
    path.replace('\\', "\\\\").replace('"', "\\\"")
}

fn path_literal(entry: &Path) -> String {
    let raw = entry.to_string_lossy();
    format!("\"{}\"", escape_sbpl(&raw))
}

fn escape_regex_literal(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len() * 2);
    for ch in text.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|'
        ) {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped.replace('"', "\\\"")
}

fn wildcard_regex(entry: &Path) -> Option<String> {
    let raw = entry.to_string_lossy();
    let prefix = raw.strip_suffix('*')?;
    let prefix = prefix.trim_end_matches('/');
    let (parent, name_prefix) = match prefix.rsplit_once('/') {
        Some((parent, name)) => (parent, name),
        None => ("", prefix),
    };
    let escaped_parent = escape_regex_literal(parent);
    let escaped_name = escape_regex_literal(name_prefix);
    let pattern = if escaped_parent.is_empty() {
        format!("^/?(.*/)?{escaped_name}")
    } else {
        format!("^{escaped_parent}/(.*/)?{escaped_name}")
    };
    Some(format!("(regex #\"{pattern}\")"))
}

/// Render the SBPL profile enforcing read/write/network policy for `policy`.
pub fn build_seatbelt_profile(policy: &SandboxPolicy, workspace_root: &Path) -> String {
    build_seatbelt_profile_for_port(policy, workspace_root, None)
}

/// Render the SBPL profile, optionally permitting outbound connections only to
/// the session filtering proxy on loopback for allowlist networking.
pub fn build_seatbelt_profile_for_port(
    policy: &SandboxPolicy,
    workspace_root: &Path,
    proxy_port: Option<u16>,
) -> String {
    build_seatbelt_profile_with_read_paths(policy, workspace_root, proxy_port, &[])
}

/// Render the SBPL profile with additional literal files (such as the session
/// proxy CA certificate) readable by sandboxed processes.
pub fn build_seatbelt_profile_with_read_paths(
    policy: &SandboxPolicy,
    workspace_root: &Path,
    proxy_port: Option<u16>,
    extra_read_literals: &[PathBuf],
) -> String {
    if policy.mode == SandboxMode::DangerFullAccess {
        return "(version 1)\n(allow default)\n".to_string();
    }
    let mut out = String::new();
    out.push_str("(version 1)\n");
    out.push_str("(deny default)\n");
    out.push_str("(allow process-fork)\n");
    out.push_str("(allow process-exec)\n");
    out.push_str("(allow sysctl-read)\n");
    out.push_str("(allow file-read-metadata)\n");
    // System runtime paths required to launch shells, dyld, and standard tools.
    out.push_str("(allow file-read* (literal \"/\")");
    for dir in [
        "/usr",
        "/bin",
        "/sbin",
        "/System",
        "/Library",
        "/private/etc",
        "/private/var/db",
        "/private/var/select",
        "/dev",
        "/private/dev",
        "/opt/homebrew",
        "/usr/local",
    ] {
        out.push_str(&format!(" (subpath \"{dir}\")"));
    }
    out.push_str(&format!(
        " (subpath \"{}\")",
        escape_sbpl(&workspace_root.to_string_lossy())
    ));
    for path in policy
        .extra_read_paths
        .iter()
        .chain(policy.extra_write_paths.iter())
    {
        out.push_str(&format!(
            " (subpath \"{}\")",
            escape_sbpl(&path.to_string_lossy())
        ));
    }
    for path in extra_read_literals {
        out.push_str(&format!(
            " (literal \"{}\")",
            escape_sbpl(&path.to_string_lossy())
        ));
    }
    out.push_str(")\n");

    // Writes.
    out.push_str("(allow file-write* (literal \"/dev/null\") (literal \"/dev/stdout\") (literal \"/dev/stderr\"))");
    if policy.mode == SandboxMode::WorkspaceWrite {
        out.push_str(&format!(
            "\n(allow file-write* (subpath \"{}\")",
            escape_sbpl(&workspace_root.to_string_lossy())
        ));
        for path in &policy.extra_write_paths {
            out.push_str(&format!(
                " (subpath \"{}\")",
                escape_sbpl(&path.to_string_lossy())
            ));
        }
        out.push_str(")\n");
    } else {
        out.push('\n');
    }

    // Deny rules come after allows (Seatbelt last-match-wins).
    if !policy.deny_read_paths.is_empty() {
        out.push_str("(deny file-read*");
        for entry in &policy.deny_read_paths {
            if let Some(regex) = wildcard_regex(entry) {
                out.push(' ');
                out.push_str(&regex);
            } else {
                out.push_str(&format!(" (subpath {})", path_literal(entry)));
            }
        }
        out.push_str(")\n");
    }
    if !policy.deny_write_paths.is_empty() {
        out.push_str("(deny file-write*");
        for entry in &policy.deny_write_paths {
            if let Some(regex) = wildcard_regex(entry) {
                out.push(' ');
                out.push_str(&regex);
            } else {
                out.push_str(&format!(" (subpath {})", path_literal(entry)));
            }
        }
        let workspace_regex = escape_regex_literal(&workspace_root.to_string_lossy());
        for protected in [".git", ".loom"] {
            if policy.is_write_denied(&workspace_root.join(protected)) {
                let name = escape_regex_literal(protected);
                out.push_str(&format!(
                    " (regex #\"^{workspace_regex}/(.*/)?{name}(/|$)\")"
                ));
            }
        }
        out.push_str(")\n");
    }
    if policy.mode == SandboxMode::ReadOnly {
        // Read-only sessions cannot even modify the workspace; /dev/null stays allowed above.
    }

    match &policy.network {
        NetworkPolicy::Deny => {}
        NetworkPolicy::Allow => {
            out.push_str("(allow network*)\n");
        }
        NetworkPolicy::Allowlist { .. } => {
            if let Some(port) = proxy_port {
                out.push_str(&format!(
                    "(allow network-outbound (remote ip \"localhost:{port}\"))\n"
                ));
            }
        }
    }
    out
}

/// Helper for tests: canonicalize and render a profile for a policy.
pub fn profile_for_policy(policy: &SandboxPolicy) -> String {
    let canonical = canonicalize_policy(policy);
    let workspace = canonical.workspace_root.clone();
    build_seatbelt_profile(&canonical, &workspace)
}

/// Execute a single sandboxed command once using a temporary profile.
pub async fn exec_ephemeral(
    policy: &SandboxPolicy,
    spec: ExecSpec,
    cancel: CancellationToken,
    on_output: &mut (dyn FnMut(ExecEvent) + Send),
) -> Result<ExecOutcome, SandboxError> {
    let driver = SeatbeltDriver::new();
    let session_id = format!(
        "ephemeral-{}",
        NEXT_OS_SESSION.fetch_add(1, Ordering::Relaxed)
    );
    let handle = driver.prepare_session(&session_id, policy).await?;
    let result = driver.exec(&handle, spec, cancel, on_output).await;
    let _ = driver.destroy(&handle).await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_grants_access_to_injected_ca_literal() {
        let policy =
            SandboxPolicy::workspace_default("/tmp/ws").with_network(NetworkPolicy::Allowlist {
                domains: vec!["example.com".into()],
                dynamic_approval: false,
            });
        let ca = PathBuf::from("/tmp/state/sandbox/s/proxy/loom-sandbox-ca.pem");
        let profile = build_seatbelt_profile_with_read_paths(
            &policy,
            Path::new("/tmp/ws"),
            Some(12345),
            std::slice::from_ref(&ca),
        );
        assert!(
            profile.contains(r#"(literal "/tmp/state/sandbox/s/proxy/loom-sandbox-ca.pem")"#),
            "{profile}"
        );
        assert!(profile.contains(r#"(remote ip "localhost:12345")"#));
    }

    #[test]
    fn profile_grants_read_and_write_for_extra_write_paths() {
        let policy =
            SandboxPolicy::workspace_default("/tmp/ws").with_extra_write_path("/tmp/cache");
        let profile = build_seatbelt_profile(&policy, Path::new("/tmp/ws"));
        let allow_sections = &profile[..profile.find("(deny file-").expect("deny section")];
        assert!(
            allow_sections.matches(r#"(subpath "/tmp/cache")"#).count() >= 2,
            "extra write path must be both readable and writable: {profile}"
        );
    }

    #[test]
    fn wildcard_deny_regex_escapes_regex_metacharacters() {
        let entry = PathBuf::from("/tmp/ws/.env[1]*");
        let regex = wildcard_regex(&entry).expect("regex");
        assert!(regex.contains(r"\[1\]"), "{regex}");
    }
}
