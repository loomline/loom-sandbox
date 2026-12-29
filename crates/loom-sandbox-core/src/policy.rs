//! Declarative sandbox policy model and path-matching helpers.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Isolation mode for filesystem writes inside a sandbox session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxMode {
    ReadOnly,
    WorkspaceWrite,
    DangerFullAccess,
}

impl SandboxMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "ro",
            Self::WorkspaceWrite => "ws",
            Self::DangerFullAccess => "off",
        }
    }

    pub fn parse(input: &str) -> Option<Self> {
        match input.trim().to_ascii_lowercase().as_str() {
            "ro" | "read-only" | "read_only" | "readonly" => Some(Self::ReadOnly),
            "ws" | "workspace-write" | "workspace_write" | "workspacewrite" => {
                Some(Self::WorkspaceWrite)
            }
            "off" | "danger" | "danger-full-access" | "danger_full_access" => {
                Some(Self::DangerFullAccess)
            }
            _ => None,
        }
    }

    pub fn allows_writes(self) -> bool {
        !matches!(self, Self::ReadOnly)
    }
}

/// Strategy for exposing the host workspace into a container or micro-VM sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceMountMode {
    BindMount,
    IsolatedCopy,
    Overlay,
}

impl WorkspaceMountMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BindMount => "bind",
            Self::IsolatedCopy => "copy",
            Self::Overlay => "overlay",
        }
    }
}

/// Outbound network policy enforced by OS proxies or container/OpenSandbox egress gateways.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum NetworkPolicy {
    Deny,
    Allow,
    Allowlist {
        domains: Vec<String>,
        #[serde(default)]
        dynamic_approval: bool,
    },
}

impl NetworkPolicy {
    pub fn denies_all(&self) -> bool {
        matches!(self, Self::Deny)
    }

    pub fn allows_all(&self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// Environment variable scrubbing and placeholder credential binding policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvPolicy {
    pub allow_vars: Vec<String>,
    pub deny_patterns: Vec<String>,
    /// Explicit bindings of host credential sources that are only injected by
    /// the credential proxy, never exported into sandbox processes.
    pub credentials: Vec<CredentialBinding>,
}

impl Default for EnvPolicy {
    fn default() -> Self {
        Self {
            allow_vars: vec![
                "PATH".to_string(),
                "HOME".to_string(),
                "LANG".to_string(),
                "LC_ALL".to_string(),
                "TERM".to_string(),
                "TMPDIR".to_string(),
                "USER".to_string(),
            ],
            deny_patterns: default_deny_env_patterns(),
            credentials: Vec::new(),
        }
    }
}

impl EnvPolicy {
    /// Returns `true` when `key` must never be exposed to a sandbox process.
    pub fn is_denied(&self, key: &str) -> bool {
        let upper = key.to_ascii_uppercase();
        self.deny_patterns
            .iter()
            .any(|pattern| glob_match_upper(&pattern.to_ascii_uppercase(), &upper))
    }

    /// Filter host environment down to the minimal allowlist, stripping any
    /// sensitive variable regardless of the allowlist.
    pub fn filter_env(
        &self,
        host: &BTreeMap<String, String>,
        extra: &BTreeMap<String, String>,
    ) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (key, value) in host {
            if self.is_denied(key) {
                continue;
            }
            if self
                .allow_vars
                .iter()
                .any(|allowed| allowed == key || allowed == "*")
            {
                out.insert(key.clone(), value.clone());
            }
        }
        for (key, value) in extra {
            if self.is_denied(key) {
                continue;
            }
            if self
                .allow_vars
                .iter()
                .any(|allowed| allowed == key || allowed == "*")
            {
                out.insert(key.clone(), value.clone());
            }
        }
        out
    }
}

fn glob_match_upper(pattern: &str, value: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let value: Vec<char> = value.chars().collect();
    let (mut p, mut v) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut matched = 0usize;
    while v < value.len() {
        if p < pattern.len() && pattern[p] == value[v] {
            p += 1;
            v += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            p += 1;
            matched = v;
        } else if let Some(star_pos) = star {
            p = star_pos + 1;
            matched += 1;
            v = matched;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

/// Credential binding source that the host proxy loads into memory; the
/// sandbox only sees the placeholder token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialBinding {
    pub env_var: String,
    #[serde(default)]
    pub placeholder: String,
    pub allowed_hosts: Vec<String>,
}

/// Default host env variables that are never forwarded into a sandbox.
pub fn default_deny_env_patterns() -> Vec<String> {
    vec![
        "*_API_KEY".into(),
        "*_TOKEN".into(),
        "*_SECRET".into(),
        "*_PASSWORD".into(),
        "*_CREDENTIALS".into(),
        "AWS_*".into(),
        "GH_TOKEN".into(),
        "GITHUB_TOKEN".into(),
        "ANTHROPIC_API_KEY".into(),
        "OPENAI_API_KEY".into(),
        "API_KEY".into(),
        "TOKEN".into(),
        "SECRET".into(),
        "PASSWORD".into(),
        "CREDENTIALS".into(),
        "SSH_AUTH_SOCK".into(),
        "*_KEY".into(),
        "*_AUTH".into(),
        "*_COOKIE".into(),
    ]
}

/// Resource ceilings applied to sandboxed commands and sessions.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResourceLimits {
    pub max_cpu_seconds: Option<u64>,
    pub max_memory_bytes: Option<u64>,
    pub max_pids: Option<u32>,
    pub max_output_bytes: Option<u64>,
    pub max_timeout: Option<Duration>,
    pub default_timeout: Option<Duration>,
}

/// Complete declarative policy for one sandbox session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    pub mode: SandboxMode,
    pub workspace_root: PathBuf,
    pub mount_mode: WorkspaceMountMode,
    pub extra_read_paths: Vec<PathBuf>,
    pub extra_write_paths: Vec<PathBuf>,
    pub deny_read_paths: Vec<PathBuf>,
    pub deny_write_paths: Vec<PathBuf>,
    pub network: NetworkPolicy,
    pub env: EnvPolicy,
    pub limits: ResourceLimits,
}

impl SandboxPolicy {
    /// Conservative workspace-write default: denies network and protects
    /// `.git`/`.loom`/`.env*` from writes while blocking sensitive host
    /// credential paths from reads.
    pub fn workspace_default(workspace_root: impl Into<PathBuf>) -> Self {
        let workspace_root = workspace_root.into();
        let mut deny_write_paths = vec![
            workspace_root.join(".git"),
            workspace_root.join(".loom"),
            workspace_root.join(".env*"),
        ];
        if let Some(home) = host_home() {
            deny_write_paths.push(home.join(".ssh"));
            deny_write_paths.push(home.join(".aws"));
            deny_write_paths.push(home.join(".gnupg"));
            deny_write_paths.push(home.join(".loom"));
        }
        Self {
            mode: SandboxMode::WorkspaceWrite,
            workspace_root,
            mount_mode: WorkspaceMountMode::BindMount,
            extra_read_paths: Vec::new(),
            extra_write_paths: Vec::new(),
            deny_read_paths: Self::default_deny_read_paths(),
            deny_write_paths,
            network: NetworkPolicy::Deny,
            env: EnvPolicy::default(),
            limits: ResourceLimits::default(),
        }
    }

    /// Default sensitive host paths that sandboxed processes may never read.
    pub fn default_deny_read_paths() -> Vec<PathBuf> {
        let mut paths = vec![PathBuf::from("/etc/shadow"), PathBuf::from("/etc/sudoers")];
        if let Some(home) = host_home() {
            for rel in [
                ".ssh",
                ".aws",
                ".gnupg",
                ".config/gh",
                ".loom/credentials.toml",
                ".netrc",
                ".git-credentials",
            ] {
                paths.push(home.join(rel));
            }
        }
        paths
    }

    /// Danger-full-access policy for explicit host execution (never silent).
    pub fn danger_full_access(workspace_root: impl Into<PathBuf>) -> Self {
        let mut policy = Self::workspace_default(workspace_root);
        policy.mode = SandboxMode::DangerFullAccess;
        policy.network = NetworkPolicy::Allow;
        policy.deny_read_paths.clear();
        policy.deny_write_paths.clear();
        // Host-direct mode must expose the real host environment; there is no
        // credential proxy or sandbox process to scrub it for.
        policy.env.allow_vars = vec!["*".to_string()];
        policy.env.deny_patterns.clear();
        policy
    }

    /// Read-only policy rooted at `workspace_root`.
    pub fn read_only(workspace_root: impl Into<PathBuf>) -> Self {
        let mut policy = Self::workspace_default(workspace_root);
        policy.mode = SandboxMode::ReadOnly;
        policy
    }

    pub fn with_network(mut self, network: NetworkPolicy) -> Self {
        self.network = network;
        self
    }

    pub fn with_extra_read_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.extra_read_paths.push(path.into());
        self
    }

    pub fn with_extra_write_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.extra_write_paths.push(path.into());
        self
    }

    pub fn with_deny_read_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.deny_read_paths.push(path.into());
        self
    }

    pub fn with_deny_write_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.deny_write_paths.push(path.into());
        self
    }

    /// True when `path` is explicitly denied for reads (honors `*` patterns).
    pub fn is_read_denied(&self, path: &Path) -> bool {
        path_matches_any(path, &self.deny_read_paths)
    }

    /// True when `path` is explicitly denied for writes (honors `*` patterns).
    /// A top-level `.git`/`.loom` deny entry also protects nested repositories
    /// and workflow directories inside the workspace, matching container and
    /// search protections.
    pub fn is_write_denied(&self, path: &Path) -> bool {
        if path_matches_any(path, &self.deny_write_paths) {
            return true;
        }
        let normalized = normalize_lexical(path);
        let Ok(relative) = normalized.strip_prefix(normalize_lexical(&self.workspace_root)) else {
            return false;
        };
        for protected in [".git", ".loom"] {
            let root_entry = self.workspace_root.join(protected);
            let opted_in = self
                .deny_write_paths
                .iter()
                .any(|entry| normalize_lexical(entry) == normalize_lexical(&root_entry));
            if !opted_in {
                continue;
            }
            let matched = relative.components().any(|component| match component {
                Component::Normal(part) => {
                    if path_case_insensitive() {
                        part.to_string_lossy().eq_ignore_ascii_case(protected)
                    } else {
                        part == protected
                    }
                }
                _ => false,
            });
            if matched {
                return true;
            }
        }
        false
    }

    /// True when `path` is inside `workspace_root`, `extra_read_paths`, or a
    /// writable extra path (writable paths must also be readable to edit).
    pub fn read_scope_contains(&self, path: &Path) -> bool {
        prefix_contains(&self.workspace_root, path)
            || self
                .extra_read_paths
                .iter()
                .chain(self.extra_write_paths.iter())
                .any(|root| prefix_contains(root, path))
    }

    /// True when `path` is inside `workspace_root` or `extra_write_paths`.
    pub fn write_scope_contains(&self, path: &Path) -> bool {
        prefix_contains(&self.workspace_root, path)
            || self
                .extra_write_paths
                .iter()
                .any(|root| prefix_contains(root, path))
    }

    /// Validate a read path against the policy, returning the deny kind and a
    /// human-readable hint when blocked.
    pub fn check_read(&self, path: &Path) -> Result<(), (DenyKind, String)> {
        if self.mode == SandboxMode::DangerFullAccess {
            return Ok(());
        }
        if self.is_read_denied(path) {
            return Err((
                DenyKind::Read,
                format!("path {} is on the sandbox deny-read list", path.display()),
            ));
        }
        if !self.read_scope_contains(path) {
            return Err((
                DenyKind::Read,
                format!("path {} is outside the sandbox read scope", path.display()),
            ));
        }
        Ok(())
    }

    /// Validate a write path against the policy.
    pub fn check_write(&self, path: &Path) -> Result<(), (DenyKind, String)> {
        if self.mode == SandboxMode::DangerFullAccess {
            return Ok(());
        }
        if !self.mode.allows_writes() {
            return Err((
                DenyKind::Write,
                format!(
                    "sandbox mode {} forbids writes to {}",
                    self.mode.as_str(),
                    path.display()
                ),
            ));
        }
        if self.is_write_denied(path) || self.is_read_denied(path) {
            return Err((
                DenyKind::Write,
                format!("path {} is on the sandbox deny-write list", path.display()),
            ));
        }
        if !self.write_scope_contains(path) {
            return Err((
                DenyKind::Write,
                format!("path {} is outside the sandbox write scope", path.display()),
            ));
        }
        Ok(())
    }
}

/// Category of sandbox denial used in structured `[sandbox-denied:<kind>]` errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DenyKind {
    Read,
    Write,
    Network,
    Lifetime,
    Escalation,
}

impl DenyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Network => "network",
            Self::Lifetime => "lifetime",
            Self::Escalation => "escalation",
        }
    }

    /// Short label used in the TUI footer counters (`r`, `w`, `net`).
    pub fn short_label(self) -> &'static str {
        match self {
            Self::Read => "r",
            Self::Write => "w",
            Self::Network => "net",
            Self::Lifetime | Self::Escalation => "other",
        }
    }
}

fn host_home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// Lexically normalize a path without touching the filesystem.
pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.has_root() {
                    out.push("..");
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

fn path_case_insensitive() -> bool {
    cfg!(any(target_os = "macos", target_os = "windows"))
}

/// Returns `true` when `path` equals `root` or lies beneath it.
pub fn prefix_contains(root: &Path, path: &Path) -> bool {
    let root = normalize_lexical(root);
    let path = normalize_lexical(path);
    if !path_case_insensitive() {
        return path.starts_with(&root);
    }
    let root_parts: Vec<String> = root
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect();
    let path_parts: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect();
    path_parts.len() >= root_parts.len() && path_parts[..root_parts.len()] == root_parts
}

/// Match `path` against denial entries; entries may end with `*` to match a
/// filename or suffix prefix (e.g. `<workspace>/.env*`).
pub fn path_matches_any(path: &Path, denied: &[PathBuf]) -> bool {
    let path = normalize_lexical(path);
    let path_str = path.to_string_lossy().replace('\\', "/");
    let path_cmp = if path_case_insensitive() {
        path_str.to_lowercase()
    } else {
        path_str
    };
    for entry in denied {
        let raw = entry.to_string_lossy().replace('\\', "/");
        if let Some(prefix) = raw.strip_suffix('*') {
            let prefix_path = normalize_lexical(Path::new(prefix));
            let prefix_cmp = if path_case_insensitive() {
                prefix_path.to_string_lossy().to_lowercase()
            } else {
                prefix_path.to_string_lossy().into_owned()
            };
            if path_cmp.starts_with(&prefix_cmp) {
                return true;
            }
            if let (Some(parent), Some(name_prefix)) =
                (prefix_path.parent(), prefix_path.file_name())
                && name_prefix.to_string_lossy().starts_with('.')
            {
                let parent_cmp = if path_case_insensitive() {
                    parent.to_string_lossy().to_lowercase()
                } else {
                    parent.to_string_lossy().into_owned()
                };
                let name_prefix_cmp = if path_case_insensitive() {
                    name_prefix.to_string_lossy().to_lowercase()
                } else {
                    name_prefix.to_string_lossy().into_owned()
                };
                if let Some(relative) = path_cmp.strip_prefix(&parent_cmp)
                    && (relative.is_empty() || relative.starts_with(['/', '\\']))
                    && relative
                        .split(['/', '\\'])
                        .any(|part| !part.is_empty() && part.starts_with(&name_prefix_cmp))
                {
                    return true;
                }
            }
        } else if prefix_contains(entry, &path) {
            return true;
        }
    }
    false
}

/// Existing filesystem entries beneath `entry`'s parent whose name matches a
/// trailing-`*` denial entry (for example `<workspace>/.env*` matches nested
/// `.env`/`.env.local` files anywhere under the workspace). Symlinked
/// directories are never descended into.
pub fn wildcard_matching_entries(entry: &Path) -> Vec<PathBuf> {
    fn walk(dir: &Path, name_prefix: &str, out: &mut Vec<PathBuf>, depth: usize) {
        if depth > 64 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let matches = if cfg!(any(target_os = "macos", target_os = "windows")) {
                name.to_lowercase().starts_with(&name_prefix.to_lowercase())
            } else {
                name.starts_with(name_prefix)
            };
            if matches {
                out.push(path);
                continue;
            }
            if file_type.is_dir() && !file_type.is_symlink() {
                walk(&path, name_prefix, out, depth + 1);
            }
        }
    }

    let raw = entry.to_string_lossy();
    let Some(prefix_raw) = raw.strip_suffix('*') else {
        return Vec::new();
    };
    if prefix_raw.is_empty() {
        return Vec::new();
    }
    let (parent, name_prefix) = if prefix_raw.ends_with('/') {
        (
            PathBuf::from(prefix_raw.trim_end_matches('/')),
            String::new(),
        )
    } else {
        let prefix = Path::new(prefix_raw);
        let Some(parent) = prefix.parent() else {
            return Vec::new();
        };
        let Some(name_prefix) = prefix.file_name().and_then(|n| n.to_str()) else {
            return Vec::new();
        };
        (parent.to_path_buf(), name_prefix.to_string())
    };
    if !parent.is_dir() {
        return Vec::new();
    }
    let mut out = Vec::new();
    walk(&parent, &name_prefix, &mut out, 0);
    out.sort();
    out
}

/// Redact common secret-bearing key/value pairs from a string before audit persistence.
pub fn redact_secrets(text: &str) -> String {
    use std::sync::OnceLock;

    static SECRET_RE: OnceLock<regex::Regex> = OnceLock::new();
    static URL_USERINFO_RE: OnceLock<regex::Regex> = OnceLock::new();
    static BEARER_RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = SECRET_RE.get_or_init(|| {
        regex::Regex::new(
            r#"(?i)\b([a-z0-9_-]*(?:api[_-]?key|access[_-]?key|private[_-]?key|token|secret|password|passwd|passphrase|authorization|cookie|credentials?)[a-z0-9_-]*)\b(\s*["']?\s*[:=]\s*)(?:(bearer|basic)\s+)?((?:"[^"]*"|'[^']*'|[^\s"',&}]+))"#,
        )
        .expect("secret redaction regex")
    });
    let url_re = URL_USERINFO_RE.get_or_init(|| {
        regex::Regex::new(r#"(?i)([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^@\s/]+)@"#)
            .expect("url userinfo regex")
    });
    let bearer_re = BEARER_RE.get_or_init(|| {
        regex::Regex::new(r#"(?i)\b((?:bearer|basic)\s+)([a-z0-9._~+/=-]{8,})"#)
            .expect("bearer regex")
    });
    let redacted = re.replace_all(text, |caps: &regex::Captures<'_>| {
        let scheme = caps
            .get(3)
            .map(|m| format!("{} ", m.as_str()))
            .unwrap_or_default();
        format!("{}{}{}[REDACTED]", &caps[1], &caps[2], scheme)
    });
    let redacted = url_re.replace_all(&redacted, "${1}[REDACTED]@");
    bearer_re
        .replace_all(&redacted, "${1}[REDACTED]")
        .into_owned()
}

/// Resolve the effective timeout for an execution, applying the session's
/// default and maximum ceilings.
pub fn effective_timeout(limits: &ResourceLimits, requested: Option<Duration>) -> Option<Duration> {
    let mut timeout = requested.or(limits.default_timeout);
    if timeout.is_none() {
        timeout = limits.max_timeout;
    }
    if let (Some(current), Some(max)) = (timeout, limits.max_timeout)
        && current > max
    {
        timeout = Some(max);
    }
    timeout
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_default_denies_network_and_protects_paths() {
        let policy = SandboxPolicy::workspace_default("/tmp/demo");
        assert_eq!(policy.mode, SandboxMode::WorkspaceWrite);
        assert_eq!(policy.network, NetworkPolicy::Deny);
        assert!(policy.is_write_denied(Path::new("/tmp/demo/.git/hooks/pre-commit")));
        assert!(policy.is_write_denied(Path::new("/tmp/demo/.loom/state")));
        assert!(policy.is_write_denied(Path::new("/tmp/demo/.env")));
        assert!(!policy.is_write_denied(Path::new("/tmp/demo/src/main.rs")));
    }

    #[test]
    fn check_write_respects_read_only_mode_and_scope() {
        let policy = SandboxPolicy::read_only("/tmp/demo");
        let err = policy.check_write(Path::new("/tmp/demo/a")).unwrap_err();
        assert_eq!(err.0, DenyKind::Write);

        let policy = SandboxPolicy::workspace_default("/tmp/demo");
        let err = policy.check_write(Path::new("/etc/passwd")).unwrap_err();
        assert_eq!(err.0, DenyKind::Write);
        assert!(policy.check_write(Path::new("/tmp/demo/a")).is_ok());
    }

    #[test]
    fn env_filter_strips_secrets_even_if_allowlisted() {
        let mut policy = EnvPolicy::default();
        policy.allow_vars.push("*".into());
        let mut env = BTreeMap::new();
        env.insert("PATH".into(), "/usr/bin".into());
        env.insert("ANTHROPIC_API_KEY".into(), "sk-live".into());
        env.insert("AWS_SECRET_ACCESS_KEY".into(), "aws".into());
        let filtered = policy.filter_env(&env, &BTreeMap::new());
        assert_eq!(filtered.get("PATH").map(String::as_str), Some("/usr/bin"));
        assert!(!filtered.contains_key("ANTHROPIC_API_KEY"));
        assert!(!filtered.contains_key("AWS_SECRET_ACCESS_KEY"));
    }

    #[test]
    fn deny_read_defaults_block_ssh() {
        let policy = SandboxPolicy::workspace_default("/tmp/demo");
        if let Some(home) = host_home() {
            let ssh = home.join(".ssh/id_rsa");
            assert!(policy.is_read_denied(&ssh));
            let err = policy.check_read(&ssh).unwrap_err();
            assert_eq!(err.0, DenyKind::Read);
        }
    }

    #[test]
    fn redact_secrets_masks_values() {
        let redacted = redact_secrets("API_KEY=sk-secret TOKEN: abc");
        assert!(!redacted.contains("sk-secret"));
        assert!(!redacted.contains("abc\n"));
        assert!(redacted.contains("[REDACTED]"));

        let bearer = redact_secrets("Authorization: Bearer sk-live-12345");
        assert!(!bearer.contains("sk-live-12345"), "{bearer}");
        assert!(bearer.contains("[REDACTED]"), "{bearer}");

        let json = redact_secrets(r#"{"access_token":"tok-123"}"#);
        assert!(!json.contains("tok-123"), "{json}");
        assert!(json.contains("[REDACTED]"), "{json}");

        let aws = redact_secrets("AWS_SECRET_ACCESS_KEY=aws-secret-value");
        assert!(!aws.contains("aws-secret-value"), "{aws}");
        let quoted = redact_secrets(r#"password="my secret value""#);
        assert!(!quoted.contains("secret value"), "{quoted}");
        let url = redact_secrets("https://user:hunter2@example.com/x");
        assert!(!url.contains("hunter2"), "{url}");
        let cookie = redact_secrets("Cookie: session=abc123");
        assert!(!cookie.contains("abc123"), "{cookie}");
    }

    #[test]
    fn danger_full_access_bypasses_scope_and_deny_lists() {
        let policy = SandboxPolicy::danger_full_access("/tmp/demo");
        assert!(policy.check_read(Path::new("/etc/hostname")).is_ok());
        assert!(policy.check_write(Path::new("/tmp/outside.txt")).is_ok());
    }

    #[test]
    fn default_env_denies_plain_secret_names() {
        let mut policy = EnvPolicy::default();
        policy.allow_vars.push("*".into());
        let env = BTreeMap::from([
            ("API_KEY".to_string(), "secret".to_string()),
            ("TOKEN".to_string(), "secret".to_string()),
            ("PASSWORD".to_string(), "secret".to_string()),
            ("PATH".to_string(), "/usr/bin".to_string()),
        ]);
        let filtered = policy.filter_env(&env, &BTreeMap::new());
        assert!(!filtered.contains_key("API_KEY"));
        assert!(!filtered.contains_key("TOKEN"));
        assert!(!filtered.contains_key("PASSWORD"));
        assert!(filtered.contains_key("PATH"));
    }

    #[test]
    fn effective_timeout_applies_default_and_cap() {
        let mut limits = ResourceLimits {
            default_timeout: Some(Duration::from_secs(5)),
            max_timeout: Some(Duration::from_secs(10)),
            ..ResourceLimits::default()
        };
        assert_eq!(
            effective_timeout(&limits, None),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            effective_timeout(&limits, Some(Duration::from_secs(30))),
            Some(Duration::from_secs(10))
        );
        limits.default_timeout = None;
        assert_eq!(
            effective_timeout(&limits, None),
            Some(Duration::from_secs(10))
        );
    }

    #[test]
    fn nested_env_files_are_write_denied() {
        let policy = SandboxPolicy::workspace_default("/tmp/demo");
        assert!(policy.is_write_denied(Path::new("/tmp/demo/sub/.env")));
        assert!(policy.is_write_denied(Path::new("/tmp/demo/pkg/.env.local")));
    }

    #[test]
    fn danger_full_access_passes_host_env_and_secret_vars() {
        let policy = SandboxPolicy::danger_full_access("/tmp/demo");
        let host = BTreeMap::from([
            ("PATH".to_string(), "/usr/bin".to_string()),
            (
                "ANTHROPIC_API_KEY".to_string(),
                "sk-live-secret".to_string(),
            ),
            ("CUSTOM_VAR".to_string(), "custom".to_string()),
        ]);
        assert!(!policy.env.is_denied("ANTHROPIC_API_KEY"));
        let filtered = policy.env.filter_env(&host, &BTreeMap::new());
        assert_eq!(
            filtered.get("ANTHROPIC_API_KEY").map(String::as_str),
            Some("sk-live-secret")
        );
        assert_eq!(
            filtered.get("CUSTOM_VAR").map(String::as_str),
            Some("custom")
        );
    }

    #[test]
    fn credential_binding_placeholder_is_optional_in_serde() {
        let binding: CredentialBinding =
            serde_json::from_str(r#"{"env_var":"API_KEY","allowed_hosts":["api.example.com"]}"#)
                .unwrap();
        assert_eq!(binding.env_var, "API_KEY");
        assert!(binding.placeholder.is_empty());
    }

    #[test]
    fn wildcard_matching_entries_finds_nested_env_files() {
        let ws = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(ws.path().join("sub/deep")).unwrap();
        std::fs::write(ws.path().join(".env"), b"a").unwrap();
        std::fs::write(ws.path().join("sub/.env.local"), b"b").unwrap();
        std::fs::write(ws.path().join("sub/deep/.envrc"), b"c").unwrap();
        std::fs::write(ws.path().join("sub/keep.txt"), b"d").unwrap();
        let matches = wildcard_matching_entries(&ws.path().join(".env*"));
        assert!(matches.contains(&ws.path().join(".env")), "{matches:?}");
        assert!(
            matches.contains(&ws.path().join("sub/.env.local")),
            "{matches:?}"
        );
        assert!(
            matches.contains(&ws.path().join("sub/deep/.envrc")),
            "{matches:?}"
        );
        assert!(
            !matches.contains(&ws.path().join("sub/keep.txt")),
            "{matches:?}"
        );
    }

    #[test]
    fn env_policy_supports_internal_wildcards_and_filters_extra() {
        let mut policy = EnvPolicy::default();
        policy.allow_vars.push("*".into());
        policy.deny_patterns.push("*_PASS*".into());
        assert!(policy.is_denied("DB_PASS_VALUE"));
        let extra = BTreeMap::from([
            ("SAFE".to_string(), "ok".to_string()),
            ("AWS_SECRET_ACCESS_KEY".to_string(), "secret".to_string()),
        ]);
        let filtered = policy.filter_env(&BTreeMap::new(), &extra);
        assert!(filtered.contains_key("SAFE"));
        assert!(!filtered.contains_key("AWS_SECRET_ACCESS_KEY"));
    }
}

#[cfg(test)]
mod extra_write_read_scope_tests {
    use super::*;

    #[test]
    fn extra_write_paths_are_readable() {
        let policy =
            SandboxPolicy::workspace_default("/tmp/ws").with_extra_write_path("/tmp/cache");
        assert!(policy.check_read(Path::new("/tmp/cache/out.json")).is_ok());
        assert!(policy.check_write(Path::new("/tmp/cache/out.json")).is_ok());
        let policy = SandboxPolicy::read_only("/tmp/ws").with_extra_write_path("/tmp/cache");
        assert!(policy.check_read(Path::new("/tmp/cache/out.json")).is_ok());
        assert!(
            policy
                .check_write(Path::new("/tmp/cache/out.json"))
                .is_err()
        );
    }

    #[test]
    fn nested_git_and_loom_are_write_denied_when_workspace_entries_are_protected() {
        let policy = SandboxPolicy::workspace_default("/tmp/ws");
        assert!(policy.is_write_denied(Path::new("/tmp/ws/sub/.git/config")));
        assert!(policy.is_write_denied(Path::new("/tmp/ws/a/b/.loom/state")));
        assert!(!policy.is_write_denied(Path::new("/tmp/ws/sub/src/main.rs")));
        let mut custom = policy.clone();
        custom
            .deny_write_paths
            .retain(|entry| !entry.ends_with(".git") && !entry.ends_with(".loom"));
        assert!(!custom.is_write_denied(Path::new("/tmp/ws/sub/.git/config")));
    }
}
