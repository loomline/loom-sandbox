//! Credential Injection Proxy support: placeholder tokens bound to host
//! credentials held only in proxy memory.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use loom_sandbox_core::CredentialBinding;

static NEXT_PLACEHOLDER: AtomicU64 = AtomicU64::new(0);

/// One active credential known only to the host proxy.
#[derive(Clone, PartialEq, Eq)]
pub struct ActiveCredential {
    pub env_var: String,
    pub placeholder: String,
    pub real_value: String,
    pub allowed_hosts: Vec<String>,
}

impl fmt::Debug for ActiveCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveCredential")
            .field("env_var", &self.env_var)
            .field("placeholder", &self.placeholder)
            .field("real_value", &"[REDACTED]")
            .field("allowed_hosts", &self.allowed_hosts)
            .finish()
    }
}

/// In-memory credential store (real secrets never leave the host process
/// except substituted into requests for allowlisted hosts).
#[derive(Default, Clone)]
pub struct CredentialStore {
    credentials: Vec<ActiveCredential>,
}

impl fmt::Debug for CredentialStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialStore")
            .field("credentials", &self.credentials)
            .finish()
    }
}

impl CredentialStore {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Build a store from explicit policy bindings, loading each real value
    /// from the host environment variable named by `env_var`.
    pub fn from_bindings(bindings: &[CredentialBinding]) -> Self {
        Self::from_bindings_with(bindings, |env_var| std::env::var(env_var).ok())
    }

    pub fn from_bindings_with(
        bindings: &[CredentialBinding],
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Self {
        let mut credentials = Vec::new();
        for binding in bindings {
            let Some(real_value) = lookup(&binding.env_var) else {
                continue;
            };
            if real_value.is_empty() {
                continue;
            }
            let placeholder = if binding.placeholder.is_empty() {
                format!("loom_vault_placeholder_{}", random_token())
            } else {
                binding.placeholder.clone()
            };
            credentials.push(ActiveCredential {
                env_var: binding.env_var.clone(),
                placeholder,
                real_value,
                allowed_hosts: binding.allowed_hosts.clone(),
            });
        }
        Self { credentials }
    }

    pub fn from_active(credentials: Vec<ActiveCredential>) -> Self {
        Self { credentials }
    }

    pub fn is_empty(&self) -> bool {
        self.credentials.is_empty()
    }

    pub fn credentials(&self) -> &[ActiveCredential] {
        &self.credentials
    }

    /// True when any credential binding applies to `host`.
    pub fn has_binding_for(&self, host: &str) -> bool {
        self.credentials
            .iter()
            .any(|credential| host_allowed(host, &credential.allowed_hosts))
    }

    /// Replace placeholders with real values in `text`, only for bindings whose
    /// allowlist matches `host`.
    pub fn inject(&self, host: &str, text: &str) -> String {
        String::from_utf8_lossy(&self.inject_bytes(host, text.as_bytes())).into_owned()
    }

    /// Byte-preserving placeholder substitution for HTTP bodies that may be binary.
    /// Substitution is single-pass and longest-placeholder-first so overlapping
    /// placeholders or placeholder-like secret values can never be re-scanned.
    pub fn inject_bytes(&self, host: &str, bytes: &[u8]) -> Vec<u8> {
        let pairs: Vec<(&[u8], &[u8])> = self
            .credentials
            .iter()
            .filter(|credential| host_allowed(host, &credential.allowed_hosts))
            .map(|credential| {
                (
                    credential.placeholder.as_bytes(),
                    credential.real_value.as_bytes(),
                )
            })
            .collect();
        replace_all_single_pass(bytes, &pairs)
    }

    /// Redact any real credential values from a response destined for the sandbox.
    pub fn redact(&self, text: &str) -> String {
        String::from_utf8_lossy(&self.redact_bytes(text.as_bytes())).into_owned()
    }

    /// Byte-preserving redaction for responses that may contain binary payloads.
    /// Single-pass replacement prevents a short secret from mutating the
    /// inserted `[REDACTED]` marker or overlapping longer secrets.
    pub fn redact_bytes(&self, bytes: &[u8]) -> Vec<u8> {
        let pairs: Vec<(&[u8], &[u8])> = self
            .credentials
            .iter()
            .filter(|credential| !credential.real_value.is_empty())
            .map(|credential| (credential.real_value.as_bytes(), b"[REDACTED]".as_slice()))
            .collect();
        replace_all_single_pass(bytes, &pairs)
    }

    /// Environment variables to inject into the sandbox process: placeholders
    /// only, never real credential values.
    pub fn sandbox_env(&self) -> HashMap<String, String> {
        self.credentials
            .iter()
            .map(|credential| (credential.env_var.clone(), credential.placeholder.clone()))
            .collect()
    }
}

fn replace_all_single_pass(input: &[u8], pairs: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut ordered: Vec<(&[u8], &[u8])> = pairs
        .iter()
        .copied()
        .filter(|(needle, _)| !needle.is_empty())
        .collect();
    ordered.sort_by_key(|(needle, _)| std::cmp::Reverse(needle.len()));
    let mut out = Vec::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        let mut matched = None;
        for (needle, replacement) in &ordered {
            if input[index..].starts_with(needle) {
                matched = Some((needle.len(), *replacement));
                break;
            }
        }
        if let Some((len, replacement)) = matched {
            out.extend_from_slice(replacement);
            index += len;
        } else {
            out.push(input[index]);
            index += 1;
        }
    }
    out
}

fn random_token() -> String {
    let counter = NEXT_PLACEHOLDER.fetch_add(1, Ordering::Relaxed);
    let mut bytes = [0u8; 16];
    let mut filled = false;
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        filled = file.read_exact(&mut bytes).is_ok();
    }
    if !filled {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seed = nanos ^ ((std::process::id() as u128) << 64) ^ counter as u128;
        bytes.copy_from_slice(&seed.to_le_bytes());
    }
    let mut out = String::with_capacity(32);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Match `host` against an allowlist supporting exact names and `*.domain` wildcards.
pub fn host_allowed(host: &str, allowed: &[String]) -> bool {
    let host = normalize_host(host);
    allowed.iter().any(|pattern| {
        let pattern = normalize_host(pattern);
        if let Some(suffix) = pattern.strip_prefix("*.") {
            host.ends_with(&format!(".{suffix}")) || host == suffix
        } else {
            host == pattern
        }
    })
}

pub fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}
