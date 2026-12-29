//! Credential Injection Proxy support: placeholder tokens bound to host
//! credentials held only in proxy memory.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use loom_sandbox_core::CredentialBinding;

static NEXT_PLACEHOLDER: AtomicU64 = AtomicU64::new(0);

/// One active credential known only to the host proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveCredential {
    pub env_var: String,
    pub placeholder: String,
    pub real_value: String,
    pub allowed_hosts: Vec<String>,
}

/// In-memory credential store (real secrets never leave the host process
/// except substituted into requests for allowlisted hosts).
#[derive(Debug, Default, Clone)]
pub struct CredentialStore {
    credentials: Vec<ActiveCredential>,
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
                format!(
                    "loom_vault_placeholder_{}",
                    NEXT_PLACEHOLDER.fetch_add(1, Ordering::Relaxed)
                )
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
    pub fn inject_bytes(&self, host: &str, bytes: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        for credential in &self.credentials {
            if !host_allowed(host, &credential.allowed_hosts) {
                continue;
            }
            out = replace_all_bytes(
                &out,
                credential.placeholder.as_bytes(),
                credential.real_value.as_bytes(),
            );
        }
        out
    }

    /// Redact any real credential values from a response destined for the sandbox.
    pub fn redact(&self, text: &str) -> String {
        String::from_utf8_lossy(&self.redact_bytes(text.as_bytes())).into_owned()
    }

    /// Byte-preserving redaction for responses that may contain binary payloads.
    pub fn redact_bytes(&self, bytes: &[u8]) -> Vec<u8> {
        let mut secrets: Vec<&ActiveCredential> = self
            .credentials
            .iter()
            .filter(|credential| !credential.real_value.is_empty())
            .collect();
        secrets.sort_by_key(|credential| std::cmp::Reverse(credential.real_value.len()));
        let mut out = bytes.to_vec();
        for credential in secrets {
            out = replace_all_bytes(&out, credential.real_value.as_bytes(), b"[REDACTED]");
        }
        out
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

fn replace_all_bytes(input: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() {
        return input.to_vec();
    }
    let mut out = Vec::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        if input[index..].starts_with(needle) {
            out.extend_from_slice(replacement);
            index += needle.len();
        } else {
            out.push(input[index]);
            index += 1;
        }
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
