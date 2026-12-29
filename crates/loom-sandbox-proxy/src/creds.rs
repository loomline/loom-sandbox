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
        let mut out = text.to_string();
        for credential in &self.credentials {
            if !host_allowed(host, &credential.allowed_hosts) {
                continue;
            }
            out = out.replace(&credential.placeholder, &credential.real_value);
        }
        out
    }

    /// Redact any real credential values from a response destined for the sandbox.
    pub fn redact(&self, text: &str) -> String {
        let mut out = text.to_string();
        for credential in &self.credentials {
            if !credential.real_value.is_empty() {
                out = out.replace(&credential.real_value, "[REDACTED]");
            }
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
