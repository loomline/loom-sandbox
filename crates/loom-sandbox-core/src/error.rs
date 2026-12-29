//! Fail-closed error type for all sandbox operations.

use thiserror::Error;

use crate::policy::DenyKind;

/// Uniform structured error returned by all sandbox drivers and backends.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum SandboxError {
    /// Driver unavailable or unsupported primitive; callers must never fall back
    /// to unsandboxed host execution.
    #[error("sandbox driver unavailable: {0}")]
    Unavailable(String),
    /// Structured policy denial with a fixed `[sandbox-denied:<kind>]` prefix.
    #[error("[sandbox-denied:{}] {} (denied: {}): {}", .kind.as_str(), .kind.as_str(), .path_or_host, .hint)]
    Denied {
        kind: DenyKind,
        path_or_host: String,
        hint: String,
    },
    /// Driver or execution failure during a sandboxed operation.
    #[error("sandbox execution error: {0}")]
    Execution(String),
}

impl SandboxError {
    pub fn denied(
        kind: DenyKind,
        path_or_host: impl Into<String>,
        hint: impl Into<String>,
    ) -> Self {
        Self::Denied {
            kind,
            path_or_host: path_or_host.into(),
            hint: hint.into(),
        }
    }

    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self::Unavailable(reason.into())
    }

    pub fn execution(message: impl Into<String>) -> Self {
        Self::Execution(message.into())
    }

    /// Machine-checkable marker used by tool output rendering and tests.
    pub fn denial_prefix(&self) -> Option<String> {
        match self {
            Self::Denied { kind, .. } => Some(format!("[sandbox-denied:{}]", kind.as_str())),
            _ => None,
        }
    }
}
