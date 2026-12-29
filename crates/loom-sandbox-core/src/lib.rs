//! Core policy model, driver trait, fail-closed errors, audit records, and mock
//! driver for `loom-sandbox`.

pub mod audit;
pub mod driver;
pub mod error;
pub mod mock;
pub mod policy;

pub use audit::{AuditLog, AuditRecord};
pub use driver::{
    ApplyFilter, ExecEvent, ExecOutcome, ExecSpec, FsMetadata, SandboxDriver, SandboxHandle,
    SearchMatch, SearchQuery, TaskHandle, TaskOutcome, TaskSpec,
};
pub use error::SandboxError;
pub use mock::MockDriver;
pub use policy::{
    CredentialBinding, DenyKind, EnvPolicy, NetworkPolicy, ResourceLimits, SandboxMode,
    SandboxPolicy, WorkspaceMountMode, default_deny_env_patterns, normalize_lexical,
    path_matches_any, prefix_contains, redact_secrets,
};
