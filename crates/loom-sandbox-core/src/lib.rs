//! Core policy model, driver trait, fail-closed errors, audit records, and mock
//! driver for `loom-sandbox`.

pub mod audit;
pub mod driver;
pub mod error;
pub mod mock;
pub mod orphan;
pub mod policy;

pub use audit::{AuditLog, AuditRecord, safe_session_component};
pub use driver::{
    ApplyFilter, DenialObserver, ExecEvent, ExecOutcome, ExecSpec, FsMetadata, SandboxDriver,
    SandboxHandle, SearchMatch, SearchQuery, TaskHandle, TaskOutcome, TaskSpec,
};
pub use error::SandboxError;
pub use mock::MockDriver;
pub use orphan::{
    OWNER_MARKER_FILE, cleanup_orphaned_dirs, cleanup_orphaned_dirs_with_name_fallback,
    mark_owned_dir,
};
pub use policy::{
    CredentialBinding, DenyKind, EnvPolicy, NetworkPolicy, ResourceLimits, SandboxMode,
    SandboxPolicy, WorkspaceMountMode, default_deny_env_patterns, effective_timeout,
    normalize_lexical, path_matches_any, prefix_contains, redact_secrets,
    wildcard_matching_entries,
};
