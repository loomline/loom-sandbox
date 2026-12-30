//! Driver contract shared by native OS and container/micro-VM sandboxes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::error::SandboxError;
use crate::policy::{DenyKind, SandboxPolicy};

/// Opaque handle returned by [`SandboxDriver::prepare_session`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxHandle {
    pub session_id: String,
    pub driver_name: String,
}

/// Incremental output event emitted while a sandboxed command runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecEvent {
    Stdout(String),
    Stderr(String),
}

/// Specification for one sandboxed command execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecSpec {
    pub command: String,
    pub workdir: PathBuf,
    pub env: BTreeMap<String, String>,
    pub timeout: Option<Duration>,
}

impl ExecSpec {
    pub fn new(command: impl Into<String>, workdir: impl Into<PathBuf>) -> Self {
        Self {
            command: command.into(),
            workdir: workdir.into(),
            env: BTreeMap::new(),
            timeout: None,
        }
    }

    pub fn with_env(mut self, env: BTreeMap<String, String>) -> Self {
        self.env = env;
        self
    }

    pub fn with_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }
}

/// Outcome of one sandboxed command execution.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExecOutcome {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub cancelled: bool,
}

impl ExecOutcome {
    pub fn exited(exit_code: Option<i32>) -> Self {
        Self {
            exit_code,
            ..Self::default()
        }
    }
}

/// Specification for a background task spawned inside a sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskSpec {
    pub id: String,
    pub command: String,
    pub workdir: PathBuf,
    pub env: BTreeMap<String, String>,
    pub interactive: bool,
}

/// Handle to a running sandbox task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskHandle {
    pub id: String,
}

/// Terminal state of a sandbox task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskOutcome {
    Exited {
        exit_code: Option<i32>,
        signal: Option<i32>,
        output: String,
    },
    Failed(String),
    Cancelled,
}

/// Metadata for a path inside the sandbox filesystem.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FsMetadata {
    pub len: u64,
    pub is_file: bool,
    pub is_dir: bool,
    pub is_symlink: bool,
}

/// Filesystem search query routed through the driver (used by container/VM drivers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchQuery {
    Glob {
        root: PathBuf,
        pattern: String,
        path: Option<String>,
    },
    Grep {
        root: PathBuf,
        pattern: String,
        path: Option<String>,
        glob: Option<String>,
    },
}

/// One search match returned by a driver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchMatch {
    pub path: String,
    pub line_number: Option<u64>,
    pub line: Option<String>,
}

/// Filter applied when copying an isolated/overlay workspace diff back to the host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyFilter {
    pub paths: Vec<PathBuf>,
    /// Explicit confirmation token required for destructive apply operations.
    pub confirmed: bool,
}

/// Observer notified when a driver or its embedded proxy denies an operation.
///
/// The host adapts this to per-session `SandboxStats` and audit surfaces.
pub trait DenialObserver: Send + Sync {
    fn on_denial(&self, kind: DenyKind, target: &str, hint: &str);
}

/// Uniform driver contract implemented by native OS and container/micro-VM backends.
///
/// All optional capabilities default to fail-closed `Unavailable` errors so a
/// partial driver can never silently execute commands on the host.
#[async_trait]
pub trait SandboxDriver: Send + Sync {
    fn name(&self) -> &'static str;

    /// Whether host file tools (`read`/`write`/`edit`/`glob`/`grep`) must be
    /// routed through this driver instead of host-side policy backends. Native
    /// OS drivers rely on the process sandbox plus host-side policy backends;
    /// container/micro-VM drivers own an isolated filesystem and must set this.
    fn filesystem_via_driver(&self) -> bool {
        false
    }

    /// Probe whether this driver can run on the current host.
    async fn probe(&self) -> Result<(), SandboxError> {
        Err(SandboxError::Unavailable(format!(
            "driver {} does not implement probe; failing closed",
            self.name()
        )))
    }

    /// Prepare all per-session resources (profile, temp dirs, proxy, container).
    async fn prepare_session(
        &self,
        session_id: &str,
        policy: &SandboxPolicy,
    ) -> Result<SandboxHandle, SandboxError>;

    /// Execute a foreground command inside the sandbox session.
    async fn exec(
        &self,
        _handle: &SandboxHandle,
        _spec: ExecSpec,
        _cancel: loom_core::CancellationToken,
        _on_output: &mut (dyn FnMut(ExecEvent) + Send),
    ) -> Result<ExecOutcome, SandboxError> {
        Err(SandboxError::Unavailable(format!(
            "driver {} does not implement exec",
            self.name()
        )))
    }

    /// Spawn a background task in the sandbox session.
    async fn spawn_task(
        &self,
        _handle: &SandboxHandle,
        _spec: TaskSpec,
    ) -> Result<TaskHandle, SandboxError> {
        Err(SandboxError::Unavailable(format!(
            "driver {} does not implement background tasks",
            self.name()
        )))
    }

    async fn fs_read(
        &self,
        _handle: &SandboxHandle,
        _path: &Path,
        _cancel: loom_core::CancellationToken,
    ) -> Result<Vec<u8>, SandboxError> {
        Err(SandboxError::Unavailable(format!(
            "driver {} does not implement fs_read",
            self.name()
        )))
    }

    async fn fs_write_atomic(
        &self,
        _handle: &SandboxHandle,
        _path: &Path,
        _bytes: &[u8],
        _cancel: loom_core::CancellationToken,
    ) -> Result<(), SandboxError> {
        Err(SandboxError::Unavailable(format!(
            "driver {} does not implement fs_write_atomic",
            self.name()
        )))
    }

    async fn fs_metadata(
        &self,
        _handle: &SandboxHandle,
        _path: &Path,
        _cancel: loom_core::CancellationToken,
    ) -> Result<FsMetadata, SandboxError> {
        Err(SandboxError::Unavailable(format!(
            "driver {} does not implement fs_metadata",
            self.name()
        )))
    }

    async fn fs_search(
        &self,
        _handle: &SandboxHandle,
        _query: SearchQuery,
        _cancel: loom_core::CancellationToken,
    ) -> Result<Vec<SearchMatch>, SandboxError> {
        Err(SandboxError::Unavailable(format!(
            "driver {} does not implement fs_search",
            self.name()
        )))
    }

    /// Suspend a container/micro-VM session (memory + disk snapshot).
    async fn pause(&self, _handle: &SandboxHandle) -> Result<(), SandboxError> {
        Err(SandboxError::Unavailable(format!(
            "driver {} does not support pause",
            self.name()
        )))
    }

    /// Resume a previously paused session.
    async fn resume(&self, _handle: &SandboxHandle) -> Result<(), SandboxError> {
        Err(SandboxError::Unavailable(format!(
            "driver {} does not support resume",
            self.name()
        )))
    }

    /// Compute workspace changes for `IsolatedCopy` / `Overlay` sessions.
    async fn diff_workspace(&self, _handle: &SandboxHandle) -> Result<String, SandboxError> {
        Err(SandboxError::Unavailable(format!(
            "driver {} does not support workspace diff",
            self.name()
        )))
    }

    /// Apply workspace changes back to the host after a 3-way base conflict check.
    async fn apply_workspace_diff(
        &self,
        _handle: &SandboxHandle,
        _filter: ApplyFilter,
    ) -> Result<String, SandboxError> {
        Err(SandboxError::Unavailable(format!(
            "driver {} does not support workspace apply",
            self.name()
        )))
    }

    /// Update the dynamic/session network allowlist enforced by the driver's
    /// proxy. Drivers without a mutable proxy accept the call as a no-op
    /// because their policy remains fail-closed.
    async fn set_network_allowlist(
        &self,
        _handle: &SandboxHandle,
        _domains: &[String],
    ) -> Result<(), SandboxError> {
        Err(SandboxError::Unavailable(format!(
            "driver {} does not support network allowlist updates",
            self.name()
        )))
    }

    /// Attach a denial observer for one session. Drivers that enforce network
    /// policy through an embedded proxy forward proxy denials to it.
    fn set_denial_observer(&self, _session_id: &str, _observer: Arc<dyn DenialObserver>) {}

    /// Destroy per-session resources. Safe to call multiple times.
    async fn destroy(&self, handle: &SandboxHandle) -> Result<(), SandboxError>;
}
