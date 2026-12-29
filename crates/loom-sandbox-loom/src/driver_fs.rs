//! Driver-backed `FsBackend` / `SearchBackend` adapters for container and
//! micro-VM drivers whose isolated filesystem must own `read`/`write`/`edit`/
//! `glob`/`grep`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use loom_core::{CancellationToken, ErrorKind, ToolResult};
use loom_sandbox_core::{
    AuditLog, AuditRecord, DenyKind, FsMetadata as SandboxFsMetadata, SandboxDriver, SandboxError,
    SearchQuery,
};
use loom_tools::fs::{FsBackend, FsError, FsMetadata, FsWriteOptions};
use loom_tools::path::{display_path, resolve_path, truncate_to_bytes};
use loom_tools::search::{GlobRequest, GrepRequest, SearchBackend};

use crate::path_policy::SharedPolicy;
use crate::sandbox_shell::SandboxShellBackend;
use crate::stats::SandboxStats;

const MAX_OUTPUT_BYTES: usize = 50 * 1024;

fn normalize_pattern(raw: &str) -> String {
    let mut pattern = raw.replace('\\', "/");
    while let Some(rest) = pattern.strip_prefix("./") {
        pattern = rest.to_string();
    }
    pattern
}

fn map_driver_error(err: SandboxError) -> FsError {
    match err {
        SandboxError::Denied { .. } => FsError::permission(err.to_string()),
        SandboxError::Unavailable(_) => FsError::new(ErrorKind::ToolUnavailable, err.to_string()),
        SandboxError::Execution(_) => FsError::tool_error(err.to_string()),
    }
}

/// Host file backend forwarding operations to a container/VM driver's
/// filesystem view so `IsolatedCopy`/`Overlay` sessions never touch the host
/// workspace directly.
pub struct DriverFsBackend {
    driver: Arc<dyn SandboxDriver>,
    shell: Arc<SandboxShellBackend>,
    policy: SharedPolicy,
    audit: Option<Arc<AuditLog>>,
    stats: Option<Arc<SandboxStats>>,
    session_id: String,
}

impl std::fmt::Debug for DriverFsBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DriverFsBackend")
            .field("driver", &self.driver.name())
            .field("workspace_root", &self.policy.snapshot().workspace_root)
            .finish()
    }
}

impl DriverFsBackend {
    pub fn new(
        driver: Arc<dyn SandboxDriver>,
        shell: Arc<SandboxShellBackend>,
        policy: SharedPolicy,
        audit: Option<Arc<AuditLog>>,
        stats: Option<Arc<SandboxStats>>,
        session_id: impl Into<String>,
    ) -> Self {
        Self {
            driver,
            shell,
            policy,
            audit,
            stats,
            session_id: session_id.into(),
        }
    }

    fn deny(&self, kind: DenyKind, target: &Path, hint: impl Into<String>) -> FsError {
        let hint = hint.into();
        let target_str = target.display().to_string();
        if let Some(stats) = &self.stats {
            stats.record(kind);
        }
        if let Some(audit) = &self.audit {
            let _ = audit.append(AuditRecord::denial(
                self.session_id.clone(),
                kind,
                target_str.clone(),
                hint.clone(),
            ));
        }
        FsError::permission(SandboxError::denied(kind, target_str, hint).to_string())
    }

    fn record_driver_denial(&self, err: &SandboxError) {
        if let SandboxError::Denied {
            kind,
            path_or_host,
            hint,
        } = err
        {
            if let Some(stats) = &self.stats {
                stats.record(*kind);
            }
            if let Some(audit) = &self.audit {
                let _ = audit.append(AuditRecord::denial(
                    self.session_id.clone(),
                    *kind,
                    path_or_host.clone(),
                    hint.clone(),
                ));
            }
        }
    }

    fn check_read_path(&self, path: &Path) -> Result<PathBuf, FsError> {
        match self.policy.path_policy().check_read(path) {
            Ok(prepared) => Ok(prepared),
            Err((kind, target, hint)) => Err(self.deny(kind, &target, hint)),
        }
    }

    fn check_write_path(&self, path: &Path) -> Result<PathBuf, FsError> {
        match self.policy.path_policy().check_write(path) {
            Ok(prepared) => Ok(prepared),
            Err((kind, target, hint)) => Err(self.deny(kind, &target, hint)),
        }
    }

    async fn handle(&self) -> Result<loom_sandbox_core::SandboxHandle, FsError> {
        self.shell.handle().await.map_err(|err| {
            if matches!(err, SandboxError::Denied { .. }) {
                self.record_driver_denial(&err);
            }
            map_driver_error(err)
        })
    }
}

fn convert_metadata(meta: SandboxFsMetadata) -> FsMetadata {
    FsMetadata {
        len: meta.len,
        is_file: meta.is_file,
        is_dir: meta.is_dir,
        is_symlink: meta.is_symlink,
    }
}

#[async_trait]
impl FsBackend for DriverFsBackend {
    async fn metadata(
        &self,
        path: &Path,
        cancel: CancellationToken,
    ) -> Result<FsMetadata, FsError> {
        if cancel.is_cancelled() {
            return Err(FsError::cancelled("metadata cancelled"));
        }
        let target = self.check_read_path(path)?;
        let handle = self.handle().await?;
        match self.driver.fs_metadata(&handle, &target, cancel).await {
            Ok(meta) => Ok(convert_metadata(meta)),
            Err(err) => {
                self.record_driver_denial(&err);
                Err(map_driver_error(err))
            }
        }
    }

    async fn read_bytes(&self, path: &Path, cancel: CancellationToken) -> Result<Vec<u8>, FsError> {
        if cancel.is_cancelled() {
            return Err(FsError::cancelled("read cancelled"));
        }
        let target = self.check_read_path(path)?;
        let handle = self.handle().await?;
        match self.driver.fs_read(&handle, &target, cancel).await {
            Ok(bytes) => Ok(bytes),
            Err(err) => {
                self.record_driver_denial(&err);
                Err(map_driver_error(err))
            }
        }
    }

    async fn write_atomic(
        &self,
        path: &Path,
        bytes: &[u8],
        _options: FsWriteOptions,
        cancel: CancellationToken,
    ) -> Result<(), FsError> {
        if cancel.is_cancelled() {
            return Err(FsError::cancelled("write cancelled"));
        }
        let target = self.check_write_path(path)?;
        let handle = self.handle().await?;
        match self
            .driver
            .fs_write_atomic(&handle, &target, bytes, cancel)
            .await
        {
            Ok(()) => Ok(()),
            Err(err) => {
                self.record_driver_denial(&err);
                Err(map_driver_error(err))
            }
        }
    }

    async fn verify_write_target(
        &self,
        path: &Path,
        _options: &FsWriteOptions,
        cancel: CancellationToken,
    ) -> Result<(), FsError> {
        if cancel.is_cancelled() {
            return Err(FsError::cancelled("write cancelled"));
        }
        let target = self.check_write_path(path)?;
        let handle = self.handle().await?;
        match self
            .driver
            .fs_metadata(&handle, &target, cancel.clone())
            .await
        {
            Ok(meta) if meta.is_symlink => Err(self.deny(
                DenyKind::Write,
                &target,
                "refusing to write through symlink target",
            )),
            Ok(_) => Ok(()),
            Err(SandboxError::Execution(message)) if message.contains("path not found") => Ok(()),
            Err(err) => {
                self.record_driver_denial(&err);
                Err(map_driver_error(err))
            }
        }
    }

    async fn verify_read_target(
        &self,
        path: &Path,
        _root: &Path,
        _display_path: &str,
        cancel: CancellationToken,
    ) -> Result<(), FsError> {
        if cancel.is_cancelled() {
            return Err(FsError::cancelled("read cancelled"));
        }
        let target = self.check_read_path(path)?;
        let handle = self.handle().await?;
        match self
            .driver
            .fs_metadata(&handle, &target, cancel.clone())
            .await
        {
            Ok(meta) if meta.is_symlink => {
                Err(self.deny(DenyKind::Read, &target, "refusing to read symlink"))
            }
            Ok(_) => Ok(()),
            Err(SandboxError::Execution(message)) if message.contains("path not found") => Ok(()),
            Err(err) => {
                self.record_driver_denial(&err);
                Err(map_driver_error(err))
            }
        }
    }
}

/// Search backend routing glob/grep through a container/VM driver.
pub struct DriverSearchBackend {
    driver: Arc<dyn SandboxDriver>,
    shell: Arc<SandboxShellBackend>,
    policy: SharedPolicy,
    audit: Option<Arc<AuditLog>>,
    stats: Option<Arc<SandboxStats>>,
    session_id: String,
}

impl std::fmt::Debug for DriverSearchBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DriverSearchBackend")
            .field("driver", &self.driver.name())
            .field("workspace_root", &self.policy.snapshot().workspace_root)
            .finish()
    }
}

impl DriverSearchBackend {
    pub fn new(
        driver: Arc<dyn SandboxDriver>,
        shell: Arc<SandboxShellBackend>,
        policy: SharedPolicy,
        audit: Option<Arc<AuditLog>>,
        stats: Option<Arc<SandboxStats>>,
        session_id: impl Into<String>,
    ) -> Self {
        Self {
            driver,
            shell,
            policy,
            audit,
            stats,
            session_id: session_id.into(),
        }
    }

    fn denied(&self, kind: DenyKind, target: &str, hint: &str) -> ToolResult {
        if let Some(stats) = &self.stats {
            stats.record(kind);
        }
        if let Some(audit) = &self.audit {
            let _ = audit.append(AuditRecord::denial(
                self.session_id.clone(),
                kind,
                target.to_string(),
                hint.to_string(),
            ));
        }
        ToolResult::error_kind(
            ErrorKind::Permission,
            SandboxError::denied(kind, target, hint).to_string(),
        )
    }

    fn error_result(&self, err: SandboxError) -> ToolResult {
        if let SandboxError::Denied {
            kind,
            path_or_host,
            hint,
        } = &err
        {
            return self.denied(*kind, path_or_host, hint);
        }
        let kind = match &err {
            SandboxError::Unavailable(_) => ErrorKind::ToolUnavailable,
            _ => ErrorKind::ToolError,
        };
        ToolResult::error_kind(kind, err.to_string())
    }

    async fn handle(&self) -> Result<loom_sandbox_core::SandboxHandle, ToolResult> {
        self.shell
            .handle()
            .await
            .map_err(|err| self.error_result(err))
    }

    async fn reject_symlink_target(
        &self,
        handle: &loom_sandbox_core::SandboxHandle,
        path: &Path,
        cancel: CancellationToken,
    ) -> Result<(), ToolResult> {
        match self.driver.fs_metadata(handle, path, cancel).await {
            Ok(meta) if meta.is_symlink => Err(self.denied(
                DenyKind::Read,
                &path.display().to_string(),
                "refusing to search through symlink",
            )),
            Ok(_) => Ok(()),
            Err(err @ SandboxError::Denied { .. }) => Err(self.error_result(err)),
            Err(_) => Ok(()),
        }
    }

    fn prepare_search_scope(
        &self,
        root: &Path,
        path: Option<&str>,
    ) -> Result<(PathBuf, Option<String>), Box<ToolResult>> {
        let path_policy = self.policy.path_policy();
        let root = match path_policy.check_read(root) {
            Ok(root) => root,
            Err((kind, target, hint)) => {
                return Err(Box::new(self.denied(
                    kind,
                    &target.display().to_string(),
                    &hint,
                )));
            }
        };
        let path = match path {
            Some(path) => {
                let candidate = resolve_path(&root, path);
                match path_policy.check_read(&candidate) {
                    Ok(prepared) => Some(prepared.display().to_string()),
                    Err((kind, target, hint)) => {
                        return Err(Box::new(self.denied(
                            kind,
                            &target.display().to_string(),
                            &hint,
                        )));
                    }
                }
            }
            None => None,
        };
        Ok((root, path))
    }
}

#[async_trait]
impl SearchBackend for DriverSearchBackend {
    async fn glob(&self, request: GlobRequest, cancel: CancellationToken) -> ToolResult {
        if cancel.is_cancelled() {
            return ToolResult::error_kind(ErrorKind::Cancelled, "glob cancelled");
        }
        let handle = match self.handle().await {
            Ok(handle) => handle,
            Err(result) => return result,
        };
        let (root, path) = match self.prepare_search_scope(&request.root, request.path.as_deref()) {
            Ok(scope) => scope,
            Err(result) => return *result,
        };
        if let Err(result) = self
            .reject_symlink_target(&handle, &root, cancel.clone())
            .await
        {
            return result;
        }
        if let Some(path) = &path
            && let Err(result) = self
                .reject_symlink_target(&handle, Path::new(path), cancel.clone())
                .await
        {
            return result;
        }
        let query = SearchQuery::Glob {
            root,
            pattern: normalize_pattern(&request.pattern),
            path,
        };
        let matches = match self.driver.fs_search(&handle, query, cancel).await {
            Ok(matches) => matches,
            Err(err) => return self.error_result(err),
        };
        if matches.is_empty() {
            return ToolResult::text("No files found");
        }
        let root = self.policy.snapshot().workspace_root;
        let mut lines: Vec<String> = matches
            .iter()
            .map(|m| display_path(&root, Path::new(&m.path)))
            .collect();
        lines.sort();
        ToolResult::text(truncate_to_bytes(&lines.join("\n"), MAX_OUTPUT_BYTES))
    }

    async fn grep(&self, request: GrepRequest, cancel: CancellationToken) -> ToolResult {
        if cancel.is_cancelled() {
            return ToolResult::error_kind(ErrorKind::Cancelled, "grep cancelled");
        }
        let handle = match self.handle().await {
            Ok(handle) => handle,
            Err(result) => return result,
        };
        let (root, path) = match self.prepare_search_scope(&request.root, request.path.as_deref()) {
            Ok(scope) => scope,
            Err(result) => return *result,
        };
        if let Err(result) = self
            .reject_symlink_target(&handle, &root, cancel.clone())
            .await
        {
            return result;
        }
        if let Some(path) = &path
            && let Err(result) = self
                .reject_symlink_target(&handle, Path::new(path), cancel.clone())
                .await
        {
            return result;
        }
        let query = SearchQuery::Grep {
            root,
            pattern: request.pattern,
            path,
            glob: request.glob.clone(),
        };
        let matches = match self.driver.fs_search(&handle, query, cancel).await {
            Ok(matches) => matches,
            Err(err) => return self.error_result(err),
        };
        if matches.is_empty() {
            return ToolResult::text("No matches found");
        }
        let root = self.policy.snapshot().workspace_root;
        let lines: Vec<String> = matches
            .iter()
            .map(|m| {
                let display = display_path(&root, Path::new(&m.path));
                format!(
                    "{display}:{}:{}",
                    m.line_number.unwrap_or(1),
                    m.line.as_deref().unwrap_or_default()
                )
            })
            .collect();
        ToolResult::text(truncate_to_bytes(&lines.join("\n"), MAX_OUTPUT_BYTES))
    }
}
