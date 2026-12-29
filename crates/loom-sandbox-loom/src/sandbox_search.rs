//! Host-side `SandboxSearchBackend` filtering denied paths and symlink escapes.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use ignore::WalkBuilder;
use loom_core::{CancellationToken, ErrorKind, ToolResult};
use loom_sandbox_core::{AuditLog, AuditRecord, DenyKind, SandboxError, SandboxPolicy};
use loom_tools::path::{display_path, resolve_path, truncate_to_bytes};
use loom_tools::search::{GlobRequest, GrepRequest, SearchBackend, glob_to_regex};
use regex::Regex;

use crate::path_policy::{SandboxPathPolicy, SharedPolicy};
use crate::stats::SandboxStats;

const GLOB_MAX_MATCHES: usize = 1000;
const GREP_MAX_MATCHES: usize = 200;
const MAX_OUTPUT_BYTES: usize = 50 * 1024;
const MAX_LINE_CHARS: usize = 500;
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const SKIPPED_DIRS: [&str; 4] = [".git", ".loom", "target", "node_modules"];

/// Policy-enforcing search backend for `glob` and `grep`.
#[derive(Clone)]
pub struct SandboxSearchBackend {
    path_policy: SharedPolicy,
    audit: Option<Arc<AuditLog>>,
    stats: Option<Arc<SandboxStats>>,
    session_id: String,
}

impl std::fmt::Debug for SandboxSearchBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxSearchBackend")
            .field(
                "workspace_root",
                &self.path_policy.snapshot().workspace_root,
            )
            .finish()
    }
}

impl SandboxSearchBackend {
    pub fn new(policy: SandboxPolicy) -> Self {
        Self {
            path_policy: SharedPolicy::new(policy),
            audit: None,
            stats: None,
            session_id: "default".to_string(),
        }
    }

    pub fn with_shared_policy(policy: SharedPolicy) -> Self {
        Self {
            path_policy: policy,
            audit: None,
            stats: None,
            session_id: "default".to_string(),
        }
    }

    pub fn shared_policy(&self) -> SharedPolicy {
        self.path_policy.clone()
    }

    pub fn with_audit(mut self, audit: Arc<AuditLog>) -> Self {
        self.session_id = audit.session_id().to_string();
        self.audit = Some(audit);
        self
    }

    pub fn with_stats(mut self, stats: Arc<SandboxStats>) -> Self {
        self.stats = Some(stats);
        self
    }

    pub fn policy(&self) -> SandboxPolicy {
        self.path_policy.snapshot()
    }

    pub fn path_policy(&self) -> SandboxPathPolicy {
        self.path_policy.path_policy()
    }

    fn deny_result(&self, kind: DenyKind, target: &Path, hint: impl Into<String>) -> ToolResult {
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
        let err = SandboxError::denied(kind, target_str, hint);
        ToolResult::error_kind(ErrorKind::Permission, err.to_string())
    }

    fn check_dir(&self, path: &Path) -> Result<PathBuf, Box<ToolResult>> {
        match self.path_policy.path_policy().check_read(path) {
            Ok(prepared) => {
                let meta = std::fs::symlink_metadata(&prepared).map_err(|err| {
                    Box::new(ToolResult::error(format!(
                        "failed to access {}: {err}",
                        path.display()
                    )))
                })?;
                if meta.file_type().is_symlink() {
                    return Err(Box::new(self.deny_result(
                        DenyKind::Read,
                        &prepared,
                        "refusing to search through symlink",
                    )));
                }
                let canonical = std::fs::canonicalize(&prepared).map_err(|err| {
                    Box::new(ToolResult::error(format!(
                        "failed to resolve {}: {err}",
                        path.display()
                    )))
                })?;
                if canonical != prepared {
                    return Err(Box::new(self.deny_result(
                        DenyKind::Read,
                        &prepared,
                        "refusing to search through symlinked path component",
                    )));
                }
                if self
                    .path_policy
                    .path_policy()
                    .check_read_raw(&canonical)
                    .is_err()
                {
                    return Err(Box::new(self.deny_result(
                        DenyKind::Read,
                        &canonical,
                        "search root resolves outside the sandbox read scope",
                    )));
                }
                Ok(canonical)
            }
            Err((kind, target, hint)) => Err(Box::new(self.deny_result(kind, &target, hint))),
        }
    }

    fn path_allowed(&self, path: &Path) -> bool {
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => return false,
            Ok(_) => {}
            Err(_) => return false,
        }
        self.path_policy.path_policy().check_read_raw(path).is_ok()
    }
}

#[async_trait]
impl SearchBackend for SandboxSearchBackend {
    async fn glob(&self, request: GlobRequest, cancel: CancellationToken) -> ToolResult {
        if cancel.is_cancelled() {
            return ToolResult::error_kind(ErrorKind::Cancelled, "glob cancelled");
        }
        let root = match self.check_dir(&request.root) {
            Ok(root) => root,
            Err(result) => return *result,
        };
        let absolute = Path::new(&request.pattern).is_absolute();
        let (walk_root, pattern) = if absolute {
            let walk_root = absolute_walk_root(&request.pattern);
            let pattern = normalize_pattern(&request.pattern);
            (walk_root, pattern)
        } else {
            let base = match &request.path {
                Some(path) => match self.check_dir(&resolve_path(&root, path)) {
                    Ok(base) => base,
                    Err(result) => return *result,
                },
                None => root.clone(),
            };
            (base, normalize_pattern(&request.pattern))
        };
        let base = match self.check_dir(&walk_root) {
            Ok(base) => base,
            Err(result) => return *result,
        };
        let source = match glob_to_regex(&pattern) {
            Ok(source) => source,
            Err(err) => return ToolResult::error(err),
        };
        let matcher = match Regex::new(&source) {
            Ok(matcher) => matcher,
            Err(err) => return ToolResult::error(format!("invalid glob pattern: {err}")),
        };
        let backend = self.clone();
        let cancel_clone = cancel.clone();
        tokio::task::spawn_blocking(move || {
            let mut matches = Vec::new();
            let filter_backend = backend.clone();
            let walker = WalkBuilder::new(&base)
                .hidden(false)
                .follow_links(false)
                .require_git(false)
                .git_ignore(true)
                .git_exclude(true)
                .ignore(true)
                .filter_entry(move |entry| {
                    if entry.depth() == 0 {
                        return true;
                    }
                    if entry.path_is_symlink() {
                        return false;
                    }
                    if entry.file_type().is_some_and(|ft| {
                        ft.is_dir()
                            && SKIPPED_DIRS.contains(&entry.file_name().to_string_lossy().as_ref())
                    }) {
                        return false;
                    }
                    filter_backend.path_allowed(entry.path())
                })
                .build();
            for entry in walker {
                if cancel_clone.is_cancelled() {
                    return ToolResult::error_kind(ErrorKind::Cancelled, "glob cancelled");
                }
                let Ok(entry) = entry else { continue };
                if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                    continue;
                }
                let path = entry.into_path();
                let candidate = if absolute {
                    path.to_string_lossy().replace('\\', "/")
                } else {
                    path.strip_prefix(&base)
                        .unwrap_or(path.as_path())
                        .to_string_lossy()
                        .replace('\\', "/")
                };
                if matcher.is_match(&candidate) {
                    matches.push(display_path(&root, &path));
                    if matches.len() >= GLOB_MAX_MATCHES {
                        break;
                    }
                }
            }
            if matches.is_empty() {
                ToolResult::text("No files found")
            } else {
                ToolResult::text(truncate_to_bytes(&matches.join("\n"), MAX_OUTPUT_BYTES))
            }
        })
        .await
        .unwrap_or_else(|err| ToolResult::error(format!("glob task failed: {err}")))
    }

    async fn grep(&self, request: GrepRequest, cancel: CancellationToken) -> ToolResult {
        if cancel.is_cancelled() {
            return ToolResult::error_kind(ErrorKind::Cancelled, "grep cancelled");
        }
        let regex = match Regex::new(&request.pattern) {
            Ok(regex) => regex,
            Err(err) => {
                return ToolResult::error(format!("invalid regex {}: {err}", request.pattern));
            }
        };
        let glob_regex = match &request.glob {
            Some(glob) => match glob_to_regex(&normalize_pattern(glob)) {
                Ok(source) => match Regex::new(&source) {
                    Ok(regex) => Some(regex),
                    Err(err) => return ToolResult::error(format!("invalid glob: {err}")),
                },
                Err(err) => return ToolResult::error(err),
            },
            None => None,
        };
        let root = match self.check_dir(&request.root) {
            Ok(root) => root,
            Err(result) => return *result,
        };
        let target = match &request.path {
            Some(path) => match self.check_dir(&resolve_path(&root, path)) {
                Ok(target) => target,
                Err(result) => return *result,
            },
            None => root.clone(),
        };
        let backend = self.clone();
        let cancel_clone = cancel.clone();
        tokio::task::spawn_blocking(move || {
            let mut lines = Vec::new();
            let mut matches = 0usize;
            let filter_backend = backend.clone();
            let walker = WalkBuilder::new(&target)
                .hidden(false)
                .follow_links(false)
                .require_git(false)
                .git_ignore(true)
                .git_exclude(true)
                .ignore(true)
                .filter_entry(move |entry| {
                    if entry.depth() == 0 {
                        return true;
                    }
                    if entry.path_is_symlink() {
                        return false;
                    }
                    if entry.file_type().is_some_and(|ft| {
                        ft.is_dir()
                            && SKIPPED_DIRS.contains(&entry.file_name().to_string_lossy().as_ref())
                    }) {
                        return false;
                    }
                    filter_backend.path_allowed(entry.path())
                })
                .build();
            'outer: for entry in walker {
                if cancel_clone.is_cancelled() {
                    return ToolResult::error_kind(ErrorKind::Cancelled, "grep cancelled");
                }
                let Ok(entry) = entry else { continue };
                if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                    continue;
                }
                let path = entry.into_path();
                if !backend.path_allowed(&path) {
                    continue;
                }
                let relative = path
                    .strip_prefix(&target)
                    .unwrap_or(path.as_path())
                    .to_string_lossy()
                    .replace('\\', "/");
                if let Some(glob_regex) = &glob_regex
                    && !glob_regex.is_match(&relative)
                    && !glob_regex.is_match(
                        path.file_name()
                            .map(|n| n.to_string_lossy())
                            .unwrap_or_default()
                            .as_ref(),
                    )
                {
                    continue;
                }
                let meta = match std::fs::symlink_metadata(&path) {
                    Ok(meta) if meta.is_file() && meta.len() <= MAX_FILE_BYTES => meta,
                    _ => continue,
                };
                let _ = meta;
                let bytes = match read_file_nofollow(&path) {
                    Ok(bytes) => bytes,
                    Err(_) => continue,
                };
                if bytes.contains(&0) {
                    continue;
                }
                let text = String::from_utf8_lossy(&bytes);
                let display = display_path(&root, &path);
                for (index, line) in text.lines().enumerate() {
                    if regex.is_match(line) {
                        let line = truncate_to_bytes(line, MAX_LINE_CHARS);
                        lines.push(format!("{display}:{}:{line}", index + 1));
                        matches += 1;
                        if matches >= GREP_MAX_MATCHES {
                            break 'outer;
                        }
                    }
                }
            }
            if lines.is_empty() {
                ToolResult::text("No matches found")
            } else {
                ToolResult::text(truncate_to_bytes(&lines.join("\n"), MAX_OUTPUT_BYTES))
            }
        })
        .await
        .unwrap_or_else(|err| ToolResult::error(format!("grep task failed: {err}")))
    }
}

#[cfg(unix)]
fn read_file_nofollow(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::ffi::CString;
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let mut components = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::Normal(part) => components.push(part.to_os_string()),
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "path contains unsupported components",
                ));
            }
        }
    }
    if components.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cannot read filesystem root",
        ));
    }
    let root = CString::new("/").expect("root cstring");
    let root_fd = unsafe {
        libc::open(
            root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut dir_fd = unsafe { OwnedFd::from_raw_fd(root_fd) };
    let last = components.len() - 1;
    for name in &components[..last] {
        let cname = CString::new(name.as_bytes()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "interior NUL byte")
        })?;
        let fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                cname.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        dir_fd = unsafe { OwnedFd::from_raw_fd(fd) };
    }
    let cname = CString::new(components[last].as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "interior NUL byte"))?;
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[cfg(not(unix))]
fn read_file_nofollow(path: &Path) -> std::io::Result<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing non-regular or symlink path",
        ));
    }
    std::fs::read(path)
}

fn is_glob_meta(segment: &str) -> bool {
    segment.contains(['*', '?', '['])
}

fn absolute_walk_root(pattern: &str) -> PathBuf {
    let mut prefix = PathBuf::new();
    for component in Path::new(pattern).components() {
        match component {
            std::path::Component::Prefix(p) => prefix.push(p.as_os_str()),
            std::path::Component::RootDir => prefix.push(component.as_os_str()),
            std::path::Component::Normal(seg) => {
                if is_glob_meta(&seg.to_string_lossy()) {
                    break;
                }
                prefix.push(seg);
            }
            std::path::Component::CurDir | std::path::Component::ParentDir => {
                prefix.push(component.as_os_str())
            }
        }
    }
    if prefix.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        prefix
    }
}

fn normalize_pattern(raw: &str) -> String {
    let mut pattern = raw.replace('\\', "/");
    while let Some(rest) = pattern.strip_prefix("./") {
        pattern = rest.to_string();
    }
    pattern
}
