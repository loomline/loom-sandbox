//! Container and micro-VM sandbox drivers (Docker and OpenSandbox).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use loom_core::CancellationToken;
use loom_sandbox_core::{
    ApplyFilter, ExecEvent, ExecOutcome, ExecSpec, FsMetadata, NetworkPolicy, SandboxDriver,
    SandboxError, SandboxHandle, SandboxMode, SandboxPolicy, SearchMatch, SearchQuery,
    WorkspaceMountMode, cleanup_orphaned_dirs, effective_timeout, mark_owned_dir,
    normalize_lexical, wildcard_matching_entries,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

static NEXT_CONTAINER_ID: AtomicU64 = AtomicU64::new(0);
static NEXT_APPLY_TEMP: AtomicU64 = AtomicU64::new(0);
const CONTAINER_WORKSPACE: &str = "/workspace";

fn canonicalize_with_missing(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let mut current = abs.clone();
    let mut suffix = Vec::new();
    loop {
        if let Ok(canon) = std::fs::canonicalize(&current) {
            let mut resolved = canon;
            for part in suffix.into_iter().rev() {
                resolved.push(part);
            }
            return normalize_lexical(&resolved);
        }
        match current.file_name().map(|n| n.to_os_string()) {
            Some(name) => {
                let Some(parent) = current.parent().map(Path::to_path_buf) else {
                    break;
                };
                if parent == current {
                    break;
                }
                suffix.push(name);
                current = parent;
            }
            None => break,
        }
    }
    normalize_lexical(&abs)
}

fn canonicalize_preserving_final(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let wildcard = raw.ends_with('*');
    let base = if wildcard {
        PathBuf::from(&raw[..raw.len() - 1])
    } else {
        path.to_path_buf()
    };
    let mut resolved = match (base.parent(), base.file_name()) {
        (Some(parent), Some(name)) => {
            let mut parent_resolved = canonicalize_with_missing(parent);
            parent_resolved.push(name);
            parent_resolved
        }
        _ => canonicalize_with_missing(&base),
    };
    if wildcard {
        resolved = PathBuf::from(format!("{}*", resolved.to_string_lossy()));
    }
    normalize_lexical(&resolved)
}

fn expand_deny_paths(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for path in paths {
        let preserved = canonicalize_preserving_final(path);
        let resolved = canonicalize_with_missing(path);
        if !out.contains(&preserved) {
            out.push(preserved);
        }
        if !out.contains(&resolved) {
            out.push(resolved);
        }
    }
    out
}

fn resolve_path_for_policy(policy: &SandboxPolicy, path: &Path) -> PathBuf {
    let candidate = if path.is_absolute() {
        path.to_path_buf()
    } else {
        policy.workspace_root.join(path)
    };
    canonicalize_preserving_final(&candidate)
}

fn path_is_protected(policy: &SandboxPolicy, path: &Path) -> bool {
    if path.components().any(|component| {
        matches!(
            component,
            std::path::Component::Normal(part) if part == ".git" || part == ".loom"
        )
    }) {
        return true;
    }
    policy.is_write_denied(path) || policy.is_read_denied(path)
}

fn path_contains_git_or_loom(path: &Path) -> bool {
    path.components().any(|component| {
        matches!(
            component,
            std::path::Component::Normal(part) if part == ".git" || part == ".loom"
        )
    })
}

fn find_nested_protected_dirs(root: &Path) -> Vec<PathBuf> {
    fn walk(root: &Path, dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
        if depth > 64 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if name == ".git" || name == ".loom" {
                if depth > 0
                    && let Ok(relative) = path.strip_prefix(root)
                {
                    out.push(relative.to_path_buf());
                }
                continue;
            }
            if file_type.is_dir() && !file_type.is_symlink() {
                walk(root, &path, depth + 1, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, 0, &mut out);
    out.sort();
    out
}

fn safe_apply_host_path(policy: &SandboxPolicy, relative: &Path) -> Result<PathBuf, SandboxError> {
    if relative.components().any(|component| {
        matches!(
            component,
            std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_)
        )
    }) {
        return Err(SandboxError::denied(
            loom_sandbox_core::DenyKind::Write,
            relative.display().to_string(),
            "apply path must be relative to the workspace root",
        ));
    }
    let mut current = policy.workspace_root.clone();
    let components: Vec<_> = relative.components().collect();
    for component in components.iter().take(components.len().saturating_sub(1)) {
        let std::path::Component::Normal(part) = component else {
            return Err(SandboxError::denied(
                loom_sandbox_core::DenyKind::Write,
                relative.display().to_string(),
                "unsupported apply path component",
            ));
        };
        current.push(part);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(SandboxError::denied(
                    loom_sandbox_core::DenyKind::Write,
                    current.display().to_string(),
                    "refusing to apply through symlinked parent directory",
                ));
            }
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Err(SandboxError::execution(format!(
                    "apply conflict: parent path {} is not a directory",
                    current.display()
                )));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(SandboxError::execution(format!(
                    "inspect apply parent {}: {err}",
                    current.display()
                )));
            }
        }
    }
    let Some(std::path::Component::Normal(name)) = components.last() else {
        return Err(SandboxError::execution(format!(
            "invalid apply path {}",
            relative.display()
        )));
    };
    let final_path = current.join(name);
    if std::fs::symlink_metadata(&final_path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(SandboxError::denied(
            loom_sandbox_core::DenyKind::Write,
            final_path.display().to_string(),
            "refusing to apply over a symlink",
        ));
    }
    Ok(final_path)
}

#[cfg(unix)]
fn host_user_spec() -> Option<String> {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    Some(format!("{uid}:{gid}"))
}

#[cfg(not(unix))]
fn host_user_spec() -> Option<String> {
    None
}

struct DockerSession {
    container: String,
    policy: SandboxPolicy,
    state_root: PathBuf,
    isolated_dir: Option<PathBuf>,
    base_snapshot: BTreeMap<PathBuf, Vec<u8>>,
    tracked_pids: Arc<Mutex<Vec<u32>>>,
}

/// Docker container driver; fails closed when the Docker daemon is unavailable.
pub struct DockerDriver {
    docker_bin: String,
    image: String,
    state_dir: PathBuf,
    sessions: Mutex<HashMap<String, DockerSession>>,
}

impl std::fmt::Debug for DockerDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DockerDriver")
            .field("image", &self.image)
            .finish()
    }
}

impl Default for DockerDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl DockerDriver {
    pub fn new() -> Self {
        Self {
            docker_bin: "docker".to_string(),
            image: "debian:bookworm-slim".to_string(),
            state_dir: std::env::temp_dir().join("loom-sandbox-docker"),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_image(mut self, image: impl Into<String>) -> Self {
        self.image = image.into();
        self
    }

    pub fn with_state_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.state_dir = dir.into();
        self
    }

    pub fn with_docker_bin(mut self, bin: impl Into<String>) -> Self {
        self.docker_bin = bin.into();
        self
    }

    fn session<T>(
        &self,
        handle: &SandboxHandle,
        f: impl FnOnce(&DockerSession) -> Result<T, SandboxError>,
    ) -> Result<T, SandboxError> {
        let guard = self
            .sessions
            .lock()
            .map_err(|_| SandboxError::execution("docker session lock poisoned"))?;
        let session = guard.get(&handle.session_id).ok_or_else(|| {
            SandboxError::execution(format!("unknown docker session {}", handle.session_id))
        })?;
        f(session)
    }

    async fn docker_output(&self, args: &[String]) -> Result<std::process::Output, SandboxError> {
        tokio::time::timeout(
            Duration::from_secs(20),
            Command::new(&self.docker_bin).args(args).output(),
        )
        .await
        .map_err(|_| SandboxError::execution("docker command timed out"))?
        .map_err(|err| SandboxError::execution(format!("run {}: {err}", self.docker_bin)))
    }

    async fn container_output(
        &self,
        container: &str,
        args: &[String],
    ) -> Result<std::process::Output, SandboxError> {
        let mut full = vec!["exec".to_string(), container.to_string()];
        full.extend(args.iter().cloned());
        self.docker_output(&full).await
    }

    fn map_path(session: &DockerSession, path: &Path) -> Result<String, SandboxError> {
        let normalized = normalize_lexical(path);
        if let Ok(relative) = normalized.strip_prefix(&session.policy.workspace_root) {
            if relative.as_os_str().is_empty() {
                return Ok(CONTAINER_WORKSPACE.to_string());
            }
            return Ok(format!(
                "{CONTAINER_WORKSPACE}/{}",
                relative.to_string_lossy()
            ));
        }
        let raw = normalized.to_string_lossy().into_owned();
        if raw == CONTAINER_WORKSPACE || raw.starts_with(&format!("{CONTAINER_WORKSPACE}/")) {
            return Ok(raw);
        }
        if session
            .policy
            .extra_read_paths
            .iter()
            .chain(session.policy.extra_write_paths.iter())
            .any(|root| normalized.starts_with(root))
        {
            return Ok(raw);
        }
        Err(SandboxError::denied(
            loom_sandbox_core::DenyKind::Read,
            normalized.display().to_string(),
            "path is outside the mounted container workspace",
        ))
    }
}

fn mounted_dest(
    policy: &SandboxPolicy,
    effective_root: &Path,
    path: &Path,
) -> Option<(String, PathBuf)> {
    let normalized = normalize_lexical(path);
    if let Ok(relative) = normalized.strip_prefix(&policy.workspace_root) {
        let source = if relative.as_os_str().is_empty() {
            effective_root.to_path_buf()
        } else {
            effective_root.join(relative)
        };
        let dest = if relative.as_os_str().is_empty() {
            CONTAINER_WORKSPACE.to_string()
        } else {
            format!(
                "{CONTAINER_WORKSPACE}/{}",
                relative.to_string_lossy().replace('\\', "/")
            )
        };
        return Some((dest, source));
    }
    if policy
        .extra_read_paths
        .iter()
        .chain(policy.extra_write_paths.iter())
        .any(|root| normalized.starts_with(root))
    {
        return Some((normalized.to_string_lossy().into_owned(), normalized));
    }
    None
}

fn create_mask(state_root: &Path, next: &mut u32, is_dir: bool) -> Result<PathBuf, SandboxError> {
    let masks = state_root.join("masks");
    std::fs::create_dir_all(&masks)
        .map_err(|err| SandboxError::execution(format!("create mask dir: {err}")))?;
    let path = masks.join(format!("m{}", *next));
    *next += 1;
    if is_dir {
        std::fs::create_dir(&path)
            .map_err(|err| SandboxError::execution(format!("create dir mask: {err}")))?;
    } else {
        std::fs::File::create(&path)
            .map_err(|err| SandboxError::execution(format!("create file mask: {err}")))?;
    }
    Ok(path)
}

fn push_bind(mounts: &mut Vec<String>, source: &Path, dest: &str, read_only: bool) {
    let spec = format!(
        "{}:{}{}",
        source.display(),
        dest,
        if read_only { ":ro" } else { "" }
    );
    // A later mount for the same destination (for example a deny-read mask
    // over an extra read mount) replaces the earlier one; Docker rejects
    // duplicate mount points outright.
    let mut index = 1;
    while index < mounts.len() {
        let existing = mounts[index].strip_suffix(":ro").unwrap_or(&mounts[index]);
        if let Some((_, existing_dest)) = existing.rsplit_once(':')
            && existing_dest == dest
        {
            mounts[index] = spec;
            return;
        }
        index += 2;
    }
    mounts.push("-v".into());
    mounts.push(spec);
}

fn container_to_host_path(policy: &SandboxPolicy, container_path: &str) -> PathBuf {
    if container_path == CONTAINER_WORKSPACE {
        return policy.workspace_root.clone();
    }
    if let Some(relative) = container_path.strip_prefix(&format!("{CONTAINER_WORKSPACE}/")) {
        return policy.workspace_root.join(relative);
    }
    PathBuf::from(container_path)
}

async fn host_search(
    policy: &SandboxPolicy,
    query: SearchQuery,
    cancel: CancellationToken,
) -> Result<Vec<SearchMatch>, SandboxError> {
    let policy = policy.clone();
    let (root, pattern, path, glob, is_grep) = match &query {
        SearchQuery::Glob {
            root,
            pattern,
            path,
        } => (root.clone(), pattern.clone(), path.clone(), None, false),
        SearchQuery::Grep {
            root,
            pattern,
            path,
            glob,
        } => (
            root.clone(),
            pattern.clone(),
            path.clone(),
            glob.clone(),
            true,
        ),
    };
    let base_host = match path {
        Some(path) => {
            let p = Path::new(&path);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                root.join(p)
            }
        }
        None => root,
    };
    let base = resolve_path_for_policy(&policy, &base_host);
    policy
        .check_read(&base)
        .map_err(|(kind, hint)| SandboxError::denied(kind, base.display().to_string(), hint))?;
    let regex = if is_grep {
        Some(
            regex::Regex::new(&pattern)
                .map_err(|err| SandboxError::execution(format!("invalid grep regex: {err}")))?,
        )
    } else {
        None
    };
    tokio::task::spawn_blocking(move || {
        fn walk(
            dir: &Path,
            policy: &SandboxPolicy,
            cancel: &CancellationToken,
            files: &mut Vec<PathBuf>,
        ) -> Result<(), SandboxError> {
            if cancel.is_cancelled() {
                return Err(SandboxError::execution("container search cancelled"));
            }
            let entries = std::fs::read_dir(dir)
                .map_err(|err| SandboxError::execution(format!("read {}: {err}", dir.display())))?;
            for entry in entries {
                let entry = entry.map_err(|err| SandboxError::execution(err.to_string()))?;
                let file_type = entry
                    .file_type()
                    .map_err(|err| SandboxError::execution(err.to_string()))?;
                let path = entry.path();
                if file_type.is_symlink() {
                    continue;
                }
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if (file_type.is_dir() && (name == ".git" || name == ".loom"))
                    || policy.is_read_denied(&path)
                    || policy.check_read(&path).is_err()
                {
                    continue;
                }
                if file_type.is_dir() {
                    walk(&path, policy, cancel, files)?;
                } else if file_type.is_file() {
                    files.push(path);
                }
            }
            Ok(())
        }
        let mut files = Vec::new();
        walk(&base, &policy, &cancel, &mut files)?;
        let mut matches = Vec::new();
        for file in files {
            if cancel.is_cancelled() {
                return Err(SandboxError::execution("container search cancelled"));
            }
            let relative = file
                .strip_prefix(&base)
                .unwrap_or(&file)
                .to_string_lossy()
                .replace('\\', "/");
            if is_grep {
                if let Some(glob_pattern) = &glob
                    && !loom_sandbox_core::mock::glob_match(glob_pattern, &relative)
                {
                    continue;
                }
                let meta = match std::fs::symlink_metadata(&file) {
                    Ok(meta) if meta.is_file() && meta.len() <= 4 * 1024 * 1024 => meta,
                    _ => continue,
                };
                let _ = meta;
                let bytes = match std::fs::read(&file) {
                    Ok(bytes) => bytes,
                    Err(_) => continue,
                };
                if bytes.contains(&0) {
                    continue;
                }
                let text = String::from_utf8_lossy(&bytes);
                let regex = regex.as_ref().expect("grep regex");
                for (index, line) in text.lines().enumerate() {
                    if regex.is_match(line) {
                        matches.push(SearchMatch {
                            path: file.display().to_string(),
                            line_number: Some((index + 1) as u64),
                            line: Some(line.to_string()),
                        });
                        if matches.len() >= 200 {
                            return Ok(matches);
                        }
                    }
                }
            } else if loom_sandbox_core::mock::glob_match(&pattern, &relative) {
                matches.push(SearchMatch {
                    path: file.display().to_string(),
                    line_number: None,
                    line: None,
                });
                if matches.len() >= 1000 {
                    break;
                }
            }
        }
        Ok(matches)
    })
    .await
    .map_err(|err| SandboxError::execution(format!("host search task failed: {err}")))?
}

/// Copy one file into an isolated workspace, preferring APFS `clonefile(2)`
/// on macOS and falling back to a byte copy where cloning is unavailable.
#[cfg(target_os = "macos")]
fn copy_file_isolated(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let from_c = CString::new(from.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let to_c = CString::new(to.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL"))?;
    // SAFETY: both pointers are valid NUL-terminated path strings for the call.
    let rc = unsafe { libc::clonefile(from_c.as_ptr(), to_c.as_ptr(), 0) };
    if rc == 0 {
        return Ok(());
    }
    let clone_err = std::io::Error::last_os_error();
    match clone_err.raw_os_error() {
        // Fall back only for filesystems that do not support cloning or when
        // the destination already exists; never silently ignore other errors.
        Some(libc::ENOTSUP) | Some(libc::EXDEV) | Some(libc::EEXIST) | Some(libc::EINVAL) => {}
        _ => return Err(clone_err),
    }
    std::fs::copy(from, to).map(|_| ())
}

#[cfg(not(target_os = "macos"))]
fn copy_file_isolated(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::copy(from, to).map(|_| ())
}

fn copy_tree(src: &Path, dst: &Path) -> Result<(), SandboxError> {
    fn inner(src: &Path, dst: &Path, root: bool) -> Result<(), SandboxError> {
        std::fs::create_dir_all(dst)
            .map_err(|err| SandboxError::execution(format!("create {}: {err}", dst.display())))?;
        let entries = std::fs::read_dir(src)
            .map_err(|err| SandboxError::execution(format!("read {}: {err}", src.display())))?;
        for entry in entries {
            let entry = entry.map_err(|err| SandboxError::execution(err.to_string()))?;
            let _ = root;
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str == ".git" || name_str == ".loom" {
                continue;
            }
            let file_type = entry
                .file_type()
                .map_err(|err| SandboxError::execution(err.to_string()))?;
            let from = entry.path();
            let to = dst.join(&name);
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                inner(&from, &to, false)?;
            } else if file_type.is_file() {
                copy_file_isolated(&from, &to).map_err(|err| {
                    SandboxError::execution(format!(
                        "copy {} to {}: {err}",
                        from.display(),
                        to.display()
                    ))
                })?;
            }
        }
        Ok(())
    }
    inner(src, dst, true)
}

fn snapshot_tree(root: &Path) -> Result<BTreeMap<PathBuf, Vec<u8>>, SandboxError> {
    fn inner(
        root: &Path,
        current: &Path,
        out: &mut BTreeMap<PathBuf, Vec<u8>>,
    ) -> Result<(), SandboxError> {
        for entry in
            std::fs::read_dir(current).map_err(|err| SandboxError::execution(err.to_string()))?
        {
            let entry = entry.map_err(|err| SandboxError::execution(err.to_string()))?;
            let file_type = entry
                .file_type()
                .map_err(|err| SandboxError::execution(err.to_string()))?;
            let path = entry.path();
            if file_type.is_dir() {
                inner(root, &path, out)?;
            } else if file_type.is_file() {
                let relative = path
                    .strip_prefix(root)
                    .map_err(|err| SandboxError::execution(err.to_string()))?
                    .to_path_buf();
                let bytes =
                    std::fs::read(&path).map_err(|err| SandboxError::execution(err.to_string()))?;
                out.insert(relative, bytes);
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    inner(root, root, &mut out)?;
    Ok(out)
}

#[async_trait]
impl SandboxDriver for DockerDriver {
    fn name(&self) -> &'static str {
        "docker"
    }

    fn filesystem_via_driver(&self) -> bool {
        true
    }

    async fn probe(&self) -> Result<(), SandboxError> {
        let info = self
            .docker_output(&["info".to_string()])
            .await
            .map_err(|err| SandboxError::Unavailable(format!("docker unavailable: {err}")))?;
        if !info.status.success() {
            return Err(SandboxError::Unavailable(format!(
                "docker daemon unavailable: {}",
                String::from_utf8_lossy(&info.stderr).trim()
            )));
        }
        Ok(())
    }

    async fn prepare_session(
        &self,
        session_id: &str,
        policy: &SandboxPolicy,
    ) -> Result<SandboxHandle, SandboxError> {
        let previous = {
            let mut guard = self
                .sessions
                .lock()
                .map_err(|_| SandboxError::execution("docker session lock poisoned"))?;
            guard.remove(session_id)
        };
        if let Some(previous) = previous {
            self.cleanup_session(previous).await?;
        }
        if policy.mode == SandboxMode::DangerFullAccess {
            let mut canonical_policy = policy.clone();
            canonical_policy.workspace_root = canonicalize_with_missing(&policy.workspace_root);
            let mut guard = self
                .sessions
                .lock()
                .map_err(|_| SandboxError::execution("docker session lock poisoned"))?;
            guard.insert(
                session_id.to_string(),
                DockerSession {
                    container: String::new(),
                    policy: canonical_policy,
                    state_root: PathBuf::new(),
                    isolated_dir: None,
                    base_snapshot: BTreeMap::new(),
                    tracked_pids: Arc::new(Mutex::new(Vec::new())),
                },
            );
            return Ok(SandboxHandle {
                session_id: session_id.to_string(),
                driver_name: self.name().to_string(),
            });
        }
        self.probe().await?;
        if let NetworkPolicy::Allowlist { .. } = &policy.network {
            return Err(SandboxError::Unavailable(
                "docker driver allowlist networking requires an egress proxy bridge (not configured)"
                    .into(),
            ));
        }
        let host_workspace = canonicalize_with_missing(&policy.workspace_root);
        if !host_workspace.is_dir() {
            return Err(SandboxError::execution(format!(
                "workspace root {} does not exist",
                host_workspace.display()
            )));
        }
        let _ = cleanup_orphaned_dirs(&self.state_dir);
        self.cleanup_orphaned_containers().await;
        let mut canonical_policy = policy.clone();
        canonical_policy.workspace_root = host_workspace.clone();
        canonical_policy.extra_read_paths = policy
            .extra_read_paths
            .iter()
            .map(|p| canonicalize_with_missing(p))
            .collect();
        canonical_policy.extra_write_paths = policy
            .extra_write_paths
            .iter()
            .map(|p| canonicalize_with_missing(p))
            .collect();
        canonical_policy.deny_read_paths = expand_deny_paths(&policy.deny_read_paths);
        canonical_policy.deny_write_paths = expand_deny_paths(&policy.deny_write_paths);

        let id = NEXT_CONTAINER_ID.fetch_add(1, Ordering::Relaxed);
        let safe: String = session_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let state_root = self
            .state_dir
            .join(format!("{safe}-{}-{id}", std::process::id()));
        mark_owned_dir(&state_root, std::process::id())?;
        let container = format!("loom-sandbox-{safe}-{}-{id}", std::process::id());

        let mut mounts: Vec<String> = Vec::new();
        let mut isolated_dir = None;
        let mut base_snapshot = BTreeMap::new();
        let mount_source = match canonical_policy.mount_mode {
            WorkspaceMountMode::BindMount => host_workspace.clone(),
            WorkspaceMountMode::IsolatedCopy => {
                let dir = state_root.join("workspace");
                copy_tree(&host_workspace, &dir)?;
                base_snapshot = snapshot_tree(&dir)?;
                isolated_dir = Some(dir.clone());
                dir
            }
            WorkspaceMountMode::Overlay => {
                if cfg!(target_os = "linux") {
                    let dir = state_root.join("workspace");
                    copy_tree(&host_workspace, &dir)?;
                    base_snapshot = snapshot_tree(&dir)?;
                    isolated_dir = Some(dir.clone());
                    dir
                } else {
                    let _ = std::fs::remove_dir_all(&state_root);
                    return Err(SandboxError::Unavailable(
                        "overlay workspace mount is only supported by the Linux container driver"
                            .into(),
                    ));
                }
            }
        };
        push_bind(
            &mut mounts,
            &mount_source,
            CONTAINER_WORKSPACE,
            canonical_policy.mode == SandboxMode::ReadOnly,
        );
        for read_path in &canonical_policy.extra_read_paths {
            if read_path.exists() {
                push_bind(&mut mounts, read_path, &read_path.to_string_lossy(), true);
            }
        }
        for write_path in &canonical_policy.extra_write_paths {
            if write_path.exists() {
                let read_only = !canonical_policy.mode.allows_writes();
                push_bind(
                    &mut mounts,
                    write_path,
                    &write_path.to_string_lossy(),
                    read_only,
                );
            }
        }

        let effective_root = mount_source.clone();
        let mut mask_counter = 0u32;
        let mut read_masked_dests: Vec<String> = Vec::new();
        let dest_for_relative = |rel: &Path| {
            if rel.as_os_str().is_empty() {
                CONTAINER_WORKSPACE.to_string()
            } else {
                format!(
                    "{CONTAINER_WORKSPACE}/{}",
                    rel.to_string_lossy().replace('\\', "/")
                )
            }
        };
        for denied in &canonical_policy.deny_read_paths {
            let raw = denied.to_string_lossy();
            if raw.ends_with('*') {
                let prefix_raw = raw.strip_suffix('*').unwrap_or(raw.as_ref());
                let prefix_path = Path::new(prefix_raw);
                if let Ok(rel_prefix) = prefix_path.strip_prefix(&canonical_policy.workspace_root) {
                    let mapped_prefix = effective_root.join(rel_prefix);
                    let mut mapped = mapped_prefix.to_string_lossy().into_owned();
                    mapped.push('*');
                    for entry in wildcard_matching_entries(Path::new(&mapped)) {
                        if let Ok(rel) = entry.strip_prefix(&effective_root) {
                            if rel.as_os_str().is_empty() {
                                continue;
                            }
                            let dest = dest_for_relative(rel);
                            let is_dir = std::fs::symlink_metadata(&entry)
                                .map(|meta| meta.is_dir())
                                .unwrap_or(false);
                            let mask = create_mask(&state_root, &mut mask_counter, is_dir)?;
                            push_bind(&mut mounts, &mask, &dest, true);
                            read_masked_dests.push(dest);
                        }
                    }
                } else {
                    for entry in wildcard_matching_entries(denied) {
                        if let Some((dest, source)) =
                            mounted_dest(&canonical_policy, &effective_root, &entry)
                        {
                            let is_dir = std::fs::symlink_metadata(&source)
                                .map(|meta| meta.is_dir())
                                .unwrap_or(false);
                            let mask = create_mask(&state_root, &mut mask_counter, is_dir)?;
                            push_bind(&mut mounts, &mask, &dest, true);
                            read_masked_dests.push(dest);
                        }
                    }
                }
                continue;
            }
            if let Some((dest, source)) = mounted_dest(&canonical_policy, &effective_root, denied) {
                let is_dir = !source.exists()
                    || std::fs::symlink_metadata(&source)
                        .map(|meta| meta.is_dir())
                        .unwrap_or(false);
                let mask = create_mask(&state_root, &mut mask_counter, is_dir)?;
                push_bind(&mut mounts, &mask, &dest, true);
                read_masked_dests.push(dest);
            }
        }
        let dest_read_masked = |dest: &str| {
            read_masked_dests
                .iter()
                .any(|masked| dest == masked || dest.starts_with(&format!("{masked}/")))
        };
        let mut write_masked_dests: Vec<String> = Vec::new();
        for denied in &canonical_policy.deny_write_paths {
            let raw = denied.to_string_lossy();
            if raw.ends_with('*') {
                let prefix_raw = raw.strip_suffix('*').unwrap_or(raw.as_ref());
                let prefix_path = Path::new(prefix_raw);
                if let Ok(rel_prefix) = prefix_path.strip_prefix(&canonical_policy.workspace_root) {
                    let mapped_prefix = effective_root.join(rel_prefix);
                    let mut mapped = mapped_prefix.to_string_lossy().into_owned();
                    mapped.push('*');
                    for entry in wildcard_matching_entries(Path::new(&mapped)) {
                        if let Ok(rel) = entry.strip_prefix(&effective_root) {
                            if rel.as_os_str().is_empty() {
                                continue;
                            }
                            let dest = dest_for_relative(rel);
                            if dest_read_masked(&dest) {
                                continue;
                            }
                            if std::fs::symlink_metadata(&entry)
                                .is_ok_and(|meta| meta.file_type().is_symlink())
                            {
                                let mask = create_mask(&state_root, &mut mask_counter, false)?;
                                push_bind(&mut mounts, &mask, &dest, true);
                            } else {
                                push_bind(&mut mounts, &entry, &dest, true);
                            }
                            write_masked_dests.push(dest);
                        }
                    }
                } else {
                    for entry in wildcard_matching_entries(denied) {
                        if let Some((dest, source)) =
                            mounted_dest(&canonical_policy, &effective_root, &entry)
                            && !dest_read_masked(&dest)
                            && source.exists()
                        {
                            if std::fs::symlink_metadata(&source)
                                .is_ok_and(|meta| meta.file_type().is_symlink())
                            {
                                let mask = create_mask(&state_root, &mut mask_counter, false)?;
                                push_bind(&mut mounts, &mask, &dest, true);
                            } else {
                                push_bind(&mut mounts, &source, &dest, true);
                            }
                            write_masked_dests.push(dest);
                        }
                    }
                }
                continue;
            }
            if let Some((dest, source)) = mounted_dest(&canonical_policy, &effective_root, denied) {
                if dest_read_masked(&dest) {
                    continue;
                }
                if std::fs::symlink_metadata(&source)
                    .is_ok_and(|meta| meta.file_type().is_symlink())
                {
                    let mask = create_mask(&state_root, &mut mask_counter, true)?;
                    push_bind(&mut mounts, &mask, &dest, true);
                } else if source.exists() {
                    push_bind(&mut mounts, &source, &dest, true);
                } else {
                    let mask = create_mask(&state_root, &mut mask_counter, true)?;
                    push_bind(&mut mounts, &mask, &dest, true);
                }
                write_masked_dests.push(dest);
            }
        }

        // Protect nested repositories/workflow directories as well as the
        // workspace-root `.git`/`.loom` entries covered by the default policy.
        if matches!(canonical_policy.mount_mode, WorkspaceMountMode::BindMount) {
            for relative in find_nested_protected_dirs(&effective_root) {
                let dest = dest_for_relative(&relative);
                if dest_read_masked(&dest)
                    || write_masked_dests.iter().any(|existing| existing == &dest)
                {
                    continue;
                }
                let source = effective_root.join(&relative);
                if std::fs::symlink_metadata(&source)
                    .is_ok_and(|meta| meta.file_type().is_symlink())
                {
                    let mask = create_mask(&state_root, &mut mask_counter, true)?;
                    push_bind(&mut mounts, &mask, &dest, true);
                } else {
                    push_bind(&mut mounts, &source, &dest, true);
                }
                write_masked_dests.push(dest);
            }
        }

        let mut args = vec![
            "run".to_string(),
            "-d".to_string(),
            "--name".to_string(),
            container.clone(),
            "--label".to_string(),
            "loom-sandbox.managed=true".to_string(),
            "--label".to_string(),
            format!("loom-sandbox.owner-pid={}", std::process::id()),
            "--cap-drop=ALL".to_string(),
            "--security-opt=no-new-privileges".to_string(),
            "--read-only".to_string(),
            "--tmpfs".to_string(),
            "/tmp:rw,noexec,nosuid,size=64m,mode=1777".to_string(),
            "--workdir".to_string(),
            CONTAINER_WORKSPACE.to_string(),
        ];
        if let Some(bytes) = canonical_policy.limits.max_memory_bytes {
            args.push(format!("--memory={bytes}"));
        }
        if let Some(pids) = canonical_policy.limits.max_pids {
            args.push(format!("--pids-limit={pids}"));
        }
        if let Some(seconds) = canonical_policy.limits.max_cpu_seconds {
            args.push(format!("--ulimit=cpu={seconds}"));
        }
        if let Some(user) = host_user_spec() {
            args.push(format!("--user={user}"));
        }
        if canonical_policy.network.denies_all() {
            args.push("--network=none".to_string());
        }
        args.extend(mounts);
        args.push("--entrypoint".to_string());
        args.push("/bin/sh".to_string());
        args.push(self.image.clone());
        args.push("-c".to_string());
        args.push("sleep infinity".to_string());
        let output = self.docker_output(&args).await?;
        if !output.status.success() {
            let _ = std::fs::remove_dir_all(&state_root);
            return Err(SandboxError::execution(format!(
                "docker run failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| SandboxError::execution("docker session lock poisoned"))?;
        guard.insert(
            session_id.to_string(),
            DockerSession {
                container,
                policy: canonical_policy,
                state_root,
                isolated_dir,
                base_snapshot,
                tracked_pids: Arc::new(Mutex::new(Vec::new())),
            },
        );
        Ok(SandboxHandle {
            session_id: session_id.to_string(),
            driver_name: self.name().to_string(),
        })
    }

    async fn exec(
        &self,
        handle: &SandboxHandle,
        spec: ExecSpec,
        cancel: CancellationToken,
        on_output: &mut (dyn FnMut(ExecEvent) + Send),
    ) -> Result<ExecOutcome, SandboxError> {
        let (container, policy, tracked_pids, workdir) = self.session(handle, |session| {
            if session.policy.mode == SandboxMode::DangerFullAccess {
                let workdir = if spec.workdir.as_os_str().is_empty() {
                    session.policy.workspace_root.clone()
                } else {
                    resolve_path_for_policy(&session.policy, &spec.workdir)
                };
                return Ok((
                    None,
                    session.policy.clone(),
                    Arc::clone(&session.tracked_pids),
                    workdir.to_string_lossy().into_owned(),
                ));
            }
            let workdir = if spec.workdir.as_os_str().is_empty() {
                CONTAINER_WORKSPACE.to_string()
            } else {
                let resolved = resolve_path_for_policy(&session.policy, &spec.workdir);
                session
                    .policy
                    .check_read(&resolved)
                    .map_err(|(kind, hint)| {
                        SandboxError::denied(kind, resolved.display().to_string(), hint)
                    })?;
                DockerDriver::map_path(session, &resolved)?
            };
            Ok((
                Some(session.container.clone()),
                session.policy.clone(),
                Arc::clone(&session.tracked_pids),
                workdir,
            ))
        })?;
        let host_env: BTreeMap<String, String> = std::env::vars_os()
            .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
            .collect();
        let env = policy.env.filter_env(&host_env, &spec.env);
        let mut cmd = Command::new(&self.docker_bin);
        let mut pidfile = String::new();
        if let Some(container) = &container {
            let cmd_id = NEXT_CONTAINER_ID.fetch_add(1, Ordering::Relaxed);
            pidfile = format!("/tmp/loom-sandbox-cmd-{}-{cmd_id}.pid", std::process::id());
            // `setsid -w` waits for the session leader and forwards its exit
            // status; plain `setsid` exits 0 immediately when it forks.
            let wrapper = "if command -v setsid >/dev/null 2>&1; then exec setsid -w /bin/sh -c 'echo $$ > \"$1\"; exec /bin/bash -c \"$2\"' sh \"$1\" \"$2\"; else echo $$ > \"$1\"; exec /bin/bash -c \"$2\"; fi";
            cmd.arg("exec").arg("-i").arg("-w").arg(&workdir);
            for (key, value) in &env {
                cmd.arg("-e").arg(format!("{key}={value}"));
            }
            cmd.arg(container)
                .arg("/bin/sh")
                .arg("-c")
                .arg(wrapper)
                .arg("sh")
                .arg(&pidfile)
                .arg(&spec.command);
        } else {
            cmd = Command::new("/bin/bash");
            cmd.arg("-c").arg(&spec.command);
            cmd.current_dir(&workdir);
            cmd.env_clear();
            for (key, value) in &env {
                cmd.env(key, value);
            }
        }
        cmd.stdin(std::process::Stdio::null());
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::piped());
        cmd.kill_on_drop(true);
        #[cfg(unix)]
        cmd.process_group(0);
        #[cfg(unix)]
        if container.is_none() {
            let max_cpu_seconds = policy.limits.max_cpu_seconds;
            let max_memory = policy.limits.max_memory_bytes;
            let max_pids = policy.limits.max_pids;
            if max_cpu_seconds.is_some() || max_memory.is_some() || max_pids.is_some() {
                // SAFETY: only async-signal-safe libc setrlimit calls run in the child.
                unsafe {
                    cmd.pre_exec(move || {
                        if let Some(seconds) = max_cpu_seconds {
                            let limit = libc::rlimit {
                                rlim_cur: seconds as libc::rlim_t,
                                rlim_max: seconds as libc::rlim_t,
                            };
                            if libc::setrlimit(libc::RLIMIT_CPU, &limit) != 0 {
                                return Err(std::io::Error::last_os_error());
                            }
                        }
                        if let Some(bytes) = max_memory {
                            let limit = libc::rlimit {
                                rlim_cur: bytes as libc::rlim_t,
                                rlim_max: bytes as libc::rlim_t,
                            };
                            if libc::setrlimit(libc::RLIMIT_AS, &limit) != 0 {
                                return Err(std::io::Error::last_os_error());
                            }
                        }
                        if let Some(pids) = max_pids {
                            let limit = libc::rlimit {
                                rlim_cur: pids as libc::rlim_t,
                                rlim_max: pids as libc::rlim_t,
                            };
                            if libc::setrlimit(libc::RLIMIT_NPROC, &limit) != 0 {
                                return Err(std::io::Error::last_os_error());
                            }
                        }
                        Ok(())
                    });
                }
            }
        }
        let mut child = cmd
            .spawn()
            .map_err(|err| SandboxError::execution(format!("spawn docker exec: {err}")))?;
        let pid = child.id();
        if let Some(pid) = pid
            && let Ok(mut pids) = tracked_pids.lock()
        {
            pids.push(pid);
        }
        let mut stdout = child.stdout.take();
        let mut stderr = child.stderr.take();
        let mut outcome = ExecOutcome::default();
        let cancel_fut = cancel.cancelled();
        tokio::pin!(cancel_fut);
        let timeout = effective_timeout(&policy.limits, spec.timeout);
        let timeout_fut = async {
            match timeout {
                Some(duration) => tokio::time::sleep(duration).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(timeout_fut);
        let mut out_buf = String::new();
        let mut err_buf = String::new();
        let mut emitted = 0usize;
        let output_limit = policy.limits.max_output_bytes.map(|limit| limit as usize);
        let mut stdout_done = stdout.is_none();
        let mut stderr_done = stderr.is_none();
        let mut tmp_out = [0u8; 4096];
        let mut tmp_err = [0u8; 4096];
        let status = loop {
            tokio::select! {
                _ = &mut cancel_fut, if !outcome.cancelled && !outcome.timed_out => {
                    outcome.cancelled = true;
                    kill_process_group(pid);
                    if let Some(container) = &container {
                        self.kill_container_command(container, &pidfile).await;
                    }
                }
                _ = &mut timeout_fut, if !outcome.timed_out && !outcome.cancelled => {
                    outcome.timed_out = true;
                    kill_process_group(pid);
                    if let Some(container) = &container {
                        self.kill_container_command(container, &pidfile).await;
                    }
                }
                read = async {
                    match stdout.as_mut() {
                        Some(reader) => reader.read(&mut tmp_out).await,
                        None => Ok(0),
                    }
                }, if !stdout_done => {
                    match read {
                        Ok(0) | Err(_) => stdout_done = true,
                        Ok(n) => {
                            deliver_docker_output(
                                false,
                                &tmp_out[..n],
                                &mut out_buf,
                                &mut err_buf,
                                &mut emitted,
                                output_limit,
                                on_output,
                            );
                        }
                    }
                }
                read = async {
                    match stderr.as_mut() {
                        Some(reader) => reader.read(&mut tmp_err).await,
                        None => Ok(0),
                    }
                }, if !stderr_done => {
                    match read {
                        Ok(0) | Err(_) => stderr_done = true,
                        Ok(n) => {
                            deliver_docker_output(
                                true,
                                &tmp_err[..n],
                                &mut out_buf,
                                &mut err_buf,
                                &mut emitted,
                                output_limit,
                                on_output,
                            );
                        }
                    }
                }
                res = child.wait() => {
                    match res {
                        Ok(status) => break Some(status),
                        Err(_) => break None,
                    }
                }
            }
        };
        // Drain any bytes left in the pipes after child exit before returning.
        let drain_deadline = tokio::time::Instant::now() + Duration::from_millis(250);
        while !stdout_done || !stderr_done {
            tokio::select! {
                _ = tokio::time::sleep_until(drain_deadline) => break,
                read = async {
                    match stdout.as_mut() {
                        Some(reader) => reader.read(&mut tmp_out).await,
                        None => Ok(0),
                    }
                }, if !stdout_done => {
                    match read {
                        Ok(0) | Err(_) => stdout_done = true,
                        Ok(n) => deliver_docker_output(
                            false,
                            &tmp_out[..n],
                            &mut out_buf,
                            &mut err_buf,
                            &mut emitted,
                            output_limit,
                            on_output,
                        ),
                    }
                }
                read = async {
                    match stderr.as_mut() {
                        Some(reader) => reader.read(&mut tmp_err).await,
                        None => Ok(0),
                    }
                }, if !stderr_done => {
                    match read {
                        Ok(0) | Err(_) => stderr_done = true,
                        Ok(n) => deliver_docker_output(
                            true,
                            &tmp_err[..n],
                            &mut out_buf,
                            &mut err_buf,
                            &mut emitted,
                            output_limit,
                            on_output,
                        ),
                    }
                }
            }
        }
        kill_process_group(pid);
        if let Some(container) = &container
            && !pidfile.is_empty()
        {
            // Terminate any background process-group members left behind and
            // remove the in-container pidfile even after a normal exit.
            self.kill_container_command(container, &pidfile).await;
        }
        if let Ok(mut pids) = tracked_pids.lock()
            && let Some(pid) = pid
        {
            pids.retain(|p| *p != pid);
        }
        if let Some(status) = status {
            outcome.exit_code = status.code();
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                outcome.signal = status.signal();
            }
        }
        outcome.stdout = out_buf;
        outcome.stderr = err_buf;
        Ok(outcome)
    }

    async fn fs_read(
        &self,
        handle: &SandboxHandle,
        path: &Path,
        cancel: CancellationToken,
    ) -> Result<Vec<u8>, SandboxError> {
        if cancel.is_cancelled() {
            return Err(SandboxError::execution("container read cancelled"));
        }
        let (container, cpath, direct_path) = self.session(handle, |session| {
            let resolved = resolve_path_for_policy(&session.policy, path);
            session
                .policy
                .check_read(&resolved)
                .map_err(|(kind, hint)| {
                    SandboxError::denied(kind, resolved.display().to_string(), hint)
                })?;
            if session.container.is_empty() {
                return Ok((session.container.clone(), String::new(), Some(resolved)));
            }
            let cpath = DockerDriver::map_path(session, &resolved)?;
            Ok((session.container.clone(), cpath, None))
        })?;
        if let Some(path) = direct_path {
            return std::fs::read(&path)
                .map_err(|err| SandboxError::execution(format!("read {}: {err}", path.display())));
        }
        let script = r#"p="$1"; case "$p" in /*) ;; *) exit 43;; esac; rest="${p#/}"; cur=""; while [ -n "$rest" ]; do case "$rest" in */*) part="${rest%%/*}"; rest="${rest#*/}";; *) part="$rest"; rest="";; esac; [ -n "$part" ] || continue; cur="$cur/$part"; if [ -L "$cur" ]; then exit 42; fi; done; exec /bin/cat -- "$p""#;
        let output = self
            .container_output(
                &container,
                &[
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    script.to_string(),
                    "sh".to_string(),
                    cpath,
                ],
            )
            .await?;
        if output.status.code() == Some(42) {
            return Err(SandboxError::denied(
                loom_sandbox_core::DenyKind::Read,
                path.display().to_string(),
                "refusing to read symlink inside container",
            ));
        }
        if !output.status.success() {
            return Err(SandboxError::execution(format!(
                "container read failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(output.stdout)
    }

    async fn fs_write_atomic(
        &self,
        handle: &SandboxHandle,
        path: &Path,
        bytes: &[u8],
        cancel: CancellationToken,
    ) -> Result<(), SandboxError> {
        if cancel.is_cancelled() {
            return Err(SandboxError::execution("container write cancelled"));
        }
        let (container, cpath, direct_path) = self.session(handle, |session| {
            let resolved = resolve_path_for_policy(&session.policy, path);
            session
                .policy
                .check_write(&resolved)
                .map_err(|(kind, hint)| {
                    SandboxError::denied(kind, resolved.display().to_string(), hint)
                })?;
            if session.container.is_empty() {
                return Ok((session.container.clone(), String::new(), Some(resolved)));
            }
            let cpath = DockerDriver::map_path(session, &resolved)?;
            Ok((session.container.clone(), cpath, None))
        })?;
        if let Some(path) = direct_path {
            let Some(parent) = path.parent() else {
                return Err(SandboxError::execution(format!(
                    "write {} has no parent directory",
                    path.display()
                )));
            };
            std::fs::create_dir_all(parent)
                .map_err(|err| SandboxError::execution(err.to_string()))?;
            let id = NEXT_APPLY_TEMP.fetch_add(1, Ordering::Relaxed);
            let temp = parent.join(format!(".loom-write-{}-{id}.tmp", std::process::id()));
            let write_result = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp)
                .and_then(|mut file| std::io::Write::write_all(&mut file, bytes));
            if let Err(err) = write_result {
                let _ = std::fs::remove_file(&temp);
                return Err(SandboxError::execution(format!(
                    "write {}: {err}",
                    path.display()
                )));
            }
            if let Err(err) = std::fs::rename(&temp, &path) {
                let _ = std::fs::remove_file(&temp);
                return Err(SandboxError::execution(format!(
                    "write {}: {err}",
                    path.display()
                )));
            }
            return Ok(());
        }
        let dir = Path::new(&cpath)
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| CONTAINER_WORKSPACE.to_string());
        let script = r#"p="$2"; case "$p" in /*) ;; *) exit 43;; esac; rest="${p#/}"; cur=""; while [ -n "$rest" ]; do case "$rest" in */*) part="${rest%%/*}"; rest="${rest#*/}";; *) part="$rest"; rest="";; esac; [ -n "$part" ] || continue; [ "$part" = ".." ] && exit 42; cur="$cur/$part"; if [ -L "$cur" ]; then exit 42; fi; done; [ -d "$p" ] && exit 42; mkdir -p -- "$1" || exit 1; tmp=$(mktemp "$2.loom-tmp-XXXXXX") || exit 1; trap 'rm -f -- "$tmp"' EXIT; cat > "$tmp" || exit 1; mv -f -- "$tmp" "$2" || exit 1; trap - EXIT"#;
        let mut child = Command::new(&self.docker_bin)
            .arg("exec")
            .arg("-i")
            .arg(&container)
            .arg("/bin/sh")
            .arg("-c")
            .arg(script)
            .arg("sh")
            .arg(&dir)
            .arg(&cpath)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|err| SandboxError::execution(format!("spawn container write: {err}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(bytes)
                .await
                .map_err(|err| SandboxError::execution(format!("write container stdin: {err}")))?;
        }
        let output = tokio::time::timeout(Duration::from_secs(20), child.wait_with_output())
            .await
            .map_err(|_| SandboxError::execution("container write timed out"))?
            .map_err(|err| SandboxError::execution(format!("wait container write: {err}")))?;
        if output.status.code() == Some(42) {
            return Err(SandboxError::denied(
                loom_sandbox_core::DenyKind::Write,
                path.display().to_string(),
                "refusing to write through symlink or directory inside container",
            ));
        }
        if !output.status.success() {
            return Err(SandboxError::execution(format!(
                "container write failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(())
    }

    async fn fs_metadata(
        &self,
        handle: &SandboxHandle,
        path: &Path,
        cancel: CancellationToken,
    ) -> Result<FsMetadata, SandboxError> {
        if cancel.is_cancelled() {
            return Err(SandboxError::execution("container metadata cancelled"));
        }
        let (container, cpath, direct_path) = self.session(handle, |session| {
            let resolved = resolve_path_for_policy(&session.policy, path);
            session
                .policy
                .check_read(&resolved)
                .map_err(|(kind, hint)| {
                    SandboxError::denied(kind, resolved.display().to_string(), hint)
                })?;
            if session.container.is_empty() {
                return Ok((session.container.clone(), String::new(), Some(resolved)));
            }
            let cpath = DockerDriver::map_path(session, &resolved)?;
            Ok((session.container.clone(), cpath, None))
        })?;
        if let Some(path) = direct_path {
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|err| SandboxError::execution(err.to_string()))?;
            return Ok(FsMetadata {
                len: meta.len(),
                is_file: meta.is_file(),
                is_dir: meta.is_dir(),
                is_symlink: meta.file_type().is_symlink(),
            });
        }
        let script = r#"p="$1"; case "$p" in /*) ;; *) exit 43;; esac; last="${p##*/}"; parent="${p%/*}"; rest="${parent#/}"; cur=""; while [ -n "$rest" ]; do case "$rest" in */*) part="${rest%%/*}"; rest="${rest#*/}";; *) part="$rest"; rest="";; esac; [ -n "$part" ] || continue; cur="$cur/$part"; if [ -L "$cur" ]; then exit 42; fi; done; if [ -L "$p" ]; then echo symlink; elif [ -d "$p" ]; then echo dir; elif [ -f "$p" ]; then wc -c < "$p"; else exit 44; fi"#;
        let output = self
            .container_output(
                &container,
                &[
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    script.to_string(),
                    "sh".to_string(),
                    cpath,
                ],
            )
            .await?;
        if output.status.code() == Some(42) {
            return Err(SandboxError::denied(
                loom_sandbox_core::DenyKind::Read,
                path.display().to_string(),
                "refusing to traverse symlink inside container",
            ));
        }
        if output.status.code() == Some(44) {
            return Err(SandboxError::execution(format!(
                "path not found: {}",
                path.display()
            )));
        }
        if !output.status.success() {
            return Err(SandboxError::execution(format!(
                "container metadata failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let trimmed = text.trim();
        if trimmed == "symlink" {
            return Ok(FsMetadata {
                len: 0,
                is_file: false,
                is_dir: false,
                is_symlink: true,
            });
        }
        if trimmed == "dir" {
            return Ok(FsMetadata {
                len: 0,
                is_file: false,
                is_dir: true,
                is_symlink: false,
            });
        }
        let len = trimmed.parse::<u64>().unwrap_or(0);
        Ok(FsMetadata {
            len,
            is_file: true,
            is_dir: false,
            is_symlink: false,
        })
    }

    async fn fs_search(
        &self,
        handle: &SandboxHandle,
        query: SearchQuery,
        cancel: CancellationToken,
    ) -> Result<Vec<SearchMatch>, SandboxError> {
        if cancel.is_cancelled() {
            return Err(SandboxError::execution("container search cancelled"));
        }
        let (container, base, base_host, pattern, glob_filter, is_grep, policy) =
            self.session(handle, |session| {
                let (root, pattern, path, glob, is_grep) = match &query {
                    SearchQuery::Glob {
                        root,
                        pattern,
                        path,
                    } => (root, pattern.clone(), path.clone(), None, false),
                    SearchQuery::Grep {
                        root,
                        pattern,
                        path,
                        glob,
                    } => (root, pattern.clone(), path.clone(), glob.clone(), true),
                };
                let base_host = match path {
                    Some(path) => {
                        let p = Path::new(&path);
                        if p.is_absolute() {
                            p.to_path_buf()
                        } else {
                            root.join(p)
                        }
                    }
                    None => root.clone(),
                };
                let base_host = resolve_path_for_policy(&session.policy, &base_host);
                session
                    .policy
                    .check_read(&base_host)
                    .map_err(|(kind, hint)| {
                        SandboxError::denied(kind, base_host.display().to_string(), hint)
                    })?;
                let base = DockerDriver::map_path(session, &base_host)?;
                Ok((
                    session.container.clone(),
                    base,
                    normalize_lexical(&base_host),
                    pattern,
                    glob,
                    is_grep,
                    session.policy.clone(),
                ))
            })?;
        if container.is_empty() {
            return host_search(&policy, query, cancel).await;
        }
        let mut matches = Vec::new();
        if is_grep {
            let output = self
                .container_output(
                    &container,
                    &[
                        "grep".to_string(),
                        "-rnI".to_string(),
                        "--".to_string(),
                        pattern,
                        base,
                    ],
                )
                .await?;
            if !output.status.success() && output.status.code() != Some(1) {
                return Err(SandboxError::execution(format!(
                    "container grep failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                )));
            }
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let mut parts = line.splitn(3, ':');
                let (Some(path), Some(line_no), Some(text)) =
                    (parts.next(), parts.next(), parts.next())
                else {
                    continue;
                };
                let host_path = container_to_host_path(&policy, path);
                if path_contains_git_or_loom(&host_path) || policy.check_read(&host_path).is_err() {
                    continue;
                }
                if glob_filter.as_deref().is_some_and(|glob| {
                    let relative = host_path
                        .strip_prefix(&base_host)
                        .unwrap_or(&host_path)
                        .to_string_lossy()
                        .replace('\\', "/");
                    !loom_sandbox_core::mock::glob_match(glob, &relative)
                }) {
                    continue;
                }
                matches.push(SearchMatch {
                    path: host_path.display().to_string(),
                    line_number: line_no.parse().ok(),
                    line: Some(text.to_string()),
                });
            }
        } else {
            let output = self
                .container_output(
                    &container,
                    &[
                        "/usr/bin/find".to_string(),
                        base.clone(),
                        "-type".to_string(),
                        "f".to_string(),
                    ],
                )
                .await?;
            if !output.status.success() {
                return Err(SandboxError::execution(format!(
                    "container find failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                )));
            }
            for path in String::from_utf8_lossy(&output.stdout).lines() {
                let host_path = container_to_host_path(&policy, path);
                if host_path.components().any(|component| {
                    matches!(
                        component,
                        std::path::Component::Normal(part)
                            if part == ".git" || part == ".loom"
                    )
                }) {
                    continue;
                }
                if policy.check_read(&host_path).is_err() {
                    continue;
                }
                let relative = host_path
                    .strip_prefix(&base_host)
                    .unwrap_or(&host_path)
                    .to_string_lossy()
                    .replace('\\', "/");
                if loom_sandbox_core::mock::glob_match(&pattern, &relative) {
                    matches.push(SearchMatch {
                        path: host_path.display().to_string(),
                        line_number: None,
                        line: None,
                    });
                }
            }
        }
        Ok(matches)
    }

    async fn pause(&self, handle: &SandboxHandle) -> Result<(), SandboxError> {
        let container = self.session(handle, |session| Ok(session.container.clone()))?;
        if container.is_empty() {
            return Err(SandboxError::Unavailable(
                "docker session is in host-direct mode and has no container to pause".into(),
            ));
        }
        let output = self
            .docker_output(&["pause".to_string(), container])
            .await?;
        if !output.status.success() {
            return Err(SandboxError::execution(format!(
                "docker pause failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(())
    }

    async fn resume(&self, handle: &SandboxHandle) -> Result<(), SandboxError> {
        let container = self.session(handle, |session| Ok(session.container.clone()))?;
        if container.is_empty() {
            return Err(SandboxError::Unavailable(
                "docker session is in host-direct mode and has no container to resume".into(),
            ));
        }
        let output = self
            .docker_output(&["unpause".to_string(), container])
            .await?;
        if !output.status.success() {
            return Err(SandboxError::execution(format!(
                "docker unpause failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(())
    }

    async fn diff_workspace(&self, handle: &SandboxHandle) -> Result<String, SandboxError> {
        let (isolated_dir, base_snapshot) = self.session(handle, |session| {
            let Some(dir) = session.isolated_dir.clone() else {
                return Err(SandboxError::Unavailable(
                    "workspace diff requires IsolatedCopy or Overlay mount mode".into(),
                ));
            };
            Ok((dir, session.base_snapshot.clone()))
        })?;
        let current = snapshot_tree(&isolated_dir)?;
        let mut lines = Vec::new();
        for (path, bytes) in &current {
            match base_snapshot.get(path) {
                None => {
                    lines.push(format!("A {}", path.display()));
                    lines.push(format!("+ {}", String::from_utf8_lossy(bytes)));
                }
                Some(base) if base != bytes => {
                    lines.push(format!("M {}", path.display()));
                    lines.push(format!("+ {}", String::from_utf8_lossy(bytes)));
                }
                _ => {}
            }
        }
        for path in base_snapshot.keys() {
            if !current.contains_key(path) {
                lines.push(format!("D {}", path.display()));
            }
        }
        if lines.is_empty() {
            Ok("no workspace changes".to_string())
        } else {
            Ok(lines.join("\n"))
        }
    }

    async fn apply_workspace_diff(
        &self,
        handle: &SandboxHandle,
        filter: ApplyFilter,
    ) -> Result<String, SandboxError> {
        if !filter.confirmed {
            return Err(SandboxError::denied(
                loom_sandbox_core::DenyKind::Escalation,
                "apply",
                "workspace apply requires explicit confirmation",
            ));
        }
        let (isolated_dir, base_snapshot, policy) = self.session(handle, |session| {
            let Some(dir) = session.isolated_dir.clone() else {
                return Err(SandboxError::Unavailable(
                    "workspace apply requires IsolatedCopy or Overlay mount mode".into(),
                ));
            };
            Ok((dir, session.base_snapshot.clone(), session.policy.clone()))
        })?;
        let current = snapshot_tree(&isolated_dir)?;
        let mut changed: Vec<PathBuf> = Vec::new();
        for path in current.keys().chain(base_snapshot.keys()) {
            if !changed.iter().any(|p| p == path) {
                changed.push(path.clone());
            }
        }
        let selected = |relative: &Path| {
            filter.paths.is_empty()
                || filter
                    .paths
                    .iter()
                    .any(|selector| relative == selector || relative.starts_with(selector))
        };
        // Conflict detection first (3-way base compare): never force merge.
        for relative in &changed {
            if !selected(relative) {
                continue;
            }
            if path_is_protected(&policy, &policy.workspace_root.join(relative)) {
                continue;
            }
            let host_path = safe_apply_host_path(&policy, relative)?;
            if host_path.is_dir() {
                return Err(SandboxError::execution(format!(
                    "apply conflict: host path {} is a directory",
                    host_path.display()
                )));
            }
            let host_current = match std::fs::read(&host_path) {
                Ok(bytes) => Some(bytes),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => {
                    return Err(SandboxError::execution(format!(
                        "read host file {} for apply conflict check: {err}",
                        host_path.display()
                    )));
                }
            };
            let base = base_snapshot.get(relative);
            if host_current.is_some() != base.is_some() || host_current.as_ref() != base {
                return Err(SandboxError::execution(format!(
                    "apply conflict: host file {} changed concurrently since session base",
                    host_path.display()
                )));
            }
        }
        let mut applied = Vec::new();
        for relative in &changed {
            if !selected(relative) {
                continue;
            }
            if path_is_protected(&policy, &policy.workspace_root.join(relative)) {
                continue;
            }
            let host_path = safe_apply_host_path(&policy, relative)?;
            let new_bytes = current.get(relative);
            let base = base_snapshot.get(relative);
            if new_bytes == base {
                continue;
            }
            match new_bytes {
                Some(bytes) => {
                    let Some(parent) = host_path.parent() else {
                        return Err(SandboxError::execution(format!(
                            "apply path {} has no parent directory",
                            host_path.display()
                        )));
                    };
                    std::fs::create_dir_all(parent)
                        .map_err(|err| SandboxError::execution(err.to_string()))?;
                    let id = NEXT_APPLY_TEMP.fetch_add(1, Ordering::Relaxed);
                    let tmp = parent.join(format!(".loom-apply-{}-{id}.tmp", std::process::id()));
                    if let Err(err) = std::fs::write(&tmp, bytes) {
                        let _ = std::fs::remove_file(&tmp);
                        return Err(SandboxError::execution(err.to_string()));
                    }
                    if let Err(err) = std::fs::rename(&tmp, &host_path) {
                        let _ = std::fs::remove_file(&tmp);
                        return Err(SandboxError::execution(err.to_string()));
                    }
                    applied.push(format!("applied {}", relative.display()));
                }
                None => {
                    if let Err(err) = std::fs::remove_file(&host_path) {
                        return Err(SandboxError::execution(err.to_string()));
                    }
                    applied.push(format!("removed {}", relative.display()));
                }
            }
        }
        if applied.is_empty() {
            Ok("no workspace changes applied".to_string())
        } else {
            Ok(applied.join("\n"))
        }
    }

    async fn destroy(&self, handle: &SandboxHandle) -> Result<(), SandboxError> {
        let session = {
            let mut guard = self
                .sessions
                .lock()
                .map_err(|_| SandboxError::execution("docker session lock poisoned"))?;
            guard.remove(&handle.session_id)
        };
        if let Some(session) = session {
            self.cleanup_session(session).await?;
        }
        Ok(())
    }
}

impl DockerDriver {
    async fn kill_container_command(&self, container: &str, pidfile: &str) {
        let script = "p=$(cat \"$1\" 2>/dev/null) || exit 0; kill -KILL -\"$p\" 2>/dev/null; kill -KILL \"$p\" 2>/dev/null; rm -f \"$1\"";
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            self.container_output(
                container,
                &[
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    script.to_string(),
                    "sh".to_string(),
                    pidfile.to_string(),
                ],
            ),
        )
        .await;
    }

    async fn cleanup_orphaned_containers(&self) {
        let output = match self
            .docker_output(&[
                "ps".to_string(),
                "-a".to_string(),
                "--filter".to_string(),
                "label=loom-sandbox.managed=true".to_string(),
                "--format".to_string(),
                "{{.ID}} {{.Label \"loom-sandbox.owner-pid\"}}".to_string(),
            ])
            .await
        {
            Ok(output) if output.status.success() => output,
            _ => return,
        };
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let mut parts = line.split_whitespace();
            let (Some(id), Some(pid)) = (parts.next(), parts.next()) else {
                continue;
            };
            let Ok(pid) = pid.parse::<u32>() else {
                continue;
            };
            if !loom_sandbox_core::orphan::pid_alive(pid) {
                let _ = self
                    .docker_output(&["rm".to_string(), "-f".to_string(), id.to_string()])
                    .await;
            }
        }
    }

    async fn cleanup_session(&self, session: DockerSession) -> Result<(), SandboxError> {
        let mut result = Ok(());
        if !session.container.is_empty() {
            match self
                .docker_output(&["rm".to_string(), "-f".to_string(), session.container])
                .await
            {
                Ok(output) if output.status.success() => {}
                Ok(output) => {
                    result = Err(SandboxError::execution(format!(
                        "docker rm failed: {}",
                        String::from_utf8_lossy(&output.stderr).trim()
                    )));
                }
                Err(err) => result = Err(err),
            }
        }
        if let Ok(mut pids) = session.tracked_pids.lock() {
            for pid in pids.drain(..) {
                kill_process_group(Some(pid));
            }
        }
        if result.is_ok() {
            if !session.state_root.as_os_str().is_empty() {
                let _ = std::fs::remove_dir_all(&session.state_root);
            }
            if let Some(dir) = session.isolated_dir
                && !dir.starts_with(&session.state_root)
            {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
        result
    }
}

fn deliver_docker_output(
    is_err: bool,
    bytes: &[u8],
    out_buf: &mut String,
    err_buf: &mut String,
    emitted: &mut usize,
    limit: Option<usize>,
    on_output: &mut (dyn FnMut(ExecEvent) + Send),
) {
    let take = match limit {
        Some(limit) => limit.saturating_sub(*emitted).min(bytes.len()),
        None => bytes.len(),
    };
    if take == 0 {
        return;
    }
    *emitted += take;
    let text = String::from_utf8_lossy(&bytes[..take]).into_owned();
    if is_err {
        err_buf.push_str(&text);
        on_output(ExecEvent::Stderr(text));
    } else {
        out_buf.push_str(&text);
        on_output(ExecEvent::Stdout(text));
    }
}

fn kill_process_group(pid: Option<u32>) {
    #[cfg(unix)]
    if let Some(pid) = pid {
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
    }
    #[cfg(not(unix))]
    let _ = pid;
}

/// Placeholder OpenSandbox (Docker/K8s/Firecracker) driver; remains fail-closed.
#[derive(Debug, Default)]
pub struct OpenSandboxDriver;

#[async_trait]
impl SandboxDriver for OpenSandboxDriver {
    fn name(&self) -> &'static str {
        "opensandbox"
    }

    fn filesystem_via_driver(&self) -> bool {
        true
    }

    async fn probe(&self) -> Result<(), SandboxError> {
        Err(SandboxError::Unavailable(
            "opensandbox driver is not configured (set an OpenSandbox endpoint to enable egress/credential vault integration)"
                .into(),
        ))
    }

    async fn prepare_session(
        &self,
        _session_id: &str,
        _policy: &SandboxPolicy,
    ) -> Result<SandboxHandle, SandboxError> {
        Err(SandboxError::Unavailable(
            "opensandbox driver is not configured; failing closed instead of running unsandboxed"
                .into(),
        ))
    }

    async fn destroy(&self, _handle: &SandboxHandle) -> Result<(), SandboxError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_extra_paths_and_filters_nested_git_paths() {
        let ws = Path::new("/tmp/ws");
        let extra = PathBuf::from("/tmp/extra");
        let mut policy = SandboxPolicy::workspace_default(ws).with_extra_read_path(extra.clone());
        let (dest, source) =
            mounted_dest(&policy, ws, Path::new("/tmp/ws/a/b.txt")).expect("workspace mapping");
        assert_eq!(dest, "/workspace/a/b.txt");
        assert_eq!(source, Path::new("/tmp/ws/a/b.txt"));

        let (dest, source) = mounted_dest(&policy, ws, &extra.join("x")).expect("extra mapping");
        assert_eq!(dest, "/tmp/extra/x");
        assert_eq!(source, extra.join("x"));

        policy.deny_write_paths.push(ws.join(".git"));
        assert!(path_is_protected(
            &policy,
            Path::new("/tmp/ws/sub/.git/config")
        ));
        assert!(path_is_protected(
            &policy,
            Path::new("/tmp/ws/sub/.loom/state")
        ));
        assert!(!path_is_protected(
            &policy,
            Path::new("/tmp/ws/src/main.rs")
        ));
    }

    #[test]
    fn finds_nested_git_and_loom_directories_only() {
        let ws = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(ws.path().join(".git")).unwrap();
        std::fs::create_dir_all(ws.path().join("sub/.git")).unwrap();
        std::fs::create_dir_all(ws.path().join("other/.loom")).unwrap();
        std::fs::create_dir_all(ws.path().join("src")).unwrap();
        let nested = find_nested_protected_dirs(ws.path());
        assert_eq!(
            nested,
            vec![PathBuf::from("other/.loom"), PathBuf::from("sub/.git")]
        );
    }

    #[test]
    fn container_paths_map_back_to_host_workspace() {
        let policy = SandboxPolicy::workspace_default("/tmp/ws");
        assert_eq!(
            container_to_host_path(&policy, "/workspace/a/b.txt"),
            PathBuf::from("/tmp/ws/a/b.txt")
        );
        assert_eq!(
            container_to_host_path(&policy, "/workspace"),
            PathBuf::from("/tmp/ws")
        );
        assert_eq!(
            container_to_host_path(&policy, "/opt/other/file"),
            PathBuf::from("/opt/other/file")
        );
    }
}

#[cfg(all(test, unix))]
fn fake_docker(log_path: &Path) -> String {
    use std::os::unix::fs::PermissionsExt;
    let script_path = log_path.with_extension("sh");
    let log = log_path.display();
    let script = format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit 0\n", log);
    std::fs::write(&script_path, script).unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    script_path.to_string_lossy().into_owned()
}

#[test]
fn apply_rejects_symlinked_parent_escape() {
    let ws = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path(), ws.path().join("escape")).unwrap();
    let policy = SandboxPolicy::workspace_default(ws.path());
    let err = safe_apply_host_path(&policy, Path::new("escape/pwn.txt")).unwrap_err();
    assert!(err.to_string().contains("[sandbox-denied:write]"), "{err}");
    assert!(safe_apply_host_path(&policy, Path::new("src/main.rs")).is_ok());
}

#[test]
fn resolve_policy_path_maps_workspace_alias() {
    let ws = tempfile::tempdir().unwrap();
    let policy = SandboxPolicy::workspace_default(ws.path());
    let canonical_ws = std::fs::canonicalize(ws.path()).unwrap();
    let resolved = resolve_path_for_policy(&policy, &ws.path().join("a.txt"));
    assert!(
        resolved.starts_with(&canonical_ws),
        "{}",
        resolved.display()
    );
}

#[tokio::test]
async fn docker_prepare_hardens_container_and_rejects_duplicate_sessions() {
    let log_dir = tempfile::tempdir().unwrap();
    let log = log_dir.path().join("docker.log");
    let bin = fake_docker(&log);
    let ws = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(ws.path().join(".git")).unwrap();
    std::fs::create_dir_all(ws.path().join("sub/.git/hooks")).unwrap();
    std::fs::create_dir_all(ws.path().join("sub/.loom")).unwrap();
    std::fs::write(ws.path().join(".env.local"), b"secret").unwrap();
    std::fs::write(ws.path().join("sub/.env.prod"), b"secret").unwrap();
    let nested_env = std::fs::canonicalize(ws.path().join("sub/.env.prod")).unwrap();
    let driver = DockerDriver::new()
        .with_docker_bin(bin)
        .with_state_dir(log_dir.path().join("state"));
    let mut policy = SandboxPolicy::workspace_default(ws.path());
    policy.limits.max_cpu_seconds = Some(5);
    let handle = driver.prepare_session("dup", &policy).await.unwrap();
    let first = std::fs::read_to_string(&log).unwrap();
    assert!(first.contains("--cap-drop=ALL"), "{first}");
    assert!(first.contains("--ulimit=cpu=5"), "{first}");
    assert!(
        first.contains("--security-opt=no-new-privileges"),
        "{first}"
    );
    assert!(first.contains("--read-only"), "{first}");
    assert!(first.contains("--network=none"), "{first}");
    assert!(first.contains("--user="), "{first}");
    assert!(first.contains(":ro"), "{first}");
    assert!(
        first.contains(&format!(
            "{}:/workspace/sub/.env.prod:ro",
            nested_env.display()
        )),
        "nested .env must be masked read-only: {first}"
    );
    let nested_git = std::fs::canonicalize(ws.path().join("sub/.git")).unwrap();
    assert!(
        first.contains(&format!("{}:/workspace/sub/.git:ro", nested_git.display())),
        "nested .git must be masked read-only: {first}"
    );
    let nested_loom = std::fs::canonicalize(ws.path().join("sub/.loom")).unwrap();
    assert!(
        first.contains(&format!(
            "{}:/workspace/sub/.loom:ro",
            nested_loom.display()
        )),
        "nested .loom must be masked read-only: {first}"
    );

    let _second = driver.prepare_session("dup", &policy).await.unwrap();
    let second = std::fs::read_to_string(&log).unwrap();
    assert!(
        second
            .lines()
            .filter(|line| line.starts_with("rm -f "))
            .count()
            >= 1,
        "duplicate prepare must clean previous container: {second}"
    );
    driver.destroy(&handle).await.unwrap();
    driver.destroy(&_second).await.unwrap();
}

#[tokio::test]
async fn docker_danger_full_access_runs_on_host_without_container() {
    let log_dir = tempfile::tempdir().unwrap();
    let log = log_dir.path().join("docker.log");
    let bin = fake_docker(&log);
    let ws = tempfile::tempdir().unwrap();
    let driver = DockerDriver::new()
        .with_docker_bin(bin)
        .with_state_dir(log_dir.path().join("state"));
    let policy = SandboxPolicy::danger_full_access(ws.path());
    let handle = driver.prepare_session("danger", &policy).await.unwrap();
    let mut sink = |_event| {};
    let out = driver
        .exec(
            &handle,
            ExecSpec {
                command: "echo danger-ok".into(),
                workdir: ws.path().to_path_buf(),
                env: BTreeMap::new(),
                timeout: Some(Duration::from_secs(5)),
            },
            CancellationToken::new(),
            &mut sink,
        )
        .await
        .unwrap();
    assert_eq!(out.exit_code, Some(0), "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("danger-ok"), "{}", out.stdout);
    let log_contents = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(
        !log_contents.lines().any(|line| line.starts_with("run ")),
        "danger mode must not create a container: {log_contents}"
    );
    assert!(matches!(
        driver.pause(&handle).await,
        Err(SandboxError::Unavailable(_))
    ));
    assert!(matches!(
        driver.resume(&handle).await,
        Err(SandboxError::Unavailable(_))
    ));
    std::fs::write(ws.path().join("hello.txt"), b"needle").unwrap();
    let matches = driver
        .fs_search(
            &handle,
            SearchQuery::Glob {
                root: ws.path().to_path_buf(),
                pattern: "*.txt".into(),
                path: None,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(
        matches.iter().any(|m| m.path.contains("hello.txt")),
        "host-direct search must use the host filesystem: {matches:?}"
    );
    driver.destroy(&handle).await.unwrap();
}
