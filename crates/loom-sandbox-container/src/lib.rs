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
    normalize_lexical,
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

fn matching_entries(dir: &Path, name_prefix: &str) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(name_prefix))
        .map(|entry| entry.path())
        .collect();
    paths.sort();
    paths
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
    mounts.push("-v".into());
    mounts.push(format!(
        "{}:{}{}",
        source.display(),
        dest,
        if read_only { ":ro" } else { "" }
    ));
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
                std::fs::copy(&from, &to).map_err(|err| {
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
        canonical_policy.deny_read_paths = policy
            .deny_read_paths
            .iter()
            .map(|p| canonicalize_preserving_final(p))
            .collect();
        canonical_policy.deny_write_paths = policy
            .deny_write_paths
            .iter()
            .map(|p| canonicalize_preserving_final(p))
            .collect();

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
        mounts.push("-v".into());
        mounts.push(format!(
            "{}:{CONTAINER_WORKSPACE}{}",
            mount_source.display(),
            if canonical_policy.mode == SandboxMode::ReadOnly {
                ":ro"
            } else {
                ""
            }
        ));
        for read_path in &canonical_policy.extra_read_paths {
            if read_path.exists() {
                push_bind(&mut mounts, read_path, &read_path.to_string_lossy(), true);
            }
        }
        for write_path in &canonical_policy.extra_write_paths {
            if write_path.exists() {
                let read_only = canonical_policy.mode != SandboxMode::WorkspaceWrite;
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
        for denied in &canonical_policy.deny_read_paths {
            let raw = denied.to_string_lossy();
            if let Some(prefix) = raw.strip_suffix('*') {
                let prefix_path = Path::new(prefix);
                if let Ok(rel_prefix) = prefix_path.strip_prefix(&canonical_policy.workspace_root)
                    && let Some(name_prefix) = rel_prefix.file_name().and_then(|n| n.to_str())
                {
                    let parent_rel = rel_prefix.parent().unwrap_or(Path::new(""));
                    let scan_dir = if parent_rel.as_os_str().is_empty() {
                        effective_root.clone()
                    } else {
                        effective_root.join(parent_rel)
                    };
                    for entry in matching_entries(&scan_dir, name_prefix) {
                        if let Ok(rel) = entry.strip_prefix(&effective_root) {
                            let dest = if rel.as_os_str().is_empty() {
                                CONTAINER_WORKSPACE.to_string()
                            } else {
                                format!(
                                    "{CONTAINER_WORKSPACE}/{}",
                                    rel.to_string_lossy().replace('\\', "/")
                                )
                            };
                            let mask = create_mask(&state_root, &mut mask_counter, true)?;
                            push_bind(&mut mounts, &mask, &dest, true);
                        }
                    }
                }
                continue;
            }
            if let Some((dest, source)) = mounted_dest(&canonical_policy, &effective_root, denied) {
                let is_dir = !source.exists() || source.is_dir();
                let mask = create_mask(&state_root, &mut mask_counter, is_dir)?;
                push_bind(&mut mounts, &mask, &dest, true);
            }
        }
        for denied in &canonical_policy.deny_write_paths {
            let raw = denied.to_string_lossy();
            if let Some(prefix) = raw.strip_suffix('*') {
                let prefix_path = Path::new(prefix);
                if let Ok(rel_prefix) = prefix_path.strip_prefix(&canonical_policy.workspace_root)
                    && let Some(name_prefix) = rel_prefix.file_name().and_then(|n| n.to_str())
                {
                    let parent_rel = rel_prefix.parent().unwrap_or(Path::new(""));
                    let scan_dir = if parent_rel.as_os_str().is_empty() {
                        effective_root.clone()
                    } else {
                        effective_root.join(parent_rel)
                    };
                    for entry in matching_entries(&scan_dir, name_prefix) {
                        if let Ok(rel) = entry.strip_prefix(&effective_root) {
                            let dest = if rel.as_os_str().is_empty() {
                                CONTAINER_WORKSPACE.to_string()
                            } else {
                                format!(
                                    "{CONTAINER_WORKSPACE}/{}",
                                    rel.to_string_lossy().replace('\\', "/")
                                )
                            };
                            push_bind(&mut mounts, &entry, &dest, true);
                        }
                    }
                }
                continue;
            }
            if let Some((dest, source)) = mounted_dest(&canonical_policy, &effective_root, denied) {
                if source.exists() {
                    push_bind(&mut mounts, &source, &dest, true);
                } else {
                    let mask = create_mask(&state_root, &mut mask_counter, true)?;
                    push_bind(&mut mounts, &mask, &dest, true);
                }
            }
        }

        let mut args = vec![
            "run".to_string(),
            "-d".to_string(),
            "--name".to_string(),
            container.clone(),
            "--cap-drop=ALL".to_string(),
            "--security-opt=no-new-privileges".to_string(),
            "--read-only".to_string(),
            "--tmpfs".to_string(),
            "/tmp:rw,noexec,nosuid,size=64m".to_string(),
            "--workdir".to_string(),
            CONTAINER_WORKSPACE.to_string(),
        ];
        if let Some(bytes) = canonical_policy.limits.max_memory_bytes {
            args.push(format!("--memory={bytes}"));
        }
        if let Some(pids) = canonical_policy.limits.max_pids {
            args.push(format!("--pids-limit={pids}"));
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
            let workdir = if spec.workdir.as_os_str().is_empty() {
                CONTAINER_WORKSPACE.to_string()
            } else {
                DockerDriver::map_path(session, &spec.workdir)?
            };
            Ok((
                session.container.clone(),
                session.policy.clone(),
                Arc::clone(&session.tracked_pids),
                workdir,
            ))
        })?;
        let host_env: BTreeMap<String, String> = std::env::vars().collect();
        let env = policy.env.filter_env(&host_env, &spec.env);
        let mut cmd = Command::new(&self.docker_bin);
        cmd.arg("exec").arg("-i").arg("-w").arg(&workdir);
        for (key, value) in &env {
            cmd.arg("-e").arg(format!("{key}={value}"));
        }
        cmd.arg(&container)
            .arg("/bin/bash")
            .arg("-c")
            .arg(&spec.command);
        cmd.stdin(std::process::Stdio::null());
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::piped());
        cmd.kill_on_drop(true);
        #[cfg(unix)]
        cmd.process_group(0);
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
                }
                _ = &mut timeout_fut, if !outcome.timed_out && !outcome.cancelled => {
                    outcome.timed_out = true;
                    kill_process_group(pid);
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
        kill_process_group(pid);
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
        let (container, cpath) = self.session(handle, |session| {
            session.policy.check_read(path).map_err(|(kind, hint)| {
                SandboxError::denied(kind, path.display().to_string(), hint)
            })?;
            let cpath = DockerDriver::map_path(session, path)?;
            Ok((session.container.clone(), cpath))
        })?;
        let script = "if [ -L \"$1\" ]; then exit 42; fi; exec /bin/cat -- \"$1\"";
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
        let (container, cpath) = self.session(handle, |session| {
            session.policy.check_write(path).map_err(|(kind, hint)| {
                SandboxError::denied(kind, path.display().to_string(), hint)
            })?;
            let cpath = DockerDriver::map_path(session, path)?;
            Ok((session.container.clone(), cpath))
        })?;
        let dir = Path::new(&cpath)
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| CONTAINER_WORKSPACE.to_string());
        let temp = format!("{cpath}.loom-tmp-{}", std::process::id());
        let script = "if [ -L \"$3\" ] || [ -d \"$3\" ]; then exit 42; fi; mkdir -p -- \"$1\" && cat > \"$2\" && mv -- \"$2\" \"$3\"";
        let mut child = Command::new(&self.docker_bin)
            .arg("exec")
            .arg("-i")
            .arg(&container)
            .arg("/bin/sh")
            .arg("-c")
            .arg(script)
            .arg("sh")
            .arg(&dir)
            .arg(&temp)
            .arg(&cpath)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|err| SandboxError::execution(format!("spawn container write: {err}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(bytes)
                .await
                .map_err(|err| SandboxError::execution(format!("write container stdin: {err}")))?;
        }
        let output = child
            .wait_with_output()
            .await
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
        let (container, cpath) = self.session(handle, |session| {
            session.policy.check_read(path).map_err(|(kind, hint)| {
                SandboxError::denied(kind, path.display().to_string(), hint)
            })?;
            let cpath = DockerDriver::map_path(session, path)?;
            Ok((session.container.clone(), cpath))
        })?;
        let script = "if [ -L \"$1\" ]; then echo symlink; elif [ -d \"$1\" ]; then echo dir; elif [ -f \"$1\" ]; then wc -c < \"$1\"; else exit 44; fi";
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
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let mut parts = line.splitn(3, ':');
                let (Some(path), Some(line_no), Some(text)) =
                    (parts.next(), parts.next(), parts.next())
                else {
                    continue;
                };
                let host_path = container_to_host_path(&policy, path);
                if policy.check_read(&host_path).is_err() {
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
            let host_path = policy.workspace_root.join(relative);
            if path_is_protected(&policy, &host_path) {
                continue;
            }
            if host_path.is_dir() {
                return Err(SandboxError::execution(format!(
                    "apply conflict: host path {} is a directory",
                    host_path.display()
                )));
            }
            let host_current = std::fs::read(&host_path).ok();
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
            let host_path = policy.workspace_root.join(relative);
            if path_is_protected(&policy, &host_path) {
                continue;
            }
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
            let _ = self
                .docker_output(&["rm".to_string(), "-f".to_string(), session.container])
                .await;
            if let Ok(mut pids) = session.tracked_pids.lock() {
                for pid in pids.drain(..) {
                    kill_process_group(Some(pid));
                }
            }
            let _ = std::fs::remove_dir_all(&session.state_root);
            if let Some(dir) = session.isolated_dir
                && !dir.starts_with(&session.state_root)
            {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
        Ok(())
    }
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
