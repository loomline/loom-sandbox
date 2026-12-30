//! Linux bubblewrap (`bwrap`) driver with namespace isolation and path masks.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use loom_core::CancellationToken;
use loom_sandbox_core::{
    DenialObserver, DenyKind, ExecEvent, ExecOutcome, ExecSpec, NetworkPolicy, SandboxDriver,
    SandboxError, SandboxHandle, SandboxMode, SandboxPolicy, WorkspaceMountMode, effective_timeout,
    prefix_contains, wildcard_matching_entries,
};

use crate::mount_registry::{
    SyntheticMountTarget, SyntheticMountTargetKind, acquire_synthetic_targets,
    default_registry_root, ensure_registry_root,
};
use crate::process::{
    SpawnedCommand, canonicalize_preserving_final, canonicalize_with_missing, run_command,
};

/// Result of planning a `bwrap` invocation before creating synthetic host
/// placeholders or spawning the child process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BwrapPlan {
    pub args: Vec<String>,
    pub synthetic_targets: Vec<SyntheticMountTarget>,
    pub protects_registry_root: bool,
}

struct BwrapSession {
    policy: SandboxPolicy,
    workdir: PathBuf,
    tracked_pids: Arc<Mutex<Vec<u32>>>,
}

/// Linux bubblewrap driver; fails closed when `bwrap` is unavailable.
#[derive(Default)]
pub struct BubblewrapDriver {
    sessions: Mutex<HashMap<String, BwrapSession>>,
    denial_observers: Mutex<HashMap<String, Arc<dyn DenialObserver>>>,
}

impl std::fmt::Debug for BubblewrapDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BubblewrapDriver").finish()
    }
}

impl BubblewrapDriver {
    pub fn new() -> Self {
        Self::default()
    }

    fn session<T>(
        &self,
        handle: &SandboxHandle,
        f: impl FnOnce(&BwrapSession) -> Result<T, SandboxError>,
    ) -> Result<T, SandboxError> {
        let guard = self
            .sessions
            .lock()
            .map_err(|_| SandboxError::execution("bwrap session lock poisoned"))?;
        let session = guard.get(&handle.session_id).ok_or_else(|| {
            SandboxError::execution(format!("unknown bwrap session {}", handle.session_id))
        })?;
        f(session)
    }
}

#[cfg(target_os = "linux")]
fn bwrap_path() -> Option<PathBuf> {
    // Only fixed root-owned locations; never trust PATH for the sandbox
    // launcher, because an attacker-controlled PATH entry would run unsandboxed.
    for trusted in [
        "/usr/bin/bwrap",
        "/bin/bwrap",
        "/usr/local/bin/bwrap",
        "/run/current-system/sw/bin/bwrap",
    ] {
        let candidate = PathBuf::from(trusted);
        if is_trusted_launcher(&candidate) {
            return Some(candidate);
        }
    }
    None
}

#[cfg(all(unix, target_os = "linux"))]
fn is_trusted_launcher(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    meta.is_file() && meta.uid() == 0 && (meta.mode() & 0o022) == 0
}

#[cfg(all(not(unix), target_os = "linux"))]
fn is_trusted_launcher(path: &Path) -> bool {
    path.is_file()
}

#[cfg(not(target_os = "linux"))]
fn bwrap_path() -> Option<PathBuf> {
    None
}

#[async_trait]
impl SandboxDriver for BubblewrapDriver {
    fn name(&self) -> &'static str {
        "bwrap"
    }

    async fn probe(&self) -> Result<(), SandboxError> {
        if !cfg!(target_os = "linux") {
            return Err(SandboxError::Unavailable(
                "bubblewrap driver is only available on Linux".into(),
            ));
        }
        let Some(bwrap) = bwrap_path() else {
            return Err(SandboxError::Unavailable(
                "bwrap binary not found; bubblewrap driver unavailable".into(),
            ));
        };
        let probe = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::process::Command::new(&bwrap)
                .arg("--unshare-user")
                .arg("--ro-bind")
                .arg("/")
                .arg("/")
                .arg("/bin/true")
                .output(),
        )
        .await;
        match probe {
            Ok(Ok(output)) if output.status.success() => Ok(()),
            Ok(Ok(output)) => Err(SandboxError::Unavailable(format!(
                "bwrap cannot create a sandbox on this host: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ))),
            Ok(Err(err)) => Err(SandboxError::Unavailable(format!(
                "bwrap probe failed: {err}"
            ))),
            Err(_) => Err(SandboxError::Unavailable(
                "bwrap probe timed out; kernel namespace support unavailable".into(),
            )),
        }
    }

    async fn prepare_session(
        &self,
        session_id: &str,
        policy: &SandboxPolicy,
    ) -> Result<SandboxHandle, SandboxError> {
        self.probe().await?;
        if !matches!(policy.mount_mode, WorkspaceMountMode::BindMount) {
            return Err(SandboxError::Unavailable(format!(
                "bwrap driver only supports bind mount workspaces, not {}",
                policy.mount_mode.as_str()
            )));
        }
        if let NetworkPolicy::Allowlist { .. } = &policy.network {
            return Err(SandboxError::Unavailable(
                "bwrap allowlist networking requires the local filtering proxy (not configured)"
                    .into(),
            ));
        }
        let workspace_root = canonicalize_with_missing(&policy.workspace_root);
        if !workspace_root.is_dir() {
            return Err(SandboxError::execution(format!(
                "workspace root {} does not exist",
                workspace_root.display()
            )));
        }
        let mut canonical_policy = policy.clone();
        canonical_policy.workspace_root = workspace_root.clone();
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
        let previous = {
            let mut guard = self
                .sessions
                .lock()
                .map_err(|_| SandboxError::execution("bwrap session lock poisoned"))?;
            guard.remove(session_id)
        };
        if let Some(previous) = previous
            && let Ok(mut pids) = previous.tracked_pids.lock()
        {
            for pid in pids.drain(..) {
                #[cfg(unix)]
                unsafe {
                    libc::kill(-(pid as i32), libc::SIGKILL);
                }
            }
        }
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| SandboxError::execution("bwrap session lock poisoned"))?;
        guard.insert(
            session_id.to_string(),
            BwrapSession {
                policy: canonical_policy,
                workdir: workspace_root,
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
        let (policy, workdir, env, tracked_pids) = self.session(handle, |session| {
            let workdir = if spec.workdir.as_os_str().is_empty() {
                session.workdir.clone()
            } else if spec.workdir.is_absolute() {
                canonicalize_with_missing(&spec.workdir)
            } else {
                canonicalize_with_missing(&session.workdir.join(&spec.workdir))
            };
            if !workdir.is_dir() {
                return Err(SandboxError::execution(format!(
                    "workdir {} does not exist",
                    workdir.display()
                )));
            }
            session
                .policy
                .check_read(&workdir)
                .map_err(|(kind, hint)| {
                    SandboxError::denied(kind, workdir.display().to_string(), hint)
                })?;
            let host_env: BTreeMap<String, String> = std::env::vars_os()
                .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
                .collect();
            let mut env = session.policy.env.filter_env(&host_env, &spec.env);
            if !env.contains_key("PATH") && !session.policy.env.is_denied("PATH") {
                env.insert(
                    "PATH".into(),
                    "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin".into(),
                );
            }
            Ok((
                session.policy.clone(),
                workdir,
                env,
                Arc::clone(&session.tracked_pids),
            ))
        })?;
        let timeout = effective_timeout(&policy.limits, spec.timeout);
        let (command, mount_guard) = if policy.mode == SandboxMode::DangerFullAccess {
            (
                SpawnedCommand {
                    program: "/bin/bash".into(),
                    args: vec!["-c".into(), spec.command],
                    workdir,
                    env,
                    timeout,
                    max_output_bytes: policy.limits.max_output_bytes,
                    max_cpu_seconds: policy.limits.max_cpu_seconds,
                    max_memory_bytes: policy.limits.max_memory_bytes,
                    max_pids: policy.limits.max_pids,
                },
                None,
            )
        } else {
            let bwrap = bwrap_path()
                .ok_or_else(|| SandboxError::Unavailable("bwrap binary not found".into()))?;
            let registry_root = default_registry_root();
            let plan = plan_bwrap(&policy, &registry_root)?;
            if plan.protects_registry_root {
                ensure_registry_root(&registry_root)?;
            }
            let guard = acquire_synthetic_targets(&plan.synthetic_targets, &registry_root)?;
            let mut full_args = plan.args;
            full_args.extend(["/bin/bash".to_string(), "-c".to_string(), spec.command]);
            (
                SpawnedCommand {
                    program: bwrap.to_string_lossy().into_owned(),
                    args: full_args,
                    workdir,
                    env,
                    timeout,
                    max_output_bytes: policy.limits.max_output_bytes,
                    max_cpu_seconds: policy.limits.max_cpu_seconds,
                    max_memory_bytes: policy.limits.max_memory_bytes,
                    max_pids: policy.limits.max_pids,
                },
                Some(guard),
            )
        };
        run_command(command, cancel, tracked_pids, mount_guard, on_output).await
    }

    fn set_denial_observer(&self, session_id: &str, observer: Arc<dyn DenialObserver>) {
        if let Ok(mut observers) = self.denial_observers.lock() {
            observers.insert(session_id.to_string(), observer);
        }
    }

    async fn destroy(&self, handle: &SandboxHandle) -> Result<(), SandboxError> {
        if let Ok(mut observers) = self.denial_observers.lock() {
            observers.remove(&handle.session_id);
        }
        let session = {
            let mut guard = self
                .sessions
                .lock()
                .map_err(|_| SandboxError::execution("bwrap session lock poisoned"))?;
            guard.remove(&handle.session_id)
        };
        if let Some(session) = session
            && let Ok(mut pids) = session.tracked_pids.lock()
        {
            for pid in pids.drain(..) {
                #[cfg(unix)]
                unsafe {
                    libc::kill(-(pid as i32), libc::SIGKILL);
                }
            }
        }
        Ok(())
    }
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

/// Build the `bwrap` argument list for `policy`.
///
/// Convenience wrapper over [`plan_bwrap`] using [`default_registry_root`].
/// Prefer [`plan_bwrap`] when you need synthetic target metadata or error
/// handling.
pub fn build_bwrap_args(policy: &SandboxPolicy) -> Vec<String> {
    plan_bwrap(policy, &default_registry_root())
        .expect("invalid bwrap policy; use plan_bwrap to handle errors")
        .args
}

/// Plan `bwrap` mount arguments and any synthetic placeholder targets needed
/// under `WorkspaceWrite` mounts without mutating the host filesystem.
pub fn plan_bwrap(policy: &SandboxPolicy, registry_root: &Path) -> Result<BwrapPlan, SandboxError> {
    let mut args: Vec<String> = vec![
        "--unshare-pid".into(),
        "--unshare-ipc".into(),
        "--unshare-uts".into(),
        "--unshare-user".into(),
        "--die-with-parent".into(),
        "--new-session".into(),
        "--proc".into(),
        "/proc".into(),
        "--dev".into(),
        "/dev".into(),
    ];
    if policy.mode == SandboxMode::DangerFullAccess {
        args.push("--bind".into());
        args.push("/".into());
        args.push("/".into());
        return Ok(BwrapPlan {
            args,
            synthetic_targets: Vec::new(),
            protects_registry_root: false,
        });
    }
    if !policy.network.allows_all() {
        args.push("--unshare-net".into());
    }
    let mut mounted_roots: Vec<PathBuf> = vec![policy.workspace_root.clone()];
    for dir in ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc"] {
        if Path::new(dir).exists() {
            args.push("--ro-bind".into());
            args.push(dir.into());
            args.push(dir.into());
            mounted_roots.push(PathBuf::from(dir));
        }
    }
    let workspace = policy.workspace_root.to_string_lossy().into_owned();
    if policy.mode == SandboxMode::WorkspaceWrite {
        args.push("--bind".into());
    } else {
        args.push("--ro-bind".into());
    }
    args.push(workspace.clone());
    args.push(workspace.clone());

    for path in &policy.extra_read_paths {
        if path.exists() {
            args.push("--ro-bind".into());
            args.push(path.to_string_lossy().into_owned());
            args.push(path.to_string_lossy().into_owned());
            mounted_roots.push(path.clone());
        }
    }
    for path in &policy.extra_write_paths {
        if path.exists() {
            args.push(if policy.mode == SandboxMode::WorkspaceWrite {
                "--bind".into()
            } else {
                "--ro-bind".into()
            });
            args.push(path.to_string_lossy().into_owned());
            args.push(path.to_string_lossy().into_owned());
            mounted_roots.push(path.clone());
        }
    }

    let mut read_masked: Vec<PathBuf> = Vec::new();
    let mut protects_registry_root = false;
    if policy.mode == SandboxMode::WorkspaceWrite
        && (prefix_contains(&policy.workspace_root, registry_root)
            || policy
                .extra_write_paths
                .iter()
                .any(|root| prefix_contains(root, registry_root)))
    {
        protects_registry_root = true;
        let reg_str = registry_root.to_string_lossy().into_owned();
        args.push("--perms".into());
        args.push("555".into());
        args.push("--tmpfs".into());
        args.push(reg_str.clone());
        args.push("--remount-ro".into());
        args.push(reg_str);
        read_masked.push(registry_root.to_path_buf());
    }

    let mounted = |path: &Path| mounted_roots.iter().any(|root| prefix_contains(root, path));

    // Mask denied read paths with a read-only empty tmpfs (directories) or
    // /dev/null (files).
    for entry in &policy.deny_read_paths {
        let raw = entry.to_string_lossy();
        if raw.ends_with('*') {
            for path in wildcard_matching_entries(entry) {
                if mounted(&path) {
                    push_read_mask(&mut args, &path);
                    read_masked.push(path);
                }
            }
            continue;
        }
        if mounted(entry) && entry.exists() {
            push_read_mask(&mut args, entry);
            read_masked.push(entry.clone());
        }
    }
    let already_read_masked = |path: &Path| {
        read_masked
            .iter()
            .any(|masked| prefix_contains(masked, path) || prefix_contains(path, masked))
    };

    // Deny writes by read-only bind mounts or synthetic immutable placeholders
    // on top of writable mounts.
    let mut write_masked: Vec<PathBuf> = Vec::new();
    let mut synthetic_targets: Vec<SyntheticMountTarget> = Vec::new();
    let mut synthetic_paths: BTreeSet<PathBuf> = BTreeSet::new();
    let mut synthetic_dirs: Vec<PathBuf> = Vec::new();
    let under_readonly_mask = |path: &Path, write_masked: &[PathBuf]| {
        read_masked
            .iter()
            .any(|masked| prefix_contains(masked, path))
            || write_masked
                .iter()
                .any(|masked| prefix_contains(masked, path))
    };
    let writable_root_for = |path: &Path| -> Option<PathBuf> {
        if policy.mode != SandboxMode::WorkspaceWrite {
            return None;
        }
        if prefix_contains(&policy.workspace_root, path) {
            return Some(policy.workspace_root.clone());
        }
        policy
            .extra_write_paths
            .iter()
            .find(|root| prefix_contains(root, path))
            .cloned()
    };
    for entry in &policy.deny_write_paths {
        let raw = entry.to_string_lossy();
        if raw.ends_with('*') {
            for path in wildcard_matching_entries(entry) {
                if mounted(&path) && path.exists() && !already_read_masked(&path) {
                    if std::fs::symlink_metadata(&path)
                        .is_ok_and(|meta| meta.file_type().is_symlink())
                    {
                        args.push("--ro-bind".into());
                        args.push("/dev/null".into());
                        args.push(path.to_string_lossy().into_owned());
                    } else {
                        args.push("--ro-bind".into());
                        args.push(path.to_string_lossy().into_owned());
                        args.push(path.to_string_lossy().into_owned());
                    }
                    write_masked.push(path);
                }
            }
            continue;
        }
        if !mounted(entry) || already_read_masked(entry) {
            continue;
        }
        if let Some(root) = writable_root_for(entry)
            && let Some((missing, is_intermediate)) = first_missing_component(&root, entry)?
        {
            if under_readonly_mask(&missing, &write_masked)
                || already_read_masked(&missing)
                || synthetic_paths.contains(&missing)
                || synthetic_dirs
                    .iter()
                    .any(|dir| prefix_contains(dir, &missing))
            {
                continue;
            }
            let kind = classify_synthetic_target(&missing, is_intermediate);
            let dest = missing.to_string_lossy().into_owned();
            match kind {
                SyntheticMountTargetKind::EmptyDirectory => {
                    args.push("--perms".into());
                    args.push("555".into());
                    args.push("--tmpfs".into());
                    args.push(dest.clone());
                    args.push("--remount-ro".into());
                    args.push(dest);
                    synthetic_dirs.push(missing.clone());
                }
                SyntheticMountTargetKind::EmptyFile => {
                    args.push("--ro-bind".into());
                    args.push("/dev/null".into());
                    args.push(dest);
                }
            }
            synthetic_paths.insert(missing.clone());
            synthetic_targets.push(SyntheticMountTarget {
                path: missing,
                kind,
                preserves_pre_existing: None,
            });
            continue;
        }
        if std::fs::symlink_metadata(entry).is_ok_and(|meta| meta.file_type().is_symlink()) {
            // Never use a workspace symlink as a bind source: bwrap would
            // follow it and expose the target read-only inside the sandbox.
            args.push("--ro-bind".into());
            args.push("/dev/null".into());
            args.push(raw.into_owned());
            write_masked.push(entry.clone());
        } else if entry.exists() {
            args.push("--ro-bind".into());
            args.push(raw.clone().into_owned());
            args.push(raw.into_owned());
            write_masked.push(entry.clone());
        }
    }
    // Protect nested repository/workflow directories too when the root entry
    // is on the deny-write list (matching the default policy).
    if policy.mode == SandboxMode::WorkspaceWrite {
        for protected in [".git", ".loom"] {
            let root_entry = policy.workspace_root.join(protected);
            if !policy.is_write_denied(&root_entry) {
                continue;
            }
            for path in nested_protected_dirs(&policy.workspace_root, protected) {
                if read_masked
                    .iter()
                    .any(|masked| prefix_contains(masked, &path))
                    || already_read_masked(&path)
                {
                    continue;
                }
                if std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_symlink())
                {
                    args.push("--ro-bind".into());
                    args.push("/dev/null".into());
                    args.push(path.to_string_lossy().into_owned());
                } else if path.exists() {
                    args.push("--ro-bind".into());
                    args.push(path.to_string_lossy().into_owned());
                    args.push(path.to_string_lossy().into_owned());
                }
            }
        }
    }
    Ok(BwrapPlan {
        args,
        synthetic_targets,
        protects_registry_root,
    })
}

/// Walk components of `target` beneath a writable mount `root`.
/// Fails closed if any strict ancestor is a symlink, and returns the first
/// missing component along with whether it is an intermediate ancestor.
fn first_missing_component(
    root: &Path,
    target: &Path,
) -> Result<Option<(PathBuf, bool)>, SandboxError> {
    let Ok(rel) = target.strip_prefix(root) else {
        return Ok(None);
    };
    let parts: Vec<_> = rel.components().collect();
    if parts.is_empty() {
        return Ok(None);
    }
    let mut cur = root.to_path_buf();
    for (idx, part) in parts.iter().enumerate() {
        let is_last = idx + 1 == parts.len();
        cur.push(part.as_os_str());
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && !is_last {
                    return Err(SandboxError::denied(
                        DenyKind::Write,
                        cur.display().to_string(),
                        "writable ancestor traverses a symlink",
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Some((cur, !is_last)));
            }
            Err(err) => {
                return Err(SandboxError::execution(format!(
                    "inspect {} for bwrap plan: {err}",
                    cur.display()
                )));
            }
        }
    }
    Ok(None)
}

fn classify_synthetic_target(path: &Path, is_intermediate: bool) -> SyntheticMountTargetKind {
    if is_intermediate {
        return SyntheticMountTargetKind::EmptyDirectory;
    }
    if matches!(
        path.file_name().and_then(|n| n.to_str()),
        Some(".git" | ".loom")
    ) {
        return SyntheticMountTargetKind::EmptyDirectory;
    }
    SyntheticMountTargetKind::EmptyFile
}

fn nested_protected_dirs(root: &Path, name: &str) -> Vec<PathBuf> {
    fn walk(dir: &Path, name: &str, depth: usize, out: &mut Vec<PathBuf>) {
        if depth > 64 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let entry_name = entry.file_name();
            let entry_name = entry_name.to_string_lossy();
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if entry_name == name {
                if depth > 0 {
                    out.push(path);
                }
                continue;
            }
            if file_type.is_dir() && !file_type.is_symlink() {
                walk(&path, name, depth + 1, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, name, 0, &mut out);
    out.sort();
    out
}

fn push_read_mask(args: &mut Vec<String>, path: &Path) {
    let is_dir = std::fs::symlink_metadata(path)
        .map(|meta| meta.is_dir())
        .unwrap_or(false);
    if is_dir {
        let dest = path.to_string_lossy().into_owned();
        args.push("--tmpfs".into());
        args.push(dest.clone());
        args.push("--remount-ro".into());
        args.push(dest);
    } else {
        args.push("--ro-bind".into());
        args.push("/dev/null".into());
        args.push(path.to_string_lossy().into_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn masks_sensitive_files_and_directories_without_following_mounts() {
        let ws = tempfile::tempdir().unwrap();
        let file = ws.path().join("secret.txt");
        fs::write(&file, b"secret").unwrap();

        let policy = SandboxPolicy::workspace_default(ws.path()).with_deny_read_path(file.clone());
        let args = build_bwrap_args(&policy);
        let joined = args.join(" ");
        assert!(
            joined.contains(&format!("--ro-bind /dev/null {}", file.display())),
            "{joined}"
        );
        assert!(
            !joined.contains(&format!("--tmpfs {}", file.display())),
            "a file must not be masked with tmpfs: {joined}"
        );

        let dir = ws.path().join("real-dir");
        fs::create_dir(&dir).unwrap();
        let policy = SandboxPolicy::workspace_default(ws.path()).with_deny_read_path(dir.clone());
        let args = build_bwrap_args(&policy);
        assert!(
            args.join(" ")
                .contains(&format!("--tmpfs {0} --remount-ro {0}", dir.display())),
            "{args:?}"
        );
    }

    #[test]
    fn masks_git_loom_and_env_writes() {
        let ws = tempfile::tempdir().unwrap();
        fs::create_dir_all(ws.path().join(".git/hooks")).unwrap();
        fs::write(ws.path().join(".env.local"), b"TOKEN=x").unwrap();
        fs::create_dir_all(ws.path().join("sub")).unwrap();
        fs::write(ws.path().join("sub/.env.prod"), b"TOKEN=y").unwrap();

        let policy = SandboxPolicy::workspace_default(ws.path());
        let args = build_bwrap_args(&policy);
        let joined = args.join(" ");
        assert!(
            joined.contains(&format!(
                "--ro-bind {} {}",
                ws.path().join(".git").display(),
                ws.path().join(".git").display()
            )),
            "{joined}"
        );
        assert!(
            joined.contains(&format!(
                "--perms 555 --tmpfs {0} --remount-ro {0}",
                ws.path().join(".loom").display()
            )),
            "missing .loom must be planned as read-only EmptyDirectory: {joined}"
        );
        assert!(
            joined.contains(&format!(
                "--ro-bind {} {}",
                ws.path().join(".env.local").display(),
                ws.path().join(".env.local").display()
            )),
            "{joined}"
        );
        assert!(
            joined.contains(&format!(
                "--ro-bind {} {}",
                ws.path().join("sub/.env.prod").display(),
                ws.path().join("sub/.env.prod").display()
            )),
            "nested .env must be masked: {joined}"
        );
    }

    #[test]
    fn deny_and_allowlist_network_always_unshare_net() {
        let ws = tempfile::tempdir().unwrap();
        for network in [
            NetworkPolicy::Deny,
            NetworkPolicy::Allowlist {
                domains: vec!["example.com".into()],
                dynamic_approval: false,
            },
        ] {
            let policy = SandboxPolicy::workspace_default(ws.path()).with_network(network);
            let args = build_bwrap_args(&policy);
            assert!(args.iter().any(|a| a == "--unshare-net"), "{args:?}");
        }
        let policy = SandboxPolicy::workspace_default(ws.path()).with_network(NetworkPolicy::Allow);
        let args = build_bwrap_args(&policy);
        assert!(!args.iter().any(|a| a == "--unshare-net"), "{args:?}");
    }

    #[test]
    fn read_masked_paths_are_not_rebound_by_write_denies() {
        let ws = tempfile::tempdir().unwrap();
        let secret_dir = ws.path().join(".ssh");
        fs::create_dir_all(&secret_dir).unwrap();
        let policy = SandboxPolicy::workspace_default(ws.path())
            .with_deny_read_path(secret_dir.clone())
            .with_deny_write_path(secret_dir.clone());
        let args = build_bwrap_args(&policy);
        let joined = args.join(" ");
        assert!(
            joined.contains(&format!(
                "--tmpfs {0} --remount-ro {0}",
                secret_dir.display()
            )),
            "{joined}"
        );
        assert!(
            !joined.contains(&format!(
                "--ro-bind {} {}",
                secret_dir.display(),
                secret_dir.display()
            )),
            "{joined}"
        );
    }

    #[test]
    fn wildcard_deny_write_symlink_is_masked_instead_of_bound() {
        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret"), b"x").unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret"), ws.path().join(".env.local"))
            .unwrap();
        let policy = SandboxPolicy::workspace_default(ws.path());
        let args = build_bwrap_args(&policy);
        let joined = args.join(" ");
        let env_path = ws.path().join(".env.local");
        assert!(
            joined.contains(&format!("--ro-bind /dev/null {}", env_path.display())),
            "{joined}"
        );
        assert!(
            !joined.contains(&format!(
                "--ro-bind {} {}",
                env_path.display(),
                env_path.display()
            )),
            "{joined}"
        );
    }

    #[test]
    fn deny_write_symlink_is_masked_instead_of_bound() {
        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir_all(outside.path().join("secret")).unwrap();
        std::os::unix::fs::symlink(outside.path(), ws.path().join(".git")).unwrap();
        let policy = SandboxPolicy::workspace_default(ws.path());
        let args = build_bwrap_args(&policy);
        let joined = args.join(" ");
        let git = ws.path().join(".git");
        assert!(
            joined.contains(&format!("--ro-bind /dev/null {}", git.display())),
            "symlinked deny path must be masked, not bind-mounted: {joined}"
        );
        assert!(
            !joined.contains(&format!("--ro-bind {} {}", git.display(), git.display())),
            "{joined}"
        );
    }

    #[test]
    fn nests_git_and_loom_directories_read_only() {
        let ws = tempfile::tempdir().unwrap();
        fs::create_dir_all(ws.path().join("sub/.git")).unwrap();
        fs::create_dir_all(ws.path().join("other/.loom")).unwrap();
        let policy = SandboxPolicy::workspace_default(ws.path());
        let args = build_bwrap_args(&policy);
        let joined = args.join(" ");
        for path in [ws.path().join("sub/.git"), ws.path().join("other/.loom")] {
            assert!(
                joined.contains(&format!("--ro-bind {0} {0}", path.display())),
                "nested protected dir must be read-only: {joined}"
            );
        }
    }

    #[test]
    fn read_only_workspace_omits_missing_write_masks() {
        let ws = tempfile::tempdir().unwrap();
        fs::write(ws.path().join("file.txt"), b"x").unwrap();
        let policy = SandboxPolicy::read_only(ws.path());
        let args = build_bwrap_args(&policy);
        let joined = args.join(" ");
        for name in [".git", ".loom"] {
            assert!(
                !joined.contains(&format!(
                    "--ro-bind /dev/null {}",
                    ws.path().join(name).display()
                )),
                "read-only workspace must not try to create missing masks: {joined}"
            );
        }
    }

    #[test]
    fn danger_mode_binds_host_root() {
        let policy = SandboxPolicy::danger_full_access("/tmp/ws");
        let args = build_bwrap_args(&policy);
        let joined = args.join(" ");
        assert!(joined.contains("--bind / /"), "{joined}");
    }

    #[test]
    fn plan_bwrap_classifies_missing_targets_and_intermediate_ancestors() {
        let ws = tempfile::tempdir().unwrap();
        let reg = tempfile::tempdir().unwrap();
        let nested_missing = ws.path().join("missing-parent/child/secret.key");
        let generic_leaf = ws.path().join("token.txt");
        let policy = SandboxPolicy::workspace_default(ws.path())
            .with_deny_write_path(nested_missing)
            .with_deny_write_path(generic_leaf.clone());
        let plan = plan_bwrap(&policy, reg.path()).unwrap();
        let joined = plan.args.join(" ");

        for dir in [
            ws.path().join(".git"),
            ws.path().join(".loom"),
            ws.path().join("missing-parent"),
        ] {
            assert!(
                plan.synthetic_targets.iter().any(|t| {
                    t.path == dir && t.kind == SyntheticMountTargetKind::EmptyDirectory
                }),
                "expected EmptyDirectory for {}: {:?}",
                dir.display(),
                plan.synthetic_targets
            );
            assert!(
                joined.contains(&format!(
                    "--perms 555 --tmpfs {0} --remount-ro {0}",
                    dir.display()
                )),
                "{joined}"
            );
        }
        assert!(
            plan.synthetic_targets
                .iter()
                .any(|t| t.path == generic_leaf && t.kind == SyntheticMountTargetKind::EmptyFile),
            "expected EmptyFile for {}: {:?}",
            generic_leaf.display(),
            plan.synthetic_targets
        );
        assert!(
            joined.contains(&format!("--ro-bind /dev/null {}", generic_leaf.display())),
            "{joined}"
        );
        assert!(
            !plan
                .synthetic_targets
                .iter()
                .any(|t| t.path.ends_with("secret.key")),
            "must stop at first missing ancestor: {:?}",
            plan.synthetic_targets
        );
        assert!(!plan.protects_registry_root);
    }

    #[test]
    fn plan_bwrap_read_only_emits_no_synthetic_targets() {
        let ws = tempfile::tempdir().unwrap();
        let reg = tempfile::tempdir().unwrap();
        let policy = SandboxPolicy::read_only(ws.path())
            .with_deny_write_path(ws.path().join("missing/dir/file"));
        let plan = plan_bwrap(&policy, reg.path()).unwrap();
        assert!(
            plan.synthetic_targets.is_empty(),
            "{:?}",
            plan.synthetic_targets
        );
        assert!(!plan.protects_registry_root);
    }

    #[test]
    fn plan_bwrap_rejects_symlinked_writable_ancestor() {
        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let reg = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), ws.path().join("linked")).unwrap();
        let policy = SandboxPolicy::workspace_default(ws.path())
            .with_deny_write_path(ws.path().join("linked/secret.txt"));
        let err = plan_bwrap(&policy, reg.path()).unwrap_err();
        assert!(
            err.to_string().contains("[sandbox-denied:write]"),
            "symlinked writable ancestor must fail closed: {err}"
        );
    }

    #[test]
    fn plan_bwrap_protects_registry_root_inside_writable_mount() {
        let ws = tempfile::tempdir().unwrap();
        let reg = ws.path().join("registry");
        let policy = SandboxPolicy::workspace_default(ws.path());
        let plan = plan_bwrap(&policy, &reg).unwrap();
        assert!(plan.protects_registry_root);
        let joined = plan.args.join(" ");
        assert!(
            joined.contains(&format!(
                "--perms 555 --tmpfs {0} --remount-ro {0}",
                reg.display()
            )),
            "registry root under writable mount must be masked read-only: {joined}"
        );
    }
}
