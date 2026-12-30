//! Linux bubblewrap (`bwrap`) driver with namespace isolation and path masks.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use loom_core::CancellationToken;
use loom_sandbox_core::{
    DenialObserver, ExecEvent, ExecOutcome, ExecSpec, NetworkPolicy, SandboxDriver, SandboxError,
    SandboxHandle, SandboxMode, SandboxPolicy, WorkspaceMountMode, effective_timeout,
    prefix_contains, wildcard_matching_entries,
};

use crate::process::{
    SpawnedCommand, canonicalize_preserving_final, canonicalize_with_missing, run_command,
};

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
        let command = if policy.mode == SandboxMode::DangerFullAccess {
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
            }
        } else {
            let bwrap = bwrap_path()
                .ok_or_else(|| SandboxError::Unavailable("bwrap binary not found".into()))?;
            let mut full_args = build_bwrap_args(&policy);
            full_args.extend(["/bin/bash".to_string(), "-c".to_string(), spec.command]);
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
            }
        };
        run_command(command, cancel, tracked_pids, on_output).await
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
pub fn build_bwrap_args(policy: &SandboxPolicy) -> Vec<String> {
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
        return args;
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

    let mounted = |path: &Path| mounted_roots.iter().any(|root| prefix_contains(root, path));

    // Mask denied read paths with an empty tmpfs (directories) or /dev/null (files).
    let mut read_masked: Vec<PathBuf> = Vec::new();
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

    // Deny writes by read-only bind mounts on top of the writable workspace.
    let mut write_masked: Vec<PathBuf> = Vec::new();
    let under_readonly_mask = |path: &Path, write_masked: &[PathBuf]| {
        read_masked
            .iter()
            .any(|masked| prefix_contains(masked, path))
            || write_masked
                .iter()
                .any(|masked| prefix_contains(masked, path))
    };
    let mount_is_writable = |path: &Path| {
        policy.mode == SandboxMode::WorkspaceWrite
            && (prefix_contains(&policy.workspace_root, path)
                || policy
                    .extra_write_paths
                    .iter()
                    .any(|root| prefix_contains(root, path)))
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
        } else if !under_readonly_mask(entry, &write_masked)
            && entry
                .parent()
                .is_some_and(|parent| mounted(parent) && parent.exists())
        {
            if mount_is_writable(entry) {
                // Bind /dev/null at the missing path so the sandboxed process cannot
                // create it (for example `.git`, `.loom`).
                args.push("--ro-bind".into());
                args.push("/dev/null".into());
                args.push(raw.into_owned());
                write_masked.push(entry.clone());
            } else {
                // Read-only (or read-only extra) mounts cannot create the path,
                // and bwrap cannot install a mask mount point under a read-only
                // bind, so there is nothing to add here.
            }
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
    args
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
        args.push("--tmpfs".into());
        args.push(path.to_string_lossy().into_owned());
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
                .contains(&format!("--tmpfs {}", dir.display())),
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
                "--ro-bind /dev/null {}",
                ws.path().join(".loom").display()
            )),
            "missing .loom must be non-creatable: {joined}"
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
            joined.contains(&format!("--tmpfs {}", secret_dir.display())),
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
}
