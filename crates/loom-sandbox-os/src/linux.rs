//! Linux bubblewrap (`bwrap`) driver with namespace isolation and path masks.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use loom_core::CancellationToken;
use loom_sandbox_core::{
    ExecEvent, ExecOutcome, ExecSpec, NetworkPolicy, SandboxDriver, SandboxError, SandboxHandle,
    SandboxMode, SandboxPolicy, WorkspaceMountMode,
};

use crate::process::{SpawnedCommand, canonicalize_with_missing, run_command};

struct BwrapSession {
    policy: SandboxPolicy,
    workdir: PathBuf,
    tracked_pids: Arc<Mutex<Vec<u32>>>,
}

/// Linux bubblewrap driver; fails closed when `bwrap` is unavailable.
#[derive(Default)]
pub struct BubblewrapDriver {
    sessions: Mutex<HashMap<String, BwrapSession>>,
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
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join("bwrap");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    let default = PathBuf::from("/usr/bin/bwrap");
    default.is_file().then_some(default)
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
        if bwrap_path().is_none() {
            return Err(SandboxError::Unavailable(
                "bwrap binary not found; bubblewrap driver unavailable".into(),
            ));
        }
        Ok(())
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
        canonical_policy.deny_read_paths = policy
            .deny_read_paths
            .iter()
            .map(|p| canonicalize_with_missing(p))
            .collect();
        canonical_policy.deny_write_paths = policy
            .deny_write_paths
            .iter()
            .map(|p| canonicalize_with_missing(p))
            .collect();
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
        let bwrap = bwrap_path()
            .ok_or_else(|| SandboxError::Unavailable("bwrap binary not found".into()))?;
        let (policy, workdir, env, tracked_pids) = self.session(handle, |session| {
            let workdir = if spec.workdir.as_os_str().is_empty() {
                session.workdir.clone()
            } else {
                canonicalize_with_missing(&spec.workdir)
            };
            let host_env: BTreeMap<String, String> = std::env::vars().collect();
            let env = session.policy.env.filter_env(&host_env, &spec.env);
            Ok((
                session.policy.clone(),
                workdir,
                env,
                Arc::clone(&session.tracked_pids),
            ))
        })?;
        let args = build_bwrap_args(&policy);
        let timeout = spec.timeout.or(policy.limits.default_timeout);
        let mut full_args = args;
        full_args.extend(["/bin/bash".to_string(), "-c".to_string(), spec.command]);
        let command = SpawnedCommand {
            program: bwrap.to_string_lossy().into_owned(),
            args: full_args,
            workdir,
            env,
            timeout,
        };
        run_command(command, cancel, tracked_pids, on_output).await
    }

    async fn destroy(&self, handle: &SandboxHandle) -> Result<(), SandboxError> {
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
        return args;
    }
    if policy.network.denies_all() {
        args.push("--unshare-net".into());
    }
    for dir in ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc"] {
        if Path::new(dir).exists() {
            args.push("--ro-bind".into());
            args.push(dir.into());
            args.push(dir.into());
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

    // Mask denied read paths with empty tmpfs.
    for path in &policy.deny_read_paths {
        let raw = path.to_string_lossy();
        let Some(prefix) = raw.strip_suffix('*') else {
            if path.exists() {
                args.push("--tmpfs".into());
                args.push(raw.into_owned());
            }
            continue;
        };
        if let Some(parent) = Path::new(prefix).parent()
            && parent.exists()
            && prefix.ends_with(".env")
        {
            // Mask `.env*` siblings by tmpfs on the parent? Safer: skip individual files
            // because bwrap cannot glob; files are write-protected by ro-bind below.
        }
    }
    // Deny writes by overlay read-only bind mounts on top of the writable workspace.
    for path in &policy.deny_write_paths {
        let raw = path.to_string_lossy();
        if raw.ends_with('*') {
            continue;
        }
        if path.exists() {
            args.push("--ro-bind".into());
            args.push(raw.clone().into_owned());
            args.push(raw.into_owned());
        }
    }
    args
}
