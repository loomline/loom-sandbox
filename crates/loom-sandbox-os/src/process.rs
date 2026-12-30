//! Shared child-process runner with process-group isolation, streaming output,
//! cancellation, timeout, and full process-group cleanup.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use loom_core::CancellationToken;
use loom_sandbox_core::{ExecEvent, ExecOutcome, SandboxError};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::mpsc;

use crate::mount_registry::MountCleanupGuard;

pub(crate) struct SpawnedCommand {
    pub program: String,
    pub args: Vec<String>,
    pub workdir: PathBuf,
    pub env: std::collections::BTreeMap<String, String>,
    pub timeout: Option<Duration>,
    pub max_output_bytes: Option<u64>,
    pub max_cpu_seconds: Option<u64>,
    pub max_memory_bytes: Option<u64>,
    pub max_pids: Option<u32>,
}

pub(crate) async fn run_command(
    spec: SpawnedCommand,
    cancel: CancellationToken,
    tracked_pids: Arc<Mutex<Vec<u32>>>,
    mount_guard: Option<MountCleanupGuard>,
    on_output: &mut (dyn FnMut(ExecEvent) + Send),
) -> Result<ExecOutcome, SandboxError> {
    // Declare mount cleanup before KillGuard/TrackerGuard so Rust drops
    // kill_group BEFORE releasing synthetic mount targets even on cancel/drop.
    let _mount_guard = mount_guard;
    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args);
    cmd.current_dir(&spec.workdir);
    cmd.env_clear();
    for (key, value) in &spec.env {
        cmd.env(key, value);
    }
    cmd.stdin(std::process::Stdio::null());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    cmd.kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    #[cfg(unix)]
    {
        let max_cpu_seconds = spec.max_cpu_seconds;
        let max_memory = spec.max_memory_bytes;
        let max_pids = spec.max_pids;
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
                            rlim_cur: bytes,
                            rlim_max: bytes,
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

    let mut child = cmd.spawn().map_err(|err| {
        SandboxError::execution(format!("failed to spawn {}: {err}", spec.program))
    })?;
    let pid = child.id();
    struct KillGuard {
        pid: Option<u32>,
        armed: bool,
    }
    impl Drop for KillGuard {
        fn drop(&mut self) {
            if self.armed {
                kill_group(self.pid);
            }
        }
    }
    struct TrackerGuard {
        tracked: Arc<Mutex<Vec<u32>>>,
        pid: Option<u32>,
    }
    impl TrackerGuard {
        fn new(tracked: Arc<Mutex<Vec<u32>>>, pid: Option<u32>) -> Self {
            if let Some(pid) = pid
                && let Ok(mut pids) = tracked.lock()
            {
                pids.push(pid);
            }
            Self { tracked, pid }
        }
    }
    impl Drop for TrackerGuard {
        fn drop(&mut self) {
            if let Some(pid) = self.pid
                && let Ok(mut pids) = self.tracked.lock()
            {
                pids.retain(|p| *p != pid);
            }
        }
    }
    let mut kill_guard = KillGuard { pid, armed: true };
    let _tracked = TrackerGuard::new(Arc::clone(&tracked_pids), pid);
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| SandboxError::execution("missing child stdout pipe"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| SandboxError::execution("missing child stderr pipe"))?;

    let (tx, mut rx) = mpsc::channel::<(bool, Vec<u8>)>(64);
    let tx_out = tx.clone();
    let out_task = tokio::spawn(async move {
        pump(stdout, false, tx_out).await;
    });
    let err_task = tokio::spawn(async move {
        pump(stderr, true, tx).await;
    });
    let wait_task = tokio::spawn(async move { child.wait().await });

    let mut stdout_text = String::new();
    let mut stderr_text = String::new();
    let mut outcome = ExecOutcome::default();
    let mut wait_handle = wait_task;
    let mut wait_finished = false;
    let mut exit_status: Option<std::process::ExitStatus> = None;
    let mut wait_error: Option<String> = None;
    let deadline = spec
        .timeout
        .map(|timeout| tokio::time::Instant::now() + timeout);
    let mut cancel_signalled = false;
    let mut timed_out = false;
    let mut rx_closed = false;
    let output_limit = spec.max_output_bytes.map(|limit| limit as usize);
    let mut emitted_bytes = 0usize;

    loop {
        let deadline_future = async {
            match deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled(), if !cancel_signalled => {
                cancel_signalled = true;
                outcome.cancelled = true;
                kill_group(pid);
            }
            _ = deadline_future, if !timed_out && !cancel_signalled => {
                timed_out = true;
                outcome.timed_out = true;
                kill_group(pid);
            }
            msg = rx.recv(), if !rx_closed => {
                match msg {
                    Some((is_err, bytes)) => {
                        deliver_output(
                            &mut stdout_text,
                            &mut stderr_text,
                            &mut emitted_bytes,
                            output_limit,
                            is_err,
                            &bytes,
                            on_output,
                        );
                    }
                    None => rx_closed = true,
                }
            }
            res = &mut wait_handle, if !wait_finished => {
                wait_finished = true;
                match res {
                    Ok(Ok(status)) => exit_status = Some(status),
                    Ok(Err(err)) => wait_error = Some(err.to_string()),
                    Err(err) => wait_error = Some(err.to_string()),
                }
                // Drain remaining output chunks after process exit.
                let drain_deadline = tokio::time::Instant::now() + Duration::from_millis(200);
                while let Ok(Some((is_err, bytes))) =
                    tokio::time::timeout_at(drain_deadline, rx.recv()).await
                {
                    deliver_output(
                        &mut stdout_text,
                        &mut stderr_text,
                        &mut emitted_bytes,
                        output_limit,
                        is_err,
                        &bytes,
                        on_output,
                    );
                }
                break;
            }
        }
        if wait_finished {
            break;
        }
    }

    out_task.abort();
    err_task.abort();
    if wait_finished {
        // Ensure the reader tasks are not leaked even if drain timed out.
        // (They own the pipes and terminate when the group is gone.)
        kill_group(pid);
    }
    if let Some(guard) = &_mount_guard {
        guard.cleanup_now();
    }
    if let Some(error) = wait_error {
        kill_guard.armed = false;
        return Err(SandboxError::execution(format!(
            "wait for {}: {error}",
            spec.program
        )));
    }
    if let Some(status) = exit_status {
        outcome.exit_code = status.code();
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            outcome.signal = status.signal();
        }
    }
    outcome.stdout = stdout_text;
    outcome.stderr = stderr_text;
    kill_guard.armed = false;
    Ok(outcome)
}

fn deliver_output(
    stdout: &mut String,
    stderr: &mut String,
    emitted: &mut usize,
    limit: Option<usize>,
    is_err: bool,
    bytes: &[u8],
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
        stderr.push_str(&text);
        on_output(ExecEvent::Stderr(text));
    } else {
        stdout.push_str(&text);
        on_output(ExecEvent::Stdout(text));
    }
}

async fn pump<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    is_err: bool,
    tx: mpsc::Sender<(bool, Vec<u8>)>,
) {
    let mut buf = vec![0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if tx.send((is_err, buf[..n].to_vec())).await.is_err() {
                    break;
                }
            }
        }
    }
}

#[cfg(unix)]
fn kill_group(pid: Option<u32>) {
    if let Some(pid) = pid {
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
    }
}

#[cfg(not(unix))]
fn kill_group(_pid: Option<u32>) {}

pub(crate) fn canonicalize_with_missing(path: &std::path::Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let wildcard = raw.ends_with('*');
    let base: PathBuf = if wildcard {
        PathBuf::from(&raw[..raw.len() - 1])
    } else {
        path.to_path_buf()
    };
    let abs = if base.is_absolute() {
        base
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(&base))
            .unwrap_or(base)
    };
    let mut current = abs.clone();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut resolved = loop {
        if let Ok(canon) = std::fs::canonicalize(&current) {
            let mut resolved = canon;
            for part in suffix.into_iter().rev() {
                resolved.push(part);
            }
            break resolved;
        }
        match current.file_name().map(|n| n.to_os_string()) {
            Some(name) => {
                let Some(parent) = current.parent().map(std::path::Path::to_path_buf) else {
                    break current;
                };
                if parent == current {
                    break current;
                }
                suffix.push(name);
                current = parent;
            }
            None => break current,
        }
    };
    if wildcard {
        let mut raw = resolved.to_string_lossy().into_owned();
        raw.push('*');
        resolved = PathBuf::from(raw);
    }
    loom_sandbox_core::normalize_lexical(&resolved)
}

/// Canonicalize the parent of `path` while preserving its final component
/// (including symlinks and a trailing `*` wildcard).
pub(crate) fn canonicalize_preserving_final(path: &std::path::Path) -> PathBuf {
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
    loom_sandbox_core::normalize_lexical(&resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn max_output_bytes_caps_streamed_and_collected_output() {
        let spec = SpawnedCommand {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "printf 'abcdefghij'".into()],
            workdir: std::env::temp_dir(),
            env: std::collections::BTreeMap::new(),
            timeout: None,
            max_output_bytes: Some(4),
            max_cpu_seconds: None,
            max_memory_bytes: None,
            max_pids: None,
        };
        let mut streamed = String::new();
        let mut sink = |event: ExecEvent| match event {
            ExecEvent::Stdout(text) | ExecEvent::Stderr(text) => streamed.push_str(&text),
        };
        let outcome = run_command(
            spec,
            loom_core::CancellationToken::new(),
            Arc::new(Mutex::new(Vec::new())),
            None,
            &mut sink,
        )
        .await
        .unwrap();
        assert_eq!(outcome.stdout, "abcd");
        assert_eq!(streamed, "abcd");
    }
    #[tokio::test]
    async fn max_cpu_seconds_terminates_runaway_command() {
        let spec = SpawnedCommand {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "while :; do :; done".into()],
            workdir: std::env::temp_dir(),
            env: std::collections::BTreeMap::new(),
            timeout: Some(Duration::from_secs(5)),
            max_output_bytes: None,
            max_cpu_seconds: Some(1),
            max_memory_bytes: None,
            max_pids: None,
        };
        let mut sink = |_event: ExecEvent| {};
        let outcome = run_command(
            spec,
            loom_core::CancellationToken::new(),
            Arc::new(Mutex::new(Vec::new())),
            None,
            &mut sink,
        )
        .await
        .unwrap();
        assert!(
            !outcome.timed_out,
            "RLIMIT_CPU should terminate before wall-clock timeout: {outcome:?}"
        );
        assert!(
            outcome.exit_code != Some(0) || outcome.signal.is_some(),
            "runaway process must be killed by CPU limit: {outcome:?}"
        );
    }
}
