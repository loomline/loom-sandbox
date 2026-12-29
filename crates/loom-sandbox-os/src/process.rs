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

pub(crate) struct SpawnedCommand {
    pub program: String,
    pub args: Vec<String>,
    pub workdir: PathBuf,
    pub env: std::collections::BTreeMap<String, String>,
    pub timeout: Option<Duration>,
}

pub(crate) async fn run_command(
    spec: SpawnedCommand,
    cancel: CancellationToken,
    tracked_pids: Arc<Mutex<Vec<u32>>>,
    on_output: &mut (dyn FnMut(ExecEvent) + Send),
) -> Result<ExecOutcome, SandboxError> {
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

    let mut child = cmd.spawn().map_err(|err| {
        SandboxError::execution(format!("failed to spawn {}: {err}", spec.program))
    })?;
    let pid = child.id();
    if let Some(pid) = pid
        && let Ok(mut pids) = tracked_pids.lock()
    {
        pids.push(pid);
    }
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
                        let text = String::from_utf8_lossy(&bytes).into_owned();
                        if is_err {
                            stderr_text.push_str(&text);
                            on_output(ExecEvent::Stderr(text));
                        } else {
                            stdout_text.push_str(&text);
                            on_output(ExecEvent::Stdout(text));
                        }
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
                    let text = String::from_utf8_lossy(&bytes).into_owned();
                    if is_err {
                        stderr_text.push_str(&text);
                        on_output(ExecEvent::Stderr(text));
                    } else {
                        stdout_text.push_str(&text);
                        on_output(ExecEvent::Stdout(text));
                    }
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
    if let Ok(mut pids) = tracked_pids.lock()
        && let Some(pid) = pid
    {
        pids.retain(|p| *p != pid);
    }
    if let Some(error) = wait_error {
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
    Ok(outcome)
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
