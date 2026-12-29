//! `loom_tasks::TaskBackend` adapter routing background shell tasks through
//! the sandboxed [`ShellBackend`].

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::future::BoxFuture;
use loom_core::{CancellationToken, ErrorKind, LoomError};
use loom_tasks::{
    RunningTask, TaskBackend, TaskCancelReason, TaskError, TaskExit, TaskOutcome, TaskOutputSink,
    TaskSpec,
};
use loom_tools::shell::{ShellBackend, ShellExecOutput, ShellExecRequest, ShellStream};
use serde::Deserialize;
use tokio::sync::Notify;

/// Structured payload consumed by [`SandboxTaskBackend`].
#[derive(Debug, Clone, Deserialize)]
pub struct SandboxTaskPayload {
    pub command: String,
    #[serde(default)]
    pub workdir: Option<PathBuf>,
    #[serde(default)]
    pub interactive: bool,
}

struct TaskState {
    outcome: Mutex<Option<TaskOutcome>>,
    notify: Notify,
}

impl TaskState {
    fn finish(&self, outcome: TaskOutcome) {
        let mut slot = self.outcome.lock().unwrap_or_else(|err| err.into_inner());
        if slot.is_none() {
            *slot = Some(outcome);
            self.notify.notify_waiters();
        }
    }

    fn outcome(&self) -> Option<TaskOutcome> {
        self.outcome
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }
}

struct SandboxRunningTask {
    state: Arc<TaskState>,
    cancel: CancellationToken,
}

impl RunningTask for SandboxRunningTask {
    fn wait(&self) -> BoxFuture<'static, Result<TaskOutcome, LoomError>> {
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            loop {
                let notified = state.notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if let Some(outcome) = state.outcome() {
                    return Ok(outcome);
                }
                notified.await;
            }
        })
    }

    fn stop(&self) -> BoxFuture<'static, Result<(), LoomError>> {
        let cancel = self.cancel.clone();
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            cancel.cancel();
            let wait = async {
                loop {
                    let notified = state.notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if state.outcome().is_some() {
                        return;
                    }
                    notified.await;
                }
            };
            match tokio::time::timeout(Duration::from_secs(10), wait).await {
                Ok(()) => Ok(()),
                Err(_) => Err(LoomError::new(
                    ErrorKind::ToolUnavailable,
                    "sandboxed task did not stop after cancellation",
                )),
            }
        })
    }

    fn write_input(&self, _data: &[u8]) -> Result<(), LoomError> {
        Err(LoomError::new(
            ErrorKind::InvalidRequest,
            "sandboxed background tasks do not support interactive input",
        )
        .with_retryable(false))
    }

    fn is_interactive(&self) -> bool {
        false
    }
}

/// Background task backend executing commands through the sandbox shell backend.
pub struct SandboxTaskBackend {
    shell: Arc<dyn ShellBackend>,
    default_workdir: PathBuf,
}

impl std::fmt::Debug for SandboxTaskBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxTaskBackend")
            .field("default_workdir", &self.default_workdir)
            .finish()
    }
}

impl SandboxTaskBackend {
    pub fn new(shell: Arc<dyn ShellBackend>, default_workdir: impl Into<PathBuf>) -> Self {
        Self {
            shell,
            default_workdir: default_workdir.into(),
        }
    }

    pub fn default_workdir(&self) -> &Path {
        &self.default_workdir
    }
}

impl TaskBackend for SandboxTaskBackend {
    fn spawn(
        &self,
        spec: TaskSpec,
        cancel: CancellationToken,
        output: TaskOutputSink,
    ) -> BoxFuture<'static, Result<Box<dyn RunningTask>, LoomError>> {
        let shell = Arc::clone(&self.shell);
        let default_workdir = self.default_workdir.clone();
        Box::pin(async move {
            let payload: SandboxTaskPayload =
                serde_json::from_value(spec.payload).map_err(|err| {
                    LoomError::new(
                        ErrorKind::InvalidRequest,
                        format!("invalid sandbox task payload: {err}"),
                    )
                })?;
            if payload.interactive || spec.interactive {
                return Err(LoomError::new(
                    ErrorKind::InvalidRequest,
                    "interactive background tasks are not supported by the sandbox shell backend",
                )
                .with_retryable(false));
            }
            if payload.command.trim().is_empty() {
                return Err(LoomError::new(
                    ErrorKind::InvalidRequest,
                    "sandbox task command must not be empty",
                ));
            }
            let workdir = payload.workdir.unwrap_or(default_workdir);
            let run_cancel = cancel.child_token();
            let task_cancel = run_cancel.clone();
            let state = Arc::new(TaskState {
                outcome: Mutex::new(None),
                notify: Notify::new(),
            });
            let task_state = Arc::clone(&state);
            let request = ShellExecRequest {
                command: payload.command,
                workdir,
                timeout: None,
            };
            tokio::spawn(async move {
                let mut sink = |stream: ShellStream, text: &str| match stream {
                    ShellStream::Stdout | ShellStream::Stderr => output.push_str(text),
                };
                let result = shell.exec(request, run_cancel.clone(), &mut sink).await;
                let outcome = match result {
                    Ok(ShellExecOutput::Exited {
                        exit_code, signal, ..
                    }) => TaskOutcome::Exited(TaskExit {
                        code: exit_code,
                        signal,
                        summary: Some(match (exit_code, signal) {
                            (Some(code), _) => format!("exit code {code}"),
                            (_, Some(signal)) => format!("signal {signal}"),
                            (None, None) => "exited".to_string(),
                        }),
                    }),
                    Ok(ShellExecOutput::TimedOut { .. }) => {
                        TaskOutcome::Failed(TaskError::new("sandboxed task timed out"))
                    }
                    Ok(ShellExecOutput::Cancelled { .. }) => {
                        TaskOutcome::Cancelled(TaskCancelReason::Requested)
                    }
                    Err(err) => TaskOutcome::Failed(TaskError::new(err)),
                };
                task_state.finish(outcome);
            });
            Ok(Box::new(SandboxRunningTask {
                state,
                cancel: task_cancel,
            }) as Box<dyn RunningTask>)
        })
    }
}
