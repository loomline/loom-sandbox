//! Acceptance tests for the sandboxed background task backend.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use loom_core::CancellationToken;
use loom_sandbox_core::{
    ExecEvent, ExecOutcome, ExecSpec, MockDriver, SandboxDriver, SandboxError, SandboxHandle,
    SandboxPolicy,
};
use loom_sandbox_loom::{SandboxShellBackend, SandboxTaskBackend};
use loom_tasks::{LaunchAuthorityDescriptor, TaskBackend, TaskCancelReason, TaskOutcome, TaskSpec};
use loom_tools::shell::ShellBackend;

fn task_spec(command: &str, workdir: &std::path::Path) -> TaskSpec {
    let payload = serde_json::json!({"command": command, "workdir": workdir});
    TaskSpec::new(
        "session-1",
        "bash",
        "background command",
        payload,
        LaunchAuthorityDescriptor::new("session-1", "bash", "digest", 1),
    )
}

#[tokio::test]
async fn background_task_executes_through_sandbox_driver() {
    let ws = tempfile::tempdir().unwrap();
    let driver = Arc::new(MockDriver::new());
    let shell = Arc::new(SandboxShellBackend::with_session_id(
        driver.clone(),
        SandboxPolicy::workspace_default(ws.path()),
        "task-session",
    ));
    let backend = SandboxTaskBackend::new(
        Arc::clone(&shell) as Arc<dyn ShellBackend>,
        ws.path().to_path_buf(),
    );
    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let captured_clone = Arc::clone(&captured);
    let output = loom_tasks::TaskOutputSink::new(move |bytes| {
        captured_clone.lock().unwrap().extend_from_slice(bytes);
    });
    let running = backend
        .spawn(
            task_spec("echo task-hi", ws.path()),
            CancellationToken::new(),
            output,
        )
        .await
        .unwrap();
    let outcome = tokio::time::timeout(Duration::from_secs(2), running.wait())
        .await
        .unwrap()
        .unwrap();
    match outcome {
        TaskOutcome::Exited(exit) => assert_eq!(exit.code, Some(0)),
        other => panic!("unexpected task outcome: {other:?}"),
    }
    let text = String::from_utf8_lossy(&captured.lock().unwrap()).into_owned();
    assert!(text.contains("mock-exec: echo task-hi"), "{text}");
    assert_eq!(driver.exec_call_count(), 1);
}

#[tokio::test]
async fn interactive_tasks_fail_closed() {
    let ws = tempfile::tempdir().unwrap();
    let driver = Arc::new(MockDriver::new());
    let shell = Arc::new(SandboxShellBackend::with_session_id(
        driver,
        SandboxPolicy::workspace_default(ws.path()),
        "task-interactive",
    ));
    let backend = SandboxTaskBackend::new(
        Arc::clone(&shell) as Arc<dyn ShellBackend>,
        ws.path().to_path_buf(),
    );
    let spec = task_spec("cat", ws.path()).with_interactive(true);
    let err = match backend
        .spawn(
            spec,
            CancellationToken::new(),
            loom_tasks::TaskOutputSink::new(|_| {}),
        )
        .await
    {
        Ok(_) => panic!("interactive tasks must fail closed"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("interactive"), "{err}");
}

struct BlockingDriver;

#[async_trait]
impl SandboxDriver for BlockingDriver {
    fn name(&self) -> &'static str {
        "blocking"
    }

    async fn prepare_session(
        &self,
        session_id: &str,
        _policy: &SandboxPolicy,
    ) -> Result<SandboxHandle, SandboxError> {
        Ok(SandboxHandle {
            session_id: session_id.to_string(),
            driver_name: self.name().to_string(),
        })
    }

    async fn exec(
        &self,
        _handle: &SandboxHandle,
        _spec: ExecSpec,
        cancel: CancellationToken,
        _on_output: &mut (dyn FnMut(ExecEvent) + Send),
    ) -> Result<ExecOutcome, SandboxError> {
        cancel.cancelled().await;
        Ok(ExecOutcome {
            cancelled: true,
            ..ExecOutcome::default()
        })
    }

    async fn destroy(&self, _handle: &SandboxHandle) -> Result<(), SandboxError> {
        Ok(())
    }
}

#[tokio::test]
async fn stop_cancels_running_sandbox_task() {
    let ws = tempfile::tempdir().unwrap();
    let driver: Arc<dyn SandboxDriver> = Arc::new(BlockingDriver);
    let shell = Arc::new(SandboxShellBackend::with_session_id(
        driver,
        SandboxPolicy::workspace_default(ws.path()),
        "task-stop",
    ));
    let backend = SandboxTaskBackend::new(
        Arc::clone(&shell) as Arc<dyn ShellBackend>,
        ws.path().to_path_buf(),
    );
    let running = backend
        .spawn(
            task_spec("sleep 30", ws.path()),
            CancellationToken::new(),
            loom_tasks::TaskOutputSink::new(|_| {}),
        )
        .await
        .unwrap();
    running.stop().await.unwrap();
    let outcome = tokio::time::timeout(Duration::from_secs(2), running.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(outcome, TaskOutcome::Cancelled(TaskCancelReason::Requested));
}
