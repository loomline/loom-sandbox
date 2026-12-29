//! Acceptance tests for container drivers: fail-closed probing and (when a
//! Docker daemon is reachable) isolated workspace diff/apply behavior.

use loom_sandbox_container::{DockerDriver, OpenSandboxDriver};
use loom_sandbox_core::{ApplyFilter, SandboxDriver, SandboxPolicy, WorkspaceMountMode};

#[tokio::test]
async fn docker_and_opensandbox_drivers_fail_closed_when_unavailable() {
    let opensandbox = OpenSandboxDriver;
    assert!(opensandbox.probe().await.is_err());
    let err = opensandbox
        .prepare_session("s", &SandboxPolicy::workspace_default("/tmp"))
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        loom_sandbox_core::SandboxError::Unavailable(_)
    ));

    let docker = DockerDriver::new();
    if docker.probe().await.is_ok() {
        // Docker daemon reachable; isolated copy acceptance runs below.
    } else {
        let err = docker
            .prepare_session("s", &SandboxPolicy::workspace_default("/tmp"))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            loom_sandbox_core::SandboxError::Unavailable(_)
        ));
    }
}

#[tokio::test]
async fn isolated_copy_apply_requires_confirmation_and_rejects_conflicts() {
    let docker = DockerDriver::new().with_image("debian:bookworm-slim");
    if docker.probe().await.is_err() {
        // Daemon unavailable: fail-closed behavior is verified by the probe test.
        return;
    }
    let ws = tempfile::tempdir().unwrap();
    std::fs::write(ws.path().join("file.txt"), b"base").unwrap();
    let mut policy = SandboxPolicy::workspace_default(ws.path());
    policy.mount_mode = WorkspaceMountMode::IsolatedCopy;
    let handle = match docker.prepare_session("isolated", &policy).await {
        Ok(handle) => handle,
        Err(_) => return,
    };
    let cancel = loom_core::CancellationToken::new();
    docker
        .fs_write_atomic(
            &handle,
            &ws.path().join("file.txt"),
            b"change",
            cancel.clone(),
        )
        .await
        .unwrap();
    // Host stays unchanged before apply.
    assert_eq!(std::fs::read(ws.path().join("file.txt")).unwrap(), b"base");
    // Confirmation is mandatory.
    let err = docker
        .apply_workspace_diff(&handle, ApplyFilter::default())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("confirmation"), "{err}");
    // Concurrent host edit triggers conflict rejection (no force merge).
    std::fs::write(ws.path().join("file.txt"), b"host change").unwrap();
    let err = docker
        .apply_workspace_diff(
            &handle,
            ApplyFilter {
                paths: Vec::new(),
                confirmed: true,
            },
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("conflict"), "{err}");
    assert_eq!(
        std::fs::read(ws.path().join("file.txt")).unwrap(),
        b"host change"
    );
    docker.destroy(&handle).await.unwrap();
}
