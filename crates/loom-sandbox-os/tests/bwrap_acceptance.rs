//! Real Linux bubblewrap acceptance tests. Skipped when `bwrap` cannot create
//! a user namespace on the host (probe fails closed in that case).

#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use loom_core::CancellationToken;
use loom_sandbox_core::{
    ExecSpec, NetworkPolicy, SandboxDriver, SandboxError, SandboxPolicy, WorkspaceMountMode,
};
use loom_sandbox_os::BubblewrapDriver;

fn required(env_key: &str) -> bool {
    std::env::var(env_key).is_ok_and(|value| !value.is_empty() && value != "0")
}

async fn probe_or_skip(driver: &BubblewrapDriver) -> bool {
    match driver.probe().await {
        Ok(()) => true,
        Err(err) => {
            if required("LOOM_SANDBOX_REQUIRE_BWRAP") {
                panic!("bwrap acceptance required but unavailable: {err}");
            }
            eprintln!("skipping bwrap acceptance: {err}");
            false
        }
    }
}

async fn run_with_env(
    driver: &BubblewrapDriver,
    handle: &loom_sandbox_core::SandboxHandle,
    command: &str,
    env: BTreeMap<String, String>,
) -> loom_sandbox_core::ExecOutcome {
    let mut sink = |_event| {};
    driver
        .exec(
            handle,
            ExecSpec {
                command: command.into(),
                workdir: PathBuf::new(),
                env,
                timeout: Some(Duration::from_secs(10)),
            },
            CancellationToken::new(),
            &mut sink,
        )
        .await
        .unwrap_or_else(|err| panic!("bwrap exec failed for `{command}`: {err}"))
}

async fn run(
    driver: &BubblewrapDriver,
    handle: &loom_sandbox_core::SandboxHandle,
    command: &str,
) -> loom_sandbox_core::ExecOutcome {
    run_with_env(driver, handle, command, BTreeMap::new()).await
}

#[tokio::test]
async fn bwrap_enforces_filesystem_masks_env_stripping_and_network_deny() {
    let driver = BubblewrapDriver::new();
    if !probe_or_skip(&driver).await {
        return;
    }
    let ws = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("secret.txt");
    std::fs::write(&secret, b"host-secret").unwrap();
    std::fs::create_dir_all(ws.path().join(".git/hooks")).unwrap();

    let policy = SandboxPolicy::workspace_default(ws.path())
        .with_deny_read_path(outside.path().to_path_buf())
        .with_network(NetworkPolicy::Deny);
    let handle = driver
        .prepare_session("bwrap-acceptance", &policy)
        .await
        .unwrap();

    let out = run(&driver, &handle, "echo hello > out.txt && cat out.txt").await;
    assert_eq!(
        out.exit_code,
        Some(0),
        "stdout={} stderr={}",
        out.stdout,
        out.stderr
    );
    assert_eq!(out.stdout.trim(), "hello");
    assert_eq!(
        std::fs::read_to_string(ws.path().join("out.txt"))
            .unwrap()
            .trim(),
        "hello"
    );

    let out = run(&driver, &handle, &format!("cat {}", secret.display())).await;
    assert_ne!(out.exit_code, Some(0), "deny_read_path must block");
    assert!(!out.stdout.contains("host-secret"));

    let out = run(&driver, &handle, "echo pwn > .git/hooks/pre-commit").await;
    assert_ne!(out.exit_code, Some(0));
    assert!(!ws.path().join(".git/hooks/pre-commit").exists());

    // Denied env keys must never reach the sandbox process, while allowlisted
    // keys still pass through. Avoid mutating the test process environment,
    // which would race with other tests running in parallel.
    let mut env = BTreeMap::new();
    env.insert(
        "ANTHROPIC_API_KEY".to_string(),
        "sk-bwrap-secret".to_string(),
    );
    env.insert("LANG".to_string(), "C".to_string());
    let out = run_with_env(
        &driver,
        &handle,
        "echo key=$ANTHROPIC_API_KEY lang=$LANG",
        env.clone(),
    )
    .await;
    assert_eq!(
        out.exit_code,
        Some(0),
        "stdout={} stderr={}",
        out.stdout,
        out.stderr
    );
    assert!(!out.stdout.contains("sk-bwrap-secret"), "{}", out.stdout);
    assert!(out.stdout.contains("key="), "{}", out.stdout);
    assert!(out.stdout.contains("lang=C"), "{}", out.stdout);

    // Network namespace is unshared: bash's built-in /dev/tcp fails for both
    // external and loopback destinations without depending on curl being installed.
    for probe in [
        "exec 3<>/dev/tcp/1.1.1.1/80",
        "exec 3<>/dev/tcp/127.0.0.1/9",
    ] {
        let out = run(&driver, &handle, probe).await;
        assert_ne!(
            out.exit_code,
            Some(0),
            "network must be denied for `{probe}`: stdout={} stderr={}",
            out.stdout,
            out.stderr
        );
        let stderr = out.stderr.to_ascii_lowercase();
        assert!(
            !stderr.contains("no such file") && !stderr.contains("not found"),
            "`{probe}` failed for a missing binary rather than network denial: {}",
            out.stderr
        );
    }

    driver.destroy(&handle).await.unwrap();
}

#[tokio::test]
async fn bwrap_probe_failure_stays_fail_closed() {
    let driver = BubblewrapDriver::new();
    if driver.probe().await.is_ok() {
        // This host can run bwrap; the missing-binary fail-closed path is
        // exercised on hosts/images without a trusted bwrap binary.
        return;
    }
    if required("LOOM_SANDBOX_REQUIRE_BWRAP") {
        // Required CI runs are expected to have a working bwrap; do not let
        // this test silently become a no-op there.
        panic!("bwrap is required but probe failed");
    }
    let ws = tempfile::tempdir().unwrap();
    let policy = SandboxPolicy::workspace_default(ws.path());
    let err = driver
        .prepare_session("bwrap-fail-closed", &policy)
        .await
        .unwrap_err();
    assert!(matches!(err, SandboxError::Unavailable(_)), "{err}");
}

#[tokio::test]
async fn bwrap_read_only_mode_blocks_workspace_writes() {
    let driver = BubblewrapDriver::new();
    if !probe_or_skip(&driver).await {
        return;
    }
    let ws = tempfile::tempdir().unwrap();
    std::fs::write(ws.path().join("file.txt"), b"base").unwrap();
    let policy = SandboxPolicy::read_only(ws.path());
    let handle = driver
        .prepare_session("bwrap-read-only", &policy)
        .await
        .unwrap();
    let out = run(&driver, &handle, "cat file.txt").await;
    assert_eq!(
        out.exit_code,
        Some(0),
        "stdout={} stderr={}",
        out.stdout,
        out.stderr
    );
    assert_eq!(out.stdout.trim(), "base");
    let out = run(&driver, &handle, "echo pwn > file.txt").await;
    assert_ne!(out.exit_code, Some(0), "read-only mode must block writes");
    assert_eq!(std::fs::read(ws.path().join("file.txt")).unwrap(), b"base");
    driver.destroy(&handle).await.unwrap();
}

#[tokio::test]
async fn bwrap_overlay_and_isolated_copy_mount_modes_fail_closed() {
    let driver = BubblewrapDriver::new();
    if !probe_or_skip(&driver).await {
        return;
    }
    let ws = tempfile::tempdir().unwrap();
    for mount_mode in [
        WorkspaceMountMode::Overlay,
        WorkspaceMountMode::IsolatedCopy,
    ] {
        let mut policy = SandboxPolicy::workspace_default(ws.path());
        policy.mount_mode = mount_mode;
        let err = driver
            .prepare_session("bwrap-mount-mode", &policy)
            .await
            .unwrap_err();
        assert!(matches!(err, SandboxError::Unavailable(_)), "{err}");
        assert!(
            err.to_string().contains(mount_mode.as_str()),
            "mount mode must be rejected explicitly: {err}"
        );
    }
}

#[tokio::test]
async fn bwrap_allowlist_fails_closed_without_proxy_bridge() {
    let driver = BubblewrapDriver::new();
    if !probe_or_skip(&driver).await {
        return;
    }
    let ws = tempfile::tempdir().unwrap();
    let policy =
        SandboxPolicy::workspace_default(ws.path()).with_network(NetworkPolicy::Allowlist {
            domains: vec!["example.com".into()],
            dynamic_approval: false,
        });
    let err = driver
        .prepare_session("bwrap-allowlist", &policy)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("allowlist") || err.to_string().contains("proxy"),
        "{err}"
    );
}

#[tokio::test]
async fn bwrap_cleans_up_synthetic_targets_for_missing_deny_write_paths() {
    let driver = BubblewrapDriver::new();
    if !probe_or_skip(&driver).await {
        return;
    }
    let ws = tempfile::tempdir().unwrap();
    let nested_missing = ws.path().join("missing-parent/child/secret.key");
    let generic_leaf = ws.path().join("token.txt");
    let policy = SandboxPolicy::workspace_default(ws.path())
        .with_deny_write_path(nested_missing.clone())
        .with_deny_write_path(generic_leaf.clone());
    let handle = driver
        .prepare_session("bwrap-synthetic-cleanup", &policy)
        .await
        .unwrap();

    for cmd in [
        "touch .git/HEAD",
        "mkdir -p .git/hooks",
        "touch .loom/state.json",
        "mkdir -p missing-parent/child",
        "touch token.txt",
    ] {
        let out = run(&driver, &handle, cmd).await;
        assert_ne!(
            out.exit_code,
            Some(0),
            "missing denied path must stay immutable inside bwrap for `{cmd}`: stdout={} stderr={}",
            out.stdout,
            out.stderr
        );
    }

    driver.destroy(&handle).await.unwrap();
    for path in [
        ws.path().join(".git"),
        ws.path().join(".loom"),
        ws.path().join("missing-parent"),
        generic_leaf,
    ] {
        assert!(
            !path.exists(),
            "synthetic placeholder leaked on host after bwrap exit: {}",
            path.display()
        );
    }
}
