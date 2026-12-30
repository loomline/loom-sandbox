//! Real Linux bubblewrap acceptance tests. Skipped when `bwrap` cannot create
//! a user namespace on the host (probe fails closed in that case).

#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use loom_core::CancellationToken;
use loom_sandbox_core::{ExecSpec, NetworkPolicy, SandboxDriver, SandboxPolicy};
use loom_sandbox_os::BubblewrapDriver;

async fn probe_or_skip(driver: &BubblewrapDriver) -> bool {
    match driver.probe().await {
        Ok(()) => true,
        Err(err) => {
            eprintln!("skipping bwrap acceptance: {err}");
            false
        }
    }
}

async fn run(
    driver: &BubblewrapDriver,
    handle: &loom_sandbox_core::SandboxHandle,
    command: &str,
) -> loom_sandbox_core::ExecOutcome {
    let mut sink = |_event| {};
    driver
        .exec(
            handle,
            ExecSpec {
                command: command.into(),
                workdir: PathBuf::new(),
                env: BTreeMap::new(),
                timeout: Some(Duration::from_secs(10)),
            },
            CancellationToken::new(),
            &mut sink,
        )
        .await
        .unwrap_or_else(|err| panic!("bwrap exec failed for `{command}`: {err}"))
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

    // Host secrets in the parent environment must not leak into the sandbox.
    // SAFETY: test process is single-threaded with respect to this variable use.
    unsafe { std::env::set_var("ANTHROPIC_API_KEY", "sk-bwrap-secret") };
    let out = run(&driver, &handle, "echo key=$ANTHROPIC_API_KEY").await;
    assert!(!out.stdout.contains("sk-bwrap-secret"), "{}", out.stdout);
    assert!(out.stdout.contains("key="), "{}", out.stdout);

    // Network namespace is unshared: loopback/external connects must fail.
    let out = run(
        &driver,
        &handle,
        "curl -sS --max-time 3 https://example.com > /dev/null",
    )
    .await;
    assert_ne!(
        out.exit_code,
        Some(0),
        "network must be denied: {}",
        out.stdout
    );

    driver.destroy(&handle).await.unwrap();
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
