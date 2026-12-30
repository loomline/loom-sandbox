//! Acceptance tests exercising the real macOS Seatbelt driver.

#![cfg(target_os = "macos")]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use loom_core::CancellationToken;
use loom_sandbox_core::{DenialObserver, DenyKind, ExecSpec, SandboxDriver, SandboxPolicy};
use loom_sandbox_os::SeatbeltDriver;

#[derive(Default)]
struct CountingObserver {
    denials: std::sync::atomic::AtomicUsize,
}

impl DenialObserver for CountingObserver {
    fn on_denial(&self, kind: DenyKind, _target: &str, _hint: &str) {
        if kind == DenyKind::Network {
            self.denials
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

async fn run(
    driver: &SeatbeltDriver,
    handle: &loom_sandbox_core::SandboxHandle,
    command: &str,
    timeout: Option<Duration>,
) -> loom_sandbox_core::ExecOutcome {
    let mut sink = |_event| {};
    driver
        .exec(
            handle,
            ExecSpec {
                command: command.into(),
                workdir: PathBuf::new(),
                env: BTreeMap::new(),
                timeout,
            },
            CancellationToken::new(),
            &mut sink,
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn seatbelt_blocks_ssh_git_env_writes_and_leaks_no_host_secret() {
    let ws = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("secret.txt");
    std::fs::write(&secret, b"host-secret").unwrap();
    std::fs::create_dir_all(ws.path().join(".real_git/hooks")).unwrap();
    std::os::unix::fs::symlink(ws.path().join(".real_git"), ws.path().join(".git")).unwrap();

    let driver = SeatbeltDriver::new();
    driver
        .probe()
        .await
        .expect("sandbox-exec must be available");
    let policy = SandboxPolicy::workspace_default(ws.path())
        .with_deny_read_path(outside.path().to_path_buf());
    let handle = driver
        .prepare_session("seatbelt-block", &policy)
        .await
        .unwrap();

    let out = run(
        &driver,
        &handle,
        "echo hello > out.txt && cat out.txt",
        None,
    )
    .await;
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

    if let Some(home) = std::env::var_os("HOME") {
        let ssh = PathBuf::from(home).join(".ssh/id_rsa");
        let cmd = format!("cat {}", ssh.display());
        let out = run(&driver, &handle, &cmd, None).await;
        assert_ne!(
            out.exit_code,
            Some(0),
            "reading ~/.ssh must fail: {}",
            out.stdout
        );
    }

    let out = run(&driver, &handle, "echo pwn > .git/hooks/pre-commit", None).await;
    assert_ne!(out.exit_code, Some(0));
    assert!(!ws.path().join(".git/hooks/pre-commit").exists());
    assert!(!ws.path().join(".real_git/hooks/pre-commit").exists());

    let out = run(
        &driver,
        &handle,
        "mkdir -p sub && echo pwn > sub/.env.local",
        None,
    )
    .await;
    assert_ne!(
        out.exit_code,
        Some(0),
        "nested .env writes must be denied: {} {}",
        out.stdout,
        out.stderr
    );
    assert!(!ws.path().join("sub/.env.local").exists());

    let cmd = format!("cat {}", secret.display());
    let out = run(&driver, &handle, &cmd, None).await;
    assert_ne!(out.exit_code, Some(0), "deny_read_path must block");
    assert!(!out.stdout.contains("host-secret"));

    let out = run(
        &driver,
        &handle,
        "curl -sS --max-time 3 https://example.com > /dev/null",
        None,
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
async fn seatbelt_strips_host_secret_env_and_enforces_timeout_and_group_cleanup() {
    let ws = tempfile::tempdir().unwrap();
    let driver = SeatbeltDriver::new();
    let mut policy = SandboxPolicy::workspace_default(ws.path());
    policy.env.allow_vars.push("*".into());
    let handle = driver
        .prepare_session("seatbelt-env", &policy)
        .await
        .unwrap();

    let mut env = BTreeMap::new();
    env.insert("ANTHROPIC_API_KEY".to_string(), "sk-secret".to_string());
    env.insert(
        "AWS_SECRET_ACCESS_KEY".to_string(),
        "aws-secret".to_string(),
    );
    let mut sink = |_event| {};
    let outcome = driver
        .exec(
            &handle,
            ExecSpec {
                command: "echo key=$ANTHROPIC_API_KEY aws=$AWS_SECRET_ACCESS_KEY".into(),
                workdir: PathBuf::new(),
                env,
                timeout: None,
            },
            CancellationToken::new(),
            &mut sink,
        )
        .await
        .unwrap();
    assert_eq!(
        outcome.exit_code,
        Some(0),
        "{}{}",
        outcome.stdout,
        outcome.stderr
    );
    assert!(!outcome.stdout.contains("sk-secret"));
    assert!(!outcome.stdout.contains("aws-secret"));
    assert!(outcome.stdout.contains("key= aws="), "{}", outcome.stdout);

    let start = std::time::Instant::now();
    let mut sink = |_event| {};
    let outcome = driver
        .exec(
            &handle,
            ExecSpec {
                command: "sleep 5".into(),
                workdir: PathBuf::new(),
                env: BTreeMap::new(),
                timeout: Some(Duration::from_millis(400)),
            },
            CancellationToken::new(),
            &mut sink,
        )
        .await
        .unwrap();
    assert!(outcome.timed_out);
    assert!(start.elapsed() < Duration::from_secs(4));

    let mut sink = |_event| {};
    let outcome = driver
        .exec(
            &handle,
            ExecSpec {
                command: "sleep 30 & echo $!".into(),
                workdir: PathBuf::new(),
                env: BTreeMap::new(),
                timeout: None,
            },
            CancellationToken::new(),
            &mut sink,
        )
        .await
        .unwrap();
    let pid: i32 = outcome.stdout.trim().parse().expect("background pid");
    tokio::time::sleep(Duration::from_millis(150)).await;
    #[cfg(unix)]
    let alive = unsafe { libc::kill(pid, 0) } == 0;
    assert!(!alive, "background process {pid} must be cleaned up");

    driver.destroy(&handle).await.unwrap();
}

#[tokio::test]
async fn seatbelt_allowlist_network_routes_through_local_proxy() {
    use loom_sandbox_core::NetworkPolicy;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let ws = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf).await;
            let body = "proxied-ok";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    let driver = SeatbeltDriver::new();
    let observer = std::sync::Arc::new(CountingObserver::default());
    driver.set_denial_observer("seatbelt-proxy", observer.clone());
    let policy =
        SandboxPolicy::workspace_default(ws.path()).with_network(NetworkPolicy::Allowlist {
            domains: vec!["127.0.0.1".into()],
            dynamic_approval: false,
        });
    let handle = driver
        .prepare_session("seatbelt-proxy", &policy)
        .await
        .unwrap();

    let out = run(
        &driver,
        &handle,
        &format!("curl -sS http://127.0.0.1:{port}/hello"),
        Some(Duration::from_secs(10)),
    )
    .await;
    assert_eq!(
        out.exit_code,
        Some(0),
        "stdout={} stderr={}",
        out.stdout,
        out.stderr
    );
    assert!(out.stdout.contains("proxied-ok"), "{}", out.stdout);

    // Host not on allowlist is denied by the proxy (403 -> curl error).
    let out = run(
        &driver,
        &handle,
        "curl -sS -f --max-time 5 http://example.com/",
        Some(Duration::from_secs(10)),
    )
    .await;
    assert_ne!(out.exit_code, Some(0), "non-allowlisted host must fail");
    assert!(
        observer.denials.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "proxy denial must notify the session denial observer"
    );

    driver.destroy(&handle).await.unwrap();
}

#[tokio::test]
async fn seatbelt_rejects_workdir_outside_scope() {
    let ws = tempfile::tempdir().unwrap();
    let driver = SeatbeltDriver::new();
    let handle = driver
        .prepare_session(
            "seatbelt-workdir",
            &SandboxPolicy::workspace_default(ws.path()),
        )
        .await
        .unwrap();
    let mut sink = |_event| {};
    let err = driver
        .exec(
            &handle,
            ExecSpec {
                command: "pwd".into(),
                workdir: PathBuf::from("/etc"),
                env: BTreeMap::new(),
                timeout: None,
            },
            CancellationToken::new(),
            &mut sink,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("[sandbox-denied:read]"), "{err}");
    driver.destroy(&handle).await.unwrap();
}

#[tokio::test]
async fn native_driver_forwards_session_network_allowlist() {
    use loom_sandbox_core::NetworkPolicy;
    use loom_sandbox_os::NativeOsDriver;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let ws = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let body = "native-ok";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    let driver = NativeOsDriver::new();
    let policy =
        SandboxPolicy::workspace_default(ws.path()).with_network(NetworkPolicy::Allowlist {
            domains: Vec::new(),
            dynamic_approval: false,
        });
    let handle = driver
        .prepare_session("native-allowlist", &policy)
        .await
        .unwrap();
    driver
        .set_network_allowlist(&handle, &["127.0.0.1".to_string()])
        .await
        .unwrap();
    let mut sink = |_event| {};
    let out = driver
        .exec(
            &handle,
            ExecSpec {
                command: format!("curl -sS http://127.0.0.1:{port}/hello"),
                workdir: PathBuf::new(),
                env: BTreeMap::new(),
                timeout: Some(Duration::from_secs(10)),
            },
            CancellationToken::new(),
            &mut sink,
        )
        .await
        .unwrap();
    assert_eq!(out.exit_code, Some(0), "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("native-ok"), "{}", out.stdout);
    driver.destroy(&handle).await.unwrap();
}

#[tokio::test]
async fn seatbelt_resolves_relative_workdir_inside_session_workspace() {
    let ws = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(ws.path().join("sub")).unwrap();
    let driver = SeatbeltDriver::new();
    let handle = driver
        .prepare_session(
            "seatbelt-relative-workdir",
            &SandboxPolicy::workspace_default(ws.path()),
        )
        .await
        .unwrap();
    let mut sink = |_event| {};
    let out = driver
        .exec(
            &handle,
            ExecSpec {
                command: "pwd".into(),
                workdir: PathBuf::from("sub"),
                env: BTreeMap::new(),
                timeout: Some(Duration::from_secs(5)),
            },
            CancellationToken::new(),
            &mut sink,
        )
        .await
        .unwrap();
    assert_eq!(out.exit_code, Some(0), "{}{}", out.stdout, out.stderr);
    let printed = std::fs::canonicalize(out.stdout.trim()).unwrap();
    let expected = std::fs::canonicalize(ws.path().join("sub")).unwrap();
    assert_eq!(printed, expected);
    driver.destroy(&handle).await.unwrap();
}
