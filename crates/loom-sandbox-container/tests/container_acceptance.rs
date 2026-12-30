//! Acceptance tests for container drivers: fail-closed probing and real
//! Docker isolation/diff/apply behavior when a Docker daemon is reachable.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use loom_core::CancellationToken;
use loom_sandbox_container::{DockerDriver, OpenSandboxDriver};
use loom_sandbox_core::{
    ApplyFilter, ExecOutcome, ExecSpec, NetworkPolicy, SandboxDriver, SandboxError, SandboxHandle,
    SandboxPolicy, SearchQuery, WorkspaceMountMode,
};

const DEFAULT_IMAGE: &str = "debian:bookworm-slim";

fn required(env_key: &str) -> bool {
    std::env::var(env_key).is_ok_and(|value| !value.is_empty() && value != "0")
}

fn test_image() -> String {
    std::env::var("LOOM_SANDBOX_TEST_IMAGE").unwrap_or_else(|_| DEFAULT_IMAGE.to_string())
}

async fn docker_or_skip() -> Option<DockerDriver> {
    let docker = DockerDriver::new().with_image(test_image());
    match docker.probe().await {
        Ok(()) => Some(docker),
        Err(err) => {
            if required("LOOM_SANDBOX_REQUIRE_DOCKER") {
                panic!("docker acceptance required but unavailable: {err}");
            }
            eprintln!("skipping docker acceptance: {err}");
            None
        }
    }
}

fn managed_prefix(session_id: &str) -> String {
    let safe: String = session_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("loom-sandbox-{safe}-{}-", std::process::id())
}

fn docker_names_best_effort() -> Vec<String> {
    let Ok(output) = Command::new("docker")
        .args(["ps", "-a", "--format", "{{.Names}}"])
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_string)
        .collect()
}

fn docker_names() -> Vec<String> {
    let output = Command::new("docker")
        .args(["ps", "-a", "--format", "{{.Names}}"])
        .output()
        .expect("run docker ps");
    assert!(
        output.status.success(),
        "docker ps failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_string)
        .collect()
}

struct ContainerGuard {
    session_id: String,
}

impl ContainerGuard {
    fn new(session_id: &str) -> Self {
        Self {
            session_id: session_id.to_string(),
        }
    }

    fn container_name(&self) -> String {
        let prefix = managed_prefix(&self.session_id);
        docker_names()
            .into_iter()
            .find(|name| name.starts_with(&prefix))
            .unwrap_or_else(|| panic!("no managed container found with prefix {prefix}"))
    }
}

impl Drop for ContainerGuard {
    fn drop(&mut self) {
        let prefix = managed_prefix(&self.session_id);
        for name in docker_names_best_effort() {
            if name.starts_with(&prefix) {
                let _ = Command::new("docker").args(["rm", "-f", &name]).output();
            }
        }
    }
}

fn assert_no_managed_container(session_id: &str) {
    let prefix = managed_prefix(session_id);
    let leaked: Vec<String> = docker_names()
        .into_iter()
        .filter(|name| name.starts_with(&prefix))
        .collect();
    assert!(leaked.is_empty(), "container was not destroyed: {leaked:?}");
}

fn docker_inspect(container: &str, format: &str) -> String {
    let output = Command::new("docker")
        .args(["inspect", "--format", format, container])
        .output()
        .expect("run docker inspect");
    assert!(
        output.status.success(),
        "docker inspect failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

async fn exec_with_env(
    driver: &DockerDriver,
    handle: &SandboxHandle,
    command: &str,
    env: BTreeMap<String, String>,
) -> ExecOutcome {
    let mut sink = |_event| {};
    driver
        .exec(
            handle,
            ExecSpec {
                command: command.into(),
                workdir: PathBuf::new(),
                env,
                timeout: Some(Duration::from_secs(15)),
            },
            CancellationToken::new(),
            &mut sink,
        )
        .await
        .unwrap_or_else(|err| panic!("docker exec failed for `{command}`: {err}"))
}

async fn exec(driver: &DockerDriver, handle: &SandboxHandle, command: &str) -> ExecOutcome {
    exec_with_env(driver, handle, command, BTreeMap::new()).await
}

#[tokio::test]
async fn docker_and_opensandbox_drivers_fail_closed_when_unavailable() {
    let opensandbox = OpenSandboxDriver;
    assert!(opensandbox.probe().await.is_err());
    let err = opensandbox
        .prepare_session("s", &SandboxPolicy::workspace_default("/tmp"))
        .await
        .unwrap_err();
    assert!(matches!(err, SandboxError::Unavailable(_)));

    // A missing docker binary must fail closed instead of touching the host.
    let missing = DockerDriver::new().with_docker_bin("/nonexistent/loom-docker-binary");
    assert!(matches!(
        missing.probe().await,
        Err(SandboxError::Unavailable(_))
    ));
    let err = missing
        .prepare_session("s", &SandboxPolicy::workspace_default("/tmp"))
        .await
        .unwrap_err();
    assert!(matches!(err, SandboxError::Unavailable(_)));

    let docker = DockerDriver::new();
    if docker.probe().await.is_err() {
        let err = docker
            .prepare_session("s", &SandboxPolicy::workspace_default("/tmp"))
            .await
            .unwrap_err();
        assert!(matches!(err, SandboxError::Unavailable(_)));
    }
}

#[tokio::test]
async fn docker_bind_mount_enforces_isolation_hardening_and_lifecycle() {
    let Some(docker) = docker_or_skip().await else {
        return;
    };
    let ws = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret.txt"), b"host-secret").unwrap();
    std::fs::create_dir_all(ws.path().join(".git/hooks")).unwrap();
    std::fs::write(ws.path().join(".git/config"), b"[core]").unwrap();
    std::fs::create_dir_all(ws.path().join(".loom")).unwrap();
    std::fs::write(ws.path().join(".loom/state"), b"loom").unwrap();
    std::fs::write(ws.path().join(".env.local"), b"TOKEN=host").unwrap();
    std::fs::create_dir_all(ws.path().join("src")).unwrap();
    std::fs::write(ws.path().join("src/main.txt"), b"needle in src").unwrap();
    std::fs::write(ws.path().join(".git/needle.txt"), b"needle in git").unwrap();

    let session = format!("bind-acceptance-{}", std::process::id());
    let guard = ContainerGuard::new(&session);
    let mut policy = SandboxPolicy::workspace_default(ws.path())
        .with_extra_read_path(outside.path())
        .with_deny_read_path(outside.path());
    policy.limits.max_memory_bytes = Some(128 * 1024 * 1024);
    policy.limits.max_pids = Some(64);
    policy.env.allow_vars.push("LOOM_ALLOWED".to_string());
    // BindMount is the default, keep it explicit for clarity.
    policy.mount_mode = WorkspaceMountMode::BindMount;

    let handle = docker
        .prepare_session(&session, &policy)
        .await
        .expect("prepare bind mount session");
    let container = guard.container_name();

    // Container hardening flags must actually reach the daemon.
    let hardening = docker_inspect(
        &container,
        "{{.HostConfig.ReadonlyRootfs}}|{{json .HostConfig.CapDrop}}|{{json .HostConfig.SecurityOpt}}|{{.HostConfig.NetworkMode}}|{{.HostConfig.Memory}}|{{.HostConfig.PidsLimit}}",
    );
    assert_eq!(
        hardening,
        "true|[\"ALL\"]|[\"no-new-privileges\"]|none|134217728|64"
    );
    let status = exec(
        &docker,
        &handle,
        "grep -E '^(CapEff|NoNewPrivs):' /proc/self/status",
    )
    .await;
    assert_eq!(
        status.exit_code,
        Some(0),
        "stdout={} stderr={}",
        status.stdout,
        status.stderr
    );
    assert!(
        status.stdout.contains("CapEff:\t0000000000000000"),
        "all capabilities must be dropped: {}",
        status.stdout
    );
    assert!(
        status.stdout.contains("NoNewPrivs:\t1"),
        "no-new-privileges must be set: {}",
        status.stdout
    );

    // BindMount is live: workspace writes succeed and are visible on the host.
    let out = exec(&docker, &handle, "echo ok > allowed.txt && cat allowed.txt").await;
    assert_eq!(
        out.exit_code,
        Some(0),
        "stdout={} stderr={}",
        out.stdout,
        out.stderr
    );
    assert_eq!(out.stdout.trim(), "ok");
    assert_eq!(
        std::fs::read_to_string(ws.path().join("allowed.txt")).unwrap(),
        "ok\n"
    );

    // Protected paths stay read-only and cannot be overwritten.
    let out = exec(&docker, &handle, "echo pwn > .git/hooks/pre-commit").await;
    assert_ne!(out.exit_code, Some(0), "{}", out.stdout);
    assert!(!ws.path().join(".git/hooks/pre-commit").exists());
    let out = exec(&docker, &handle, "echo pwn > .loom/state").await;
    assert_ne!(out.exit_code, Some(0), "{}", out.stdout);
    assert_eq!(
        std::fs::read(ws.path().join(".loom/state")).unwrap(),
        b"loom"
    );
    let out = exec(&docker, &handle, "echo pwn > .env.local").await;
    assert_ne!(out.exit_code, Some(0), "{}", out.stdout);
    assert_eq!(
        std::fs::read(ws.path().join(".env.local")).unwrap(),
        b"TOKEN=host"
    );

    // A denied-read extra mount is masked with an empty directory.
    let canonical_outside = std::fs::canonicalize(outside.path()).unwrap();
    let secret_path = canonical_outside.join("secret.txt");
    let out = exec(&docker, &handle, &format!("cat {}", secret_path.display())).await;
    assert_ne!(out.exit_code, Some(0), "{}", out.stdout);
    assert!(!out.stdout.contains("host-secret"), "{}", out.stdout);

    // Host/env credentials must never enter the container process environment.
    let mut env = BTreeMap::new();
    env.insert(
        "ANTHROPIC_API_KEY".to_string(),
        "sk-docker-secret".to_string(),
    );
    env.insert("LOOM_ALLOWED".to_string(), "visible".to_string());
    let out = exec_with_env(
        &docker,
        &handle,
        "echo key=$ANTHROPIC_API_KEY allowed=$LOOM_ALLOWED",
        env,
    )
    .await;
    assert_eq!(
        out.exit_code,
        Some(0),
        "stdout={} stderr={}",
        out.stdout,
        out.stderr
    );
    assert!(!out.stdout.contains("sk-docker-secret"), "{}", out.stdout);
    assert!(out.stdout.contains("allowed=visible"), "{}", out.stdout);

    // --network=none leaves no routes inside the container.
    let out = exec(&docker, &handle, "cat /proc/net/route").await;
    assert_eq!(
        out.exit_code,
        Some(0),
        "stdout={} stderr={}",
        out.stdout,
        out.stderr
    );
    let routes: Vec<&str> = out
        .stdout
        .lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert!(
        routes.is_empty(),
        "network deny must leave no routes: {}",
        out.stdout
    );

    // Protected dirs must not appear in container fs search results.
    let matches = docker
        .fs_search(
            &handle,
            SearchQuery::Grep {
                root: ws.path().to_path_buf(),
                pattern: "needle".into(),
                path: None,
                glob: None,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(
        matches.iter().any(|m| m.path.ends_with("src/main.txt")),
        "{matches:?}"
    );
    assert!(
        !matches
            .iter()
            .any(|m| m.path.contains("/.git/") || m.path.contains("/.loom/")),
        "protected dirs must not appear in search results: {matches:?}"
    );

    // Container fs tools refuse symlink traversal for reads and writes.
    std::os::unix::fs::symlink("/etc/passwd", ws.path().join("escape-link")).unwrap();
    let err = docker
        .fs_read(
            &handle,
            &ws.path().join("escape-link"),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, SandboxError::Denied { .. }),
        "symlink read must be denied: {err}"
    );
    let err = docker
        .fs_write_atomic(
            &handle,
            &ws.path().join("escape-link"),
            b"overwrite",
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, SandboxError::Denied { .. }),
        "symlink write must be denied: {err}"
    );

    // pause/resume lifecycle.
    docker.pause(&handle).await.unwrap();
    assert_eq!(docker_inspect(&container, "{{.State.Paused}}"), "true");
    docker.resume(&handle).await.unwrap();
    assert_eq!(docker_inspect(&container, "{{.State.Paused}}"), "false");
    let out = exec(&docker, &handle, "echo resumed").await;
    assert_eq!(
        out.exit_code,
        Some(0),
        "stdout={} stderr={}",
        out.stdout,
        out.stderr
    );
    assert_eq!(out.stdout.trim(), "resumed");

    docker.destroy(&handle).await.unwrap();
    assert_no_managed_container(&session);
}

#[tokio::test]
async fn isolated_copy_diff_apply_requires_confirmation_and_rejects_conflicts() {
    let Some(driver) = docker_or_skip().await else {
        return;
    };
    let ws = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(ws.path().join(".git")).unwrap();
    std::fs::write(ws.path().join(".git/config"), b"git-base").unwrap();
    std::fs::write(ws.path().join("file.txt"), b"base").unwrap();
    let mut policy = SandboxPolicy::workspace_default(ws.path());
    policy.mount_mode = WorkspaceMountMode::IsolatedCopy;
    let session = format!("isolated-acceptance-{}", std::process::id());
    let guard = ContainerGuard::new(&session);
    let handle = driver
        .prepare_session(&session, &policy)
        .await
        .expect("prepare isolated copy session");
    let cancel = loom_core::CancellationToken::new();
    let _ = &guard;

    assert_eq!(
        driver
            .fs_read(&handle, &ws.path().join("file.txt"), cancel.clone())
            .await
            .unwrap(),
        b"base"
    );
    driver
        .fs_write_atomic(
            &handle,
            &ws.path().join("file.txt"),
            b"change",
            cancel.clone(),
        )
        .await
        .unwrap();
    driver
        .fs_write_atomic(
            &handle,
            &ws.path().join("new.txt"),
            b"added",
            cancel.clone(),
        )
        .await
        .unwrap();
    // Host stays unchanged before apply and protected `.git` is never copied.
    assert_eq!(std::fs::read(ws.path().join("file.txt")).unwrap(), b"base");
    assert!(!ws.path().join("new.txt").exists());

    let diff = driver.diff_workspace(&handle).await.unwrap();
    assert!(diff.contains("M file.txt"), "{diff}");
    assert!(diff.contains("A new.txt"), "{diff}");
    assert!(!diff.contains(".git"), "{diff}");

    // Confirmation is mandatory.
    let err = driver
        .apply_workspace_diff(&handle, ApplyFilter::default())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("confirmation"), "{err}");
    // Concurrent host edit triggers conflict rejection (no force merge).
    std::fs::write(ws.path().join("file.txt"), b"host change").unwrap();
    let err = driver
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
    assert!(!ws.path().join("new.txt").exists());

    // Restoring the host base allows a clean confirmed three-way apply.
    std::fs::write(ws.path().join("file.txt"), b"base").unwrap();
    let applied = driver
        .apply_workspace_diff(
            &handle,
            ApplyFilter {
                paths: Vec::new(),
                confirmed: true,
            },
        )
        .await
        .unwrap();
    assert!(applied.contains("applied file.txt"), "{applied}");
    assert!(applied.contains("applied new.txt"), "{applied}");
    assert_eq!(
        std::fs::read(ws.path().join("file.txt")).unwrap(),
        b"change"
    );
    assert_eq!(std::fs::read(ws.path().join("new.txt")).unwrap(), b"added");
    assert_eq!(
        std::fs::read(ws.path().join(".git/config")).unwrap(),
        b"git-base"
    );
    driver.destroy(&handle).await.unwrap();
    assert_no_managed_container(&session);
}

#[tokio::test]
async fn docker_allowlist_fails_closed_without_egress_bridge() {
    let Some(driver) = docker_or_skip().await else {
        return;
    };
    let ws = tempfile::tempdir().unwrap();
    let session = format!("allowlist-acceptance-{}", std::process::id());
    let _guard = ContainerGuard::new(&session);
    let policy =
        SandboxPolicy::workspace_default(ws.path()).with_network(NetworkPolicy::Allowlist {
            domains: vec!["example.com".into()],
            dynamic_approval: false,
        });
    let err = driver.prepare_session(&session, &policy).await.unwrap_err();
    assert!(matches!(err, SandboxError::Unavailable(_)), "{err}");
    assert!(
        err.to_string().contains("allowlist") || err.to_string().contains("proxy"),
        "{err}"
    );
    assert_no_managed_container(&session);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn docker_overlay_uses_isolated_copy_semantics_on_linux() {
    let Some(driver) = docker_or_skip().await else {
        return;
    };
    let ws = tempfile::tempdir().unwrap();
    std::fs::write(ws.path().join("file.txt"), b"base").unwrap();
    let mut policy = SandboxPolicy::workspace_default(ws.path());
    policy.mount_mode = WorkspaceMountMode::Overlay;
    let session = format!("overlay-acceptance-{}", std::process::id());
    let _guard = ContainerGuard::new(&session);
    let handle = driver
        .prepare_session(&session, &policy)
        .await
        .expect("prepare overlay session (Linux isolated-copy semantics)");
    let cancel = loom_core::CancellationToken::new();
    driver
        .fs_write_atomic(
            &handle,
            &ws.path().join("file.txt"),
            b"overlay-change",
            cancel.clone(),
        )
        .await
        .unwrap();
    assert_eq!(std::fs::read(ws.path().join("file.txt")).unwrap(), b"base");
    assert!(
        driver
            .diff_workspace(&handle)
            .await
            .unwrap()
            .contains("file.txt")
    );
    let applied = driver
        .apply_workspace_diff(
            &handle,
            ApplyFilter {
                paths: Vec::new(),
                confirmed: true,
            },
        )
        .await
        .unwrap();
    assert!(applied.contains("applied file.txt"), "{applied}");
    assert_eq!(
        std::fs::read(ws.path().join("file.txt")).unwrap(),
        b"overlay-change"
    );
    driver.destroy(&handle).await.unwrap();
    assert_no_managed_container(&session);
}

#[cfg(not(target_os = "linux"))]
#[tokio::test]
async fn docker_overlay_fails_closed_on_non_linux() {
    let Some(driver) = docker_or_skip().await else {
        return;
    };
    let ws = tempfile::tempdir().unwrap();
    let mut policy = SandboxPolicy::workspace_default(ws.path());
    policy.mount_mode = WorkspaceMountMode::Overlay;
    let session = format!("overlay-acceptance-{}", std::process::id());
    let _guard = ContainerGuard::new(&session);
    let err = driver.prepare_session(&session, &policy).await.unwrap_err();
    assert!(matches!(err, SandboxError::Unavailable(_)), "{err}");
    assert!(
        err.to_string().contains("overlay") || err.to_string().contains("linux"),
        "{err}"
    );
    assert_no_managed_container(&session);
}
