//! Acceptance tests: symlink escape interception, `.git`/`.loom` write
//! blocking, `~/.ssh` read blocking, search filtering, and fail-closed
//! unavailable drivers.

use std::path::PathBuf;
use std::sync::Arc;

use loom_core::CancellationToken;
use loom_sandbox_core::{AuditLog, MockDriver, SandboxDriver, SandboxError, SandboxPolicy};
use loom_sandbox_loom::{
    SandboxFsBackend, SandboxSearchBackend, SandboxShellBackend, SandboxStats,
};
use loom_tools::fs::{FsBackend, FsWriteOptions};
use loom_tools::search::{GlobRequest, GrepRequest, SearchBackend};
use loom_tools::shell::{ShellBackend, ShellExecOutput, ShellExecRequest};

fn workspace() -> tempfile::TempDir {
    tempfile::tempdir().expect("temp workspace")
}

#[tokio::test]
async fn symlink_escape_is_denied_for_fs_read_and_write() {
    let ws = workspace();
    let outside = workspace();
    let secret = outside.path().join("secret.txt");
    std::fs::write(&secret, b"top secret").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(&secret, ws.path().join("link.txt")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(outside.path(), ws.path().join("dirlink")).unwrap();

    let policy = SandboxPolicy::workspace_default(ws.path());
    let backend = SandboxFsBackend::new(policy);
    let cancel = CancellationToken::new();

    #[cfg(unix)]
    {
        let err = backend
            .read_bytes(&ws.path().join("link.txt"), cancel.clone())
            .await
            .unwrap_err();
        assert!(
            err.message.contains("[sandbox-denied:read]"),
            "unexpected error: {}",
            err.message
        );

        let err = backend
            .read_bytes(&ws.path().join("dirlink/secret.txt"), cancel.clone())
            .await
            .unwrap_err();
        assert!(
            err.message.contains("[sandbox-denied:read]"),
            "{}",
            err.message
        );

        let opts = FsWriteOptions::new(ws.path(), "link.txt");
        let err = backend
            .write_atomic(&ws.path().join("link.txt"), b"pwn", opts, cancel.clone())
            .await
            .unwrap_err();
        assert!(
            err.message.contains("[sandbox-denied:write]"),
            "{}",
            err.message
        );
        assert_eq!(std::fs::read(&secret).unwrap(), b"top secret");
    }
    // Regular files still work through the no-follow opener.
    backend
        .write_atomic(
            &ws.path().join("ok.txt"),
            b"hello",
            FsWriteOptions::new(ws.path(), "ok.txt"),
            cancel.clone(),
        )
        .await
        .unwrap();
    assert_eq!(
        backend
            .read_bytes(&ws.path().join("ok.txt"), cancel)
            .await
            .unwrap(),
        b"hello"
    );
}

#[tokio::test]
async fn git_loom_and_env_writes_are_blocked() {
    let ws = workspace();
    std::fs::create_dir_all(ws.path().join(".git/hooks")).unwrap();
    std::fs::create_dir_all(ws.path().join(".loom")).unwrap();
    let backend = SandboxFsBackend::new(SandboxPolicy::workspace_default(ws.path()));
    let cancel = CancellationToken::new();

    for rel in [
        ".git/hooks/pre-commit",
        ".loom/state.json",
        ".env",
        ".env.local",
    ] {
        let path = ws.path().join(rel);
        let err = backend
            .write_atomic(
                &path,
                b"x",
                FsWriteOptions::new(ws.path(), rel),
                cancel.clone(),
            )
            .await
            .unwrap_err();
        assert!(
            err.message.contains("[sandbox-denied:write]"),
            "{rel}: {}",
            err.message
        );
        assert!(!path.exists(), "{rel} must not be created");
    }
}

#[tokio::test]
async fn ssh_private_paths_are_read_denied() {
    let ws = workspace();
    let policy = SandboxPolicy::workspace_default(ws.path());
    let backend = SandboxFsBackend::new(policy);
    let cancel = CancellationToken::new();
    if let Some(home) = std::env::var_os("HOME") {
        let key = PathBuf::from(home).join(".ssh/id_rsa");
        let err = backend.read_bytes(&key, cancel).await.unwrap_err();
        assert!(
            err.message.contains("[sandbox-denied:read]"),
            "{}",
            err.message
        );
    }
}

#[tokio::test]
async fn read_only_mode_blocks_writes_but_allows_reads() {
    let ws = workspace();
    std::fs::write(ws.path().join("a.txt"), b"abc").unwrap();
    let backend = SandboxFsBackend::new(SandboxPolicy::read_only(ws.path()));
    let cancel = CancellationToken::new();
    assert_eq!(
        backend
            .read_bytes(&ws.path().join("a.txt"), cancel.clone())
            .await
            .unwrap(),
        b"abc"
    );
    let err = backend
        .write_atomic(
            &ws.path().join("b.txt"),
            b"x",
            FsWriteOptions::new(ws.path(), "b.txt"),
            cancel,
        )
        .await
        .unwrap_err();
    assert!(
        err.message.contains("[sandbox-denied:write]"),
        "{}",
        err.message
    );
}

#[tokio::test]
async fn search_backend_skips_symlinks_and_denied_paths() {
    let ws = workspace();
    let outside = workspace();
    std::fs::write(outside.path().join("secret.txt"), b"needle").unwrap();
    std::fs::create_dir_all(ws.path().join(".git")).unwrap();
    std::fs::write(ws.path().join(".git/config"), b"needle").unwrap();
    std::fs::write(ws.path().join("visible.txt"), b"needle here").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        outside.path().join("secret.txt"),
        ws.path().join("escape.txt"),
    )
    .unwrap();

    let stats = Arc::new(SandboxStats::new());
    let backend = SandboxSearchBackend::new(SandboxPolicy::workspace_default(ws.path()))
        .with_stats(Arc::clone(&stats));
    let cancel = CancellationToken::new();

    let result = backend
        .glob(
            GlobRequest {
                root: ws.path().to_path_buf(),
                pattern: "**/*.txt".into(),
                path: None,
            },
            cancel.clone(),
        )
        .await;
    let text = result
        .content
        .iter()
        .map(|c| match c {
            loom_core::ContentBlock::Text { text } => text.clone(),
            _ => String::new(),
        })
        .collect::<String>();
    assert!(text.contains("visible.txt"), "{text}");
    assert!(!text.contains("escape.txt"), "{text}");
    assert!(!text.contains(".git/config"), "{text}");

    let result = backend
        .grep(
            GrepRequest {
                root: ws.path().to_path_buf(),
                pattern: "needle".into(),
                path: None,
                glob: None,
            },
            cancel,
        )
        .await;
    let text = result
        .content
        .iter()
        .map(|c| match c {
            loom_core::ContentBlock::Text { text } => text.clone(),
            _ => String::new(),
        })
        .collect::<String>();
    assert!(text.contains("visible.txt:1:needle here"), "{text}");
    assert!(!text.contains("secret.txt"), "{text}");
    assert!(!text.contains(".git/config"), "{text}");
}

#[cfg(unix)]
#[tokio::test]
async fn write_atomic_preserves_existing_permissions_and_uses_creatable_mode_for_new_files() {
    use std::os::unix::fs::PermissionsExt;

    let ws = workspace();
    let script = ws.path().join("run.sh");
    std::fs::write(&script, b"#!/bin/sh\necho old\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let backend = SandboxFsBackend::new(SandboxPolicy::workspace_default(ws.path()));
    let cancel = CancellationToken::new();
    backend
        .write_atomic(
            &script,
            b"#!/bin/sh\necho new\n",
            FsWriteOptions::new(ws.path(), "run.sh"),
            cancel.clone(),
        )
        .await
        .unwrap();
    let mode = std::fs::metadata(&script).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o755, "existing executable bit must be preserved");

    let fresh = ws.path().join("fresh.txt");
    backend
        .write_atomic(
            &fresh,
            b"new",
            FsWriteOptions::new(ws.path(), "fresh.txt"),
            cancel,
        )
        .await
        .unwrap();
    let fresh_mode = std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        fresh_mode & 0o600,
        0o600,
        "new files must be owner-readable/writable like normal writes"
    );
}

#[tokio::test]
async fn shell_backend_routes_through_driver_and_denials_are_audited() {
    let ws = workspace();
    let state = tempfile::tempdir().unwrap();
    let audit = Arc::new(AuditLog::new(state.path(), "backend-session"));
    let stats = Arc::new(SandboxStats::new());
    let driver = Arc::new(MockDriver::new());
    let policy = SandboxPolicy::workspace_default(ws.path());
    let shell =
        SandboxShellBackend::with_session_id(driver.clone(), policy.clone(), "backend-session")
            .with_audit(Arc::clone(&audit))
            .with_stats(Arc::clone(&stats));

    let mut seen = String::new();
    let mut sink = |_stream, text: &str| seen.push_str(text);
    let outcome = shell
        .exec(
            ShellExecRequest {
                command: "echo hi".into(),
                workdir: ws.path().to_path_buf(),
                timeout: None,
            },
            CancellationToken::new(),
            &mut sink,
        )
        .await
        .unwrap();
    match outcome {
        ShellExecOutput::Exited {
            output, exit_code, ..
        } => {
            assert_eq!(exit_code, Some(0));
            assert!(output.contains("mock-exec: echo hi"));
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
    assert!(seen.contains("mock-exec"));
    assert_eq!(driver.exec_call_count(), 1);

    // Workdir outside scope is denied fail-closed.
    let mut sink = |_stream, _text: &str| {};
    let err = shell
        .exec(
            ShellExecRequest {
                command: "pwd".into(),
                workdir: PathBuf::from("/etc"),
                timeout: None,
            },
            CancellationToken::new(),
            &mut sink,
        )
        .await
        .unwrap_err();
    assert!(err.contains("[sandbox-denied:read]"), "{err}");
    assert_eq!(stats.read(), 1);

    let fs = SandboxFsBackend::new(policy.clone())
        .with_audit(Arc::clone(&audit))
        .with_stats(Arc::clone(&stats));
    let err = fs
        .write_atomic(
            &ws.path().join(".git/HEAD"),
            b"x",
            FsWriteOptions::new(ws.path(), ".git/HEAD"),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(err.message.contains("[sandbox-denied:write]"));
    assert_eq!(stats.write(), 1);
    let records = audit.read_all().unwrap();
    assert!(records.len() >= 2);
    assert!(
        records
            .iter()
            .any(|r| r.target.as_deref().is_some_and(|t| t.contains(".git")))
    );
}

#[tokio::test]
async fn unavailable_driver_is_fail_closed_for_shell() {
    let ws = workspace();
    let driver = Arc::new(MockDriver::unavailable("seatbelt unavailable"));
    let shell = SandboxShellBackend::new(driver, SandboxPolicy::workspace_default(ws.path()));
    let mut sink = |_stream, _text: &str| {};
    let err = shell
        .exec(
            ShellExecRequest {
                command: "echo hi".into(),
                workdir: ws.path().to_path_buf(),
                timeout: None,
            },
            CancellationToken::new(),
            &mut sink,
        )
        .await
        .unwrap_err();
    assert!(err.contains("unavailable"), "{err}");

    let err = MockDriver::unavailable("no driver")
        .prepare_session("s", &SandboxPolicy::workspace_default(ws.path()))
        .await
        .unwrap_err();
    assert!(matches!(err, SandboxError::Unavailable(_)));
}

#[test]
fn stats_footer_format() {
    let stats = SandboxStats::new();
    stats.record(loom_sandbox_core::DenyKind::Read);
    stats.record(loom_sandbox_core::DenyKind::Network);
    assert_eq!(stats.footer_count(), "2 (r:1 w:0 net:1)");
    stats.record(loom_sandbox_core::DenyKind::Escalation);
    assert_eq!(stats.footer_count(), "3 (r:1 w:0 net:1 other:1)");
}

#[tokio::test]
async fn symlink_read_denial_records_stats_and_audit_log() {
    let ws = workspace();
    let outside = workspace();
    let secret = outside.path().join("secret.txt");
    std::fs::write(&secret, b"top secret").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&secret, ws.path().join("link.txt")).unwrap();

    let state = tempfile::tempdir().unwrap();
    let audit = Arc::new(AuditLog::new(state.path(), "symlink-session"));
    let stats = Arc::new(SandboxStats::new());
    let backend = SandboxFsBackend::new(SandboxPolicy::workspace_default(ws.path()))
        .with_audit(Arc::clone(&audit))
        .with_stats(Arc::clone(&stats));

    #[cfg(unix)]
    {
        let err = backend
            .read_bytes(&ws.path().join("link.txt"), CancellationToken::new())
            .await
            .unwrap_err();
        assert!(
            err.message.contains("[sandbox-denied:read]"),
            "{}",
            err.message
        );
        assert_eq!(stats.read(), 1);
        let records = audit.read_all().unwrap();
        assert!(
            records
                .iter()
                .any(|r| r.kind == Some(loom_sandbox_core::DenyKind::Read))
        );
    }
}

#[tokio::test]
async fn danger_full_access_mock_session_is_unrestricted() {
    let ws = workspace();
    let driver = MockDriver::new();
    let policy = SandboxPolicy::danger_full_access(ws.path());
    let handle = driver.prepare_session("danger", &policy).await.unwrap();
    let cancel = CancellationToken::new();
    driver
        .fs_write_atomic(
            &handle,
            PathBuf::from("/tmp/loom-sandbox-danger-test").as_path(),
            b"x",
            cancel.clone(),
        )
        .await
        .unwrap();
    assert_eq!(
        driver
            .fs_read(
                &handle,
                PathBuf::from("/tmp/loom-sandbox-danger-test").as_path(),
                cancel
            )
            .await
            .unwrap(),
        b"x"
    );
}

#[tokio::test]
async fn symlinks_inside_workspace_cannot_retarget_protected_paths() {
    let ws = workspace();
    #[cfg(unix)]
    {
        std::fs::create_dir_all(ws.path().join(".real_git/hooks")).unwrap();
        std::os::unix::fs::symlink(ws.path().join(".real_git"), ws.path().join(".git")).unwrap();
        std::fs::write(ws.path().join("real.txt"), b"real").unwrap();
        std::os::unix::fs::symlink(ws.path().join("real.txt"), ws.path().join("link.txt")).unwrap();
    }
    let backend = SandboxFsBackend::new(SandboxPolicy::workspace_default(ws.path()));
    let cancel = CancellationToken::new();
    #[cfg(unix)]
    {
        let err = backend
            .write_atomic(
                &ws.path().join(".git/hooks/pre-commit"),
                b"pwn",
                FsWriteOptions::new(ws.path(), ".git/hooks/pre-commit"),
                cancel.clone(),
            )
            .await
            .unwrap_err();
        assert!(
            err.message.contains("[sandbox-denied:write]"),
            "{}",
            err.message
        );
        assert!(!ws.path().join(".real_git/hooks/pre-commit").exists());

        let err = backend
            .write_atomic(
                &ws.path().join(".real_git/hooks/pre-commit"),
                b"pwn",
                FsWriteOptions::new(ws.path(), ".real_git/hooks/pre-commit"),
                cancel.clone(),
            )
            .await
            .unwrap_err();
        assert!(
            err.message.contains("[sandbox-denied:write]"),
            "resolved symlink target of a protected path must stay protected: {}",
            err.message
        );
        assert!(!ws.path().join(".real_git/hooks/pre-commit").exists());

        let err = backend
            .read_bytes(&ws.path().join("link.txt"), cancel.clone())
            .await
            .unwrap_err();
        assert!(
            err.message.contains("[sandbox-denied:read]"),
            "{}",
            err.message
        );
    }
}

#[tokio::test]
async fn base_tools_config_without_session_installs_fail_closed_shell() {
    let ws = workspace();
    let state = workspace();
    let policy = SandboxPolicy::workspace_default(ws.path());
    let audit = Arc::new(AuditLog::new(state.path(), "base-tools"));
    let stats = Arc::new(SandboxStats::new());
    let config = loom_sandbox_loom::sandbox_base_tools_config(policy, stats, audit);
    let shell = config.shell_backend.clone().expect("shell backend");
    let mut sink = |_stream, _text: &str| {};
    let err = shell
        .exec(
            ShellExecRequest {
                command: "echo host".into(),
                workdir: ws.path().to_path_buf(),
                timeout: None,
            },
            CancellationToken::new(),
            &mut sink,
        )
        .await
        .unwrap_err();
    assert!(err.contains("unavailable"), "{err}");
}

#[cfg(unix)]
#[tokio::test]
async fn search_rejects_symlinked_search_root() {
    let ws = workspace();
    let outside = workspace();
    std::fs::write(outside.path().join("secret.txt"), b"needle").unwrap();
    std::os::unix::fs::symlink(outside.path(), ws.path().join("escape-dir")).unwrap();
    let backend = SandboxSearchBackend::new(SandboxPolicy::workspace_default(ws.path()));
    let result = backend
        .glob(
            GlobRequest {
                root: ws.path().to_path_buf(),
                pattern: "**/*.txt".into(),
                path: Some("escape-dir".into()),
            },
            CancellationToken::new(),
        )
        .await;
    let text = result
        .content
        .iter()
        .map(|c| match c {
            loom_core::ContentBlock::Text { text } => text.clone(),
            _ => String::new(),
        })
        .collect::<String>();
    assert!(text.contains("[sandbox-denied:read]"), "{text}");
    assert!(!text.contains("secret.txt"), "{text}");
}

#[cfg(unix)]
#[tokio::test]
async fn shell_rejects_symlinked_workdir() {
    let ws = workspace();
    let outside = workspace();
    std::os::unix::fs::symlink(outside.path(), ws.path().join("linked-workdir")).unwrap();
    let driver = Arc::new(MockDriver::new());
    let shell = SandboxShellBackend::with_session_id(
        driver,
        SandboxPolicy::workspace_default(ws.path()),
        "symlink-workdir",
    );
    let mut sink = |_stream, _text: &str| {};
    let err = shell
        .exec(
            ShellExecRequest {
                command: "pwd".into(),
                workdir: ws.path().join("linked-workdir"),
                timeout: None,
            },
            CancellationToken::new(),
            &mut sink,
        )
        .await
        .unwrap_err();
    assert!(err.contains("[sandbox-denied:read]"), "{err}");
}

#[tokio::test]
async fn container_style_driver_routes_file_and_search_backends_through_driver() {
    let ws = workspace();
    std::fs::create_dir_all(ws.path().join("sub")).unwrap();
    let state = workspace();
    let driver = Arc::new(MockDriver::new().with_driver_filesystem(true));
    let policy = SandboxPolicy::workspace_default(ws.path());
    let session = loom_sandbox_loom::SandboxSession::start(
        driver.clone(),
        policy,
        state.path(),
        "driver-fs-session",
    )
    .await
    .unwrap();
    let config = session.base_tools_config();
    let file_backend = config.file_backend.clone().expect("file backend");
    let target = ws.path().join("sub/a.txt");
    file_backend
        .write_atomic(
            &target,
            b"isolated-bytes",
            FsWriteOptions::new(ws.path(), "sub/a.txt"),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(
        !target.exists(),
        "container-style FS backend must not write the host workspace directly"
    );
    assert_eq!(
        file_backend
            .read_bytes(&target, CancellationToken::new())
            .await
            .unwrap(),
        b"isolated-bytes"
    );

    let canonical_ws = std::fs::canonicalize(ws.path()).unwrap();
    driver.seed_file(
        "driver-fs-session",
        canonical_ws.join("sub/found.txt"),
        b"needle",
    );
    let search_backend = config.search_backend.clone().expect("search backend");
    let result = search_backend
        .glob(
            GlobRequest {
                root: ws.path().to_path_buf(),
                pattern: "**/*.txt".into(),
                path: None,
            },
            CancellationToken::new(),
        )
        .await;
    let text = result
        .content
        .iter()
        .map(|c| match c {
            loom_core::ContentBlock::Text { text } => text.clone(),
            _ => String::new(),
        })
        .collect::<String>();
    assert!(text.contains("sub/found.txt"), "{text}");
    // MockDriver stores the seeded file in its isolated filesystem, so host
    // search would have returned "No files found".
    assert!(text.contains("sub/a.txt"), "{text}");
    session.destroy().await.unwrap();
}

#[tokio::test]
async fn search_backend_honors_request_root_within_extra_read_scope() {
    let ws = workspace();
    let extra = workspace();
    std::fs::write(ws.path().join("workspace.txt"), b"needle workspace").unwrap();
    std::fs::write(extra.path().join("extra.txt"), b"needle extra").unwrap();
    let policy = SandboxPolicy::workspace_default(ws.path())
        .with_extra_read_path(extra.path().to_path_buf());
    let backend = SandboxSearchBackend::new(policy);
    let cancel = CancellationToken::new();

    let result = backend
        .glob(
            GlobRequest {
                root: extra.path().to_path_buf(),
                pattern: "*.txt".into(),
                path: None,
            },
            cancel.clone(),
        )
        .await;
    let text = result
        .content
        .iter()
        .map(|c| match c {
            loom_core::ContentBlock::Text { text } => text.clone(),
            _ => String::new(),
        })
        .collect::<String>();
    assert!(text.contains("extra.txt"), "{text}");
    assert!(!text.contains("workspace.txt"), "{text}");

    let result = backend
        .grep(
            GrepRequest {
                root: extra.path().to_path_buf(),
                pattern: "needle".into(),
                path: None,
                glob: None,
            },
            cancel,
        )
        .await;
    let text = result
        .content
        .iter()
        .map(|c| match c {
            loom_core::ContentBlock::Text { text } => text.clone(),
            _ => String::new(),
        })
        .collect::<String>();
    assert!(text.contains("needle extra"), "{text}");
    assert!(!text.contains("needle workspace"), "{text}");
}

#[tokio::test]
async fn fs_backend_can_read_extra_write_paths() {
    let ws = workspace();
    let extra = workspace();
    let target = extra.path().join("cache.txt");
    let policy = SandboxPolicy::workspace_default(ws.path())
        .with_extra_write_path(extra.path().to_path_buf());
    let backend = SandboxFsBackend::new(policy);
    let cancel = CancellationToken::new();
    backend
        .write_atomic(
            &target,
            b"cached",
            FsWriteOptions::new(ws.path(), "cache.txt"),
            cancel.clone(),
        )
        .await
        .unwrap();
    assert_eq!(
        backend.read_bytes(&target, cancel).await.unwrap(),
        b"cached"
    );
}

#[tokio::test]
async fn nested_git_writes_are_blocked_by_host_fs_backend() {
    let ws = workspace();
    std::fs::create_dir_all(ws.path().join("sub/.git/hooks")).unwrap();
    let backend = SandboxFsBackend::new(SandboxPolicy::workspace_default(ws.path()));
    let err = backend
        .write_atomic(
            &ws.path().join("sub/.git/hooks/pre-commit"),
            b"x",
            FsWriteOptions::new(ws.path(), "sub/.git/hooks/pre-commit"),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(err.message.contains("[sandbox-denied:write]"), "{err:?}");
}

#[tokio::test]
async fn driver_search_backend_rejects_symlinked_search_root() {
    let ws = workspace();
    let state = workspace();
    let driver = Arc::new(MockDriver::new().with_driver_filesystem(true));
    let policy = SandboxPolicy::workspace_default(ws.path());
    let session = loom_sandbox_loom::SandboxSession::start(
        driver.clone(),
        policy,
        state.path(),
        "driver-search-symlink",
    )
    .await
    .unwrap();
    let canonical_ws = std::fs::canonicalize(ws.path()).unwrap();
    let link = canonical_ws.join("linkdir");
    driver.seed_file("driver-search-symlink", canonical_ws.join("a.txt"), b"x");
    driver.seed_symlink("driver-search-symlink", &link);
    let search = session
        .base_tools_config()
        .search_backend
        .expect("search backend");
    let result = search
        .glob(
            GlobRequest {
                root: ws.path().to_path_buf(),
                pattern: "**/*.txt".into(),
                path: Some("linkdir".into()),
            },
            CancellationToken::new(),
        )
        .await;
    let text = result
        .content
        .iter()
        .map(|c| match c {
            loom_core::ContentBlock::Text { text } => text.clone(),
            _ => String::new(),
        })
        .collect::<String>();
    assert!(text.contains("[sandbox-denied:read]"), "{text}");
    session.destroy().await.unwrap();
}

#[tokio::test]
async fn escalated_single_command_runs_on_host_outside_sandbox_scope() {
    let ws = workspace();
    let outside = workspace();
    let state = workspace();
    let driver: Arc<dyn SandboxDriver> = Arc::new(MockDriver::new());
    let audit = Arc::new(AuditLog::new(state.path(), "escalation-exec"));
    let stats = Arc::new(SandboxStats::new());
    let shell = Arc::new(
        SandboxShellBackend::with_session_id(
            driver,
            SandboxPolicy::workspace_default(ws.path()),
            "escalation-exec",
        )
        .with_audit(Arc::clone(&audit))
        .with_stats(Arc::clone(&stats)),
    );
    let cancel = CancellationToken::new();
    fn sink(_stream: loom_tools::shell::ShellStream, _text: &str) {}
    let mut sink = sink;

    let request = ShellExecRequest {
        command: "pwd".into(),
        workdir: outside.path().to_path_buf(),
        timeout: None,
    };

    // Sandboxed path rejects workdir outside the workspace scope.
    let err = shell
        .exec(request.clone(), cancel.clone(), &mut sink)
        .await
        .unwrap_err();
    assert!(err.contains("[sandbox-denied:read]"), "{err}");

    // Explicit single-command escalation ticket executes on the host once.
    let ticket = shell
        .approve_escalation_once(&request, "UNSANDBOXED user approved once")
        .unwrap();
    let output = shell
        .exec_unsandboxed_once(ticket, request.clone(), cancel.clone(), &mut sink)
        .await
        .unwrap();
    match output {
        ShellExecOutput::Exited {
            output, exit_code, ..
        } => {
            assert_eq!(exit_code, Some(0), "{output}");
            let printed = std::fs::canonicalize(output.trim()).unwrap();
            assert_eq!(printed, std::fs::canonicalize(outside.path()).unwrap());
        }
        other => panic!("unexpected outcome: {other:?}"),
    }

    // Subsequent commands without a ticket remain sandboxed.
    let err = shell
        .exec_with_escalation(request, None, cancel, &mut sink)
        .await
        .unwrap_err();
    assert!(err.contains("[sandbox-denied:read]"), "{err}");

    let records = audit.read_all().unwrap();
    assert!(
        records
            .iter()
            .any(|r| r.event == "escalation_approved_once" && r.kind.is_some()),
        "{records:?}"
    );
    assert!(
        records
            .iter()
            .any(|r| r.event == "escalation_executed" && r.kind.is_some()),
        "{records:?}"
    );
}

#[tokio::test]
async fn escalation_ticket_fails_closed_on_missing_marker_mismatch_and_wrong_backend() {
    let ws = workspace();
    let outside = workspace();
    let other_dir = workspace();
    let state = workspace();
    let driver: Arc<dyn SandboxDriver> = Arc::new(MockDriver::new());
    let audit = Arc::new(AuditLog::new(state.path(), "escalation-guards"));
    let stats = Arc::new(SandboxStats::new());
    let shell = Arc::new(
        SandboxShellBackend::with_session_id(
            Arc::clone(&driver),
            SandboxPolicy::workspace_default(ws.path()),
            "escalation-guards",
        )
        .with_audit(Arc::clone(&audit))
        .with_stats(Arc::clone(&stats)),
    );
    let other_shell = Arc::new(SandboxShellBackend::with_session_id(
        driver,
        SandboxPolicy::workspace_default(ws.path()),
        "escalation-guards",
    ));
    let cancel = CancellationToken::new();
    fn sink(_stream: loom_tools::shell::ShellStream, _text: &str) {}
    let mut sink = sink;

    let req = ShellExecRequest {
        command: "pwd".into(),
        workdir: outside.path().to_path_buf(),
        timeout: None,
    };

    // Missing UNSANDBOXED marker fails closed.
    let err = shell
        .approve_escalation_once(&req, "ordinary approval")
        .unwrap_err();
    assert!(err.contains("[sandbox-denied:escalation]"), "{err}");
    assert_eq!(stats.other(), 1);

    // Mismatched command fails closed and burns the ticket.
    let ticket = shell
        .approve_escalation_once(&req, "UNSANDBOXED once")
        .unwrap();
    let wrong_cmd = ShellExecRequest {
        command: "id".into(),
        workdir: outside.path().to_path_buf(),
        timeout: None,
    };
    let err = shell
        .exec_unsandboxed_once(ticket, wrong_cmd, cancel.clone(), &mut sink)
        .await
        .unwrap_err();
    assert!(err.contains("[sandbox-denied:escalation]"), "{err}");
    assert_eq!(stats.other(), 2);

    // Mismatched workdir fails closed and burns the ticket.
    let ticket = shell
        .approve_escalation_once(&req, "UNSANDBOXED once")
        .unwrap();
    let wrong_dir = ShellExecRequest {
        command: "pwd".into(),
        workdir: other_dir.path().to_path_buf(),
        timeout: None,
    };
    let err = shell
        .exec_unsandboxed_once(ticket, wrong_dir, cancel.clone(), &mut sink)
        .await
        .unwrap_err();
    assert!(err.contains("[sandbox-denied:escalation]"), "{err}");
    assert_eq!(stats.other(), 3);

    // Ticket issued for one backend instance is rejected by another, even with
    // the same session id.
    let ticket = other_shell
        .approve_escalation_once(&req, "UNSANDBOXED once")
        .unwrap();
    let err = shell
        .exec_unsandboxed_once(ticket, req.clone(), cancel.clone(), &mut sink)
        .await
        .unwrap_err();
    assert!(err.contains("[sandbox-denied:escalation]"), "{err}");
    assert_eq!(stats.other(), 4);

    // exec_with_escalation(Some(ticket)) runs the approved command once.
    let ticket = shell
        .approve_escalation_once(&req, "UNSANDBOXED once")
        .unwrap();
    let output = shell
        .exec_with_escalation(req, Some(ticket), cancel, &mut sink)
        .await
        .unwrap();
    assert!(matches!(
        output,
        ShellExecOutput::Exited {
            exit_code: Some(0),
            ..
        }
    ));
}
