//! End-to-end CLI checks for output rendering and explicit configuration flags.

use std::process::Command;

#[test]
fn command_output_is_streamed_once() {
    let ws = tempfile::tempdir().unwrap();
    let mut args: Vec<String> = vec![
        "--sandbox-workspace".into(),
        ws.path().display().to_string(),
    ];
    #[cfg(target_os = "macos")]
    args.extend(["--sandbox-driver".into(), "seatbelt".into()]);
    #[cfg(target_os = "linux")]
    {
        if std::process::Command::new("bwrap")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        args.extend(["--sandbox-driver".into(), "bwrap".into()]);
    }
    args.extend(["--".into(), "echo hello".into()]);
    let output = Command::new(env!("CARGO_BIN_EXE_loom-sandbox"))
        .args(&args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout, "hello\n",
        "stdout must not be printed twice: {stdout:?}"
    );
}

#[test]
fn missing_config_value_is_rejected() {
    let output = Command::new(env!("CARGO_BIN_EXE_loom-sandbox"))
        .arg("--sandbox-config")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn thin_cli_delegates_help_to_coding_agent() {
    let output = Command::new(env!("CARGO_BIN_EXE_loom-sandbox"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("--workspace") || combined.contains("-p") || combined.contains("Usage"),
        "expected coding-agent CLI help output: {combined}"
    );
}

#[test]
fn thin_cli_rejects_escalate_without_separator_command() {
    let output = Command::new(env!("CARGO_BIN_EXE_loom-sandbox"))
        .args(["--sandbox-escalate", "--sandbox-confirm", "-p", "hi"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--sandbox-escalate"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
