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
