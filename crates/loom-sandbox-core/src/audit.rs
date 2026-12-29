//! Per-session persistent audit log (`<state_dir>/sandbox/<session_id>/audit.jsonl`).

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::SandboxError;
use crate::policy::{DenyKind, redact_secrets};

/// Audit event kinds persisted for a sandbox session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub timestamp_ms: u64,
    pub session_id: String,
    pub event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<DenyKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl AuditRecord {
    pub fn now(session_id: impl Into<String>, event: impl Into<String>) -> Self {
        Self {
            timestamp_ms: now_ms(),
            session_id: session_id.into(),
            event: event.into(),
            kind: None,
            target: None,
            detail: None,
        }
    }

    pub fn denial(
        session_id: impl Into<String>,
        kind: DenyKind,
        target: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self::now(session_id, "denied")
            .with_kind(kind)
            .with_target(target)
            .with_detail(detail)
    }

    pub fn with_kind(mut self, kind: DenyKind) -> Self {
        self.kind = Some(kind);
        self
    }

    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}

/// Encode a session id into a single injective, safe path component so an
/// adversarial or accidental id can never escape `<state_dir>/sandbox/` and
/// distinct session ids never share an audit file.
pub fn safe_session_component(session_id: &str) -> String {
    if session_id.is_empty() {
        return "%EMPTY".to_string();
    }
    let mut out = String::with_capacity(session_id.len());
    for (index, byte) in session_id.as_bytes().iter().enumerate() {
        let ch = *byte as char;
        if (index == 0 && ch == '.') || (ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_')) {
            if index == 0 && ch == '.' {
                out.push_str("%2E");
            } else {
                out.push(ch);
            }
        } else if ch == '.' {
            out.push('.');
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Append-only JSONL audit log scoped to one session id.
#[derive(Debug)]
pub struct AuditLog {
    session_id: String,
    path: PathBuf,
    lock: Mutex<()>,
}

impl AuditLog {
    /// Create a log for `session_id` under `<state_dir>/sandbox/<session_id>/audit.jsonl`.
    pub fn new(state_dir: impl AsRef<Path>, session_id: impl Into<String>) -> Self {
        let session_id = session_id.into();
        let safe_session = safe_session_component(&session_id);
        let path = state_dir
            .as_ref()
            .join("sandbox")
            .join(safe_session)
            .join("audit.jsonl");
        Self {
            session_id,
            path,
            lock: Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Append one record after redacting sensitive detail text.
    pub fn append(&self, mut record: AuditRecord) -> Result<(), SandboxError> {
        record.session_id = self.session_id.clone();
        record.event = redact_secrets(&record.event);
        if let Some(detail) = record.detail.take() {
            record.detail = Some(redact_secrets(&detail));
        }
        if let Some(target) = record.target.take() {
            record.target = Some(redact_secrets(&target));
        }
        let line = serde_json::to_string(&record)
            .map_err(|err| SandboxError::Execution(format!("serialize audit record: {err}")))?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| SandboxError::Execution("audit log lock poisoned".into()))?;
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                SandboxError::Execution(format!(
                    "create audit directory {}: {err}",
                    parent.display()
                ))
            })?;
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW);
        }
        if fs::symlink_metadata(&self.path).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Err(SandboxError::Execution(format!(
                "refusing to append audit log through symlink {}",
                self.path.display()
            )));
        }
        let mut file = options.open(&self.path).map_err(|err| {
            SandboxError::Execution(format!("open audit log {}: {err}", self.path.display()))
        })?;
        writeln!(file, "{line}")
            .map_err(|err| SandboxError::Execution(format!("write audit log: {err}")))
    }

    /// Read all records for this session. Returns an empty list when absent.
    pub fn read_all(&self) -> Result<Vec<AuditRecord>, SandboxError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| SandboxError::Execution("audit log lock poisoned".into()))?;
        let file = match fs::File::open(&self.path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(SandboxError::Execution(format!(
                    "open audit log {}: {err}",
                    self.path.display()
                )));
            }
        };
        let mut records = Vec::new();
        for line in BufReader::new(file).lines() {
            let line =
                line.map_err(|err| SandboxError::Execution(format!("read audit log: {err}")))?;
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(record) = serde_json::from_str::<AuditRecord>(&line) {
                records.push(record);
            }
        }
        Ok(records)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_and_reads_redacted_records() {
        let tmp = std::env::temp_dir().join(format!(
            "loom-sandbox-audit-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let log = AuditLog::new(&tmp, "sess-1");
        log.append(AuditRecord::denial(
            "ignored",
            DenyKind::Network,
            "api.example.com",
            "TOKEN=super-secret-value",
        ))
        .unwrap();
        let records = log.read_all().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].session_id, "sess-1");
        assert_eq!(records[0].kind, Some(DenyKind::Network));
        assert!(
            !records[0]
                .detail
                .as_deref()
                .unwrap()
                .contains("super-secret-value")
        );
        assert_eq!(log.path(), tmp.join("sandbox/sess-1/audit.jsonl"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn distinct_session_ids_do_not_collide() {
        assert_ne!(safe_session_component("a/b"), safe_session_component("a_b"));
        assert_ne!(
            safe_session_component("../escape"),
            safe_session_component(".._escape")
        );
        assert_ne!(
            safe_session_component(".foo"),
            safe_session_component("_.foo")
        );
        assert_ne!(
            safe_session_component(""),
            safe_session_component("session_")
        );
    }

    #[test]
    fn corrupt_lines_do_not_hide_valid_audit_records() {
        let tmp = std::env::temp_dir().join(format!(
            "loom-sandbox-audit-corrupt-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let log = AuditLog::new(&tmp, "sess-corrupt");
        log.append(AuditRecord::denial(
            "ignored",
            DenyKind::Read,
            "/secret",
            "blocked",
        ))
        .unwrap();
        {
            use std::io::Write;
            let mut file = OpenOptions::new().append(true).open(log.path()).unwrap();
            writeln!(file, "{{not-json").unwrap();
        }
        assert_eq!(log.read_all().unwrap().len(), 1);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn audit_log_refuses_symlink_target() {
        let tmp = std::env::temp_dir().join(format!(
            "loom-sandbox-audit-symlink-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let log = AuditLog::new(&tmp, "sess-symlink");
        std::fs::create_dir_all(log.path().parent().unwrap()).unwrap();
        let target = tmp.join("victim.txt");
        std::fs::write(&target, b"original").unwrap();
        std::os::unix::fs::symlink(&target, log.path()).unwrap();
        let err = log
            .append(AuditRecord::denial(
                "ignored",
                DenyKind::Read,
                "/secret",
                "blocked",
            ))
            .unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        assert_eq!(std::fs::read(&target).unwrap(), b"original");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn session_id_cannot_escape_state_dir() {
        let tmp = std::env::temp_dir().join(format!(
            "loom-sandbox-audit-escape-{}-{}",
            std::process::id(),
            now_ms()
        ));
        for bad in ["../escape", "..", "/absolute", "a/b"] {
            let log = AuditLog::new(&tmp, bad);
            assert!(
                log.path().starts_with(tmp.join("sandbox")),
                "{bad}: {}",
                log.path().display()
            );
            assert_eq!(log.read_all().unwrap().len(), 0);
        }
    }
}
