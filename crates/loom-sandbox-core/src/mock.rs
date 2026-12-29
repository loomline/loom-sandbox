//! In-memory mock driver used by acceptance tests and host integrations.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;

use crate::driver::{
    ExecEvent, ExecOutcome, ExecSpec, FsMetadata, SandboxDriver, SandboxHandle, SearchMatch,
    SearchQuery, TaskHandle, TaskSpec,
};
use crate::error::SandboxError;
use crate::policy::{DenyKind, SandboxPolicy, normalize_lexical};

struct MockSession {
    policy: SandboxPolicy,
    files: BTreeMap<PathBuf, Vec<u8>>,
    symlinks: std::collections::BTreeSet<PathBuf>,
}

/// In-memory fail-closed sandbox driver for tests and host dry-runs.
pub struct MockDriver {
    available: bool,
    unavailable_reason: Option<String>,
    filesystem_via_driver: bool,
    sessions: Mutex<HashMap<String, MockSession>>,
    network_allowlists: Mutex<HashMap<String, Vec<String>>>,
    scripted_exec: Mutex<VecDeque<Result<ExecOutcome, SandboxError>>>,
    exec_calls: AtomicUsize,
}

impl std::fmt::Debug for MockDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockDriver")
            .field("available", &self.available)
            .finish()
    }
}

impl Default for MockDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl MockDriver {
    pub fn new() -> Self {
        Self {
            available: true,
            unavailable_reason: None,
            filesystem_via_driver: false,
            sessions: Mutex::new(HashMap::new()),
            network_allowlists: Mutex::new(HashMap::new()),
            scripted_exec: Mutex::new(VecDeque::new()),
            exec_calls: AtomicUsize::new(0),
        }
    }

    /// Mark this mock as owning an isolated filesystem (container-style driver).
    pub fn with_driver_filesystem(mut self, enabled: bool) -> Self {
        self.filesystem_via_driver = enabled;
        self
    }

    /// Build a driver that fails closed for every `prepare_session` call.
    pub fn unavailable(reason: impl Into<String>) -> Self {
        let mut driver = Self::new();
        driver.available = false;
        driver.unavailable_reason = Some(reason.into());
        driver
    }

    /// Queue a scripted exec outcome (or error) for the next `exec` call.
    pub fn push_exec_result(&self, result: Result<ExecOutcome, SandboxError>) {
        self.scripted_exec
            .lock()
            .expect("scripted exec lock")
            .push_back(result);
    }

    pub fn exec_call_count(&self) -> usize {
        self.exec_calls.load(Ordering::SeqCst)
    }

    pub fn session_policy(&self, session_id: &str) -> Option<SandboxPolicy> {
        self.sessions
            .lock()
            .expect("sessions lock")
            .get(session_id)
            .map(|session| session.policy.clone())
    }

    pub fn network_allowlist(&self, session_id: &str) -> Vec<String> {
        self.network_allowlists
            .lock()
            .expect("allowlist lock")
            .get(session_id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn seed_symlink(&self, session_id: &str, path: impl Into<PathBuf>) {
        if let Some(session) = self
            .sessions
            .lock()
            .expect("sessions lock")
            .get_mut(session_id)
        {
            session.symlinks.insert(normalize_lexical(&path.into()));
        }
    }

    pub fn seed_file(&self, session_id: &str, path: impl Into<PathBuf>, bytes: impl Into<Vec<u8>>) {
        if let Some(session) = self
            .sessions
            .lock()
            .expect("sessions lock")
            .get_mut(session_id)
        {
            session
                .files
                .insert(normalize_lexical(&path.into()), bytes.into());
        }
    }

    fn with_session<T>(
        &self,
        handle: &SandboxHandle,
        f: impl FnOnce(&mut MockSession) -> Result<T, SandboxError>,
    ) -> Result<T, SandboxError> {
        if !self.available {
            return Err(SandboxError::Unavailable(
                self.unavailable_reason
                    .clone()
                    .unwrap_or_else(|| "mock driver unavailable".into()),
            ));
        }
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| SandboxError::Execution("mock session lock poisoned".into()))?;
        let session = guard.get_mut(&handle.session_id).ok_or_else(|| {
            SandboxError::Execution(format!("unknown sandbox session {}", handle.session_id))
        })?;
        f(session)
    }
}

#[async_trait]
impl SandboxDriver for MockDriver {
    fn name(&self) -> &'static str {
        "mock"
    }

    fn filesystem_via_driver(&self) -> bool {
        self.filesystem_via_driver
    }

    async fn probe(&self) -> Result<(), SandboxError> {
        if self.available {
            Ok(())
        } else {
            Err(SandboxError::Unavailable(
                self.unavailable_reason
                    .clone()
                    .unwrap_or_else(|| "mock driver unavailable".into()),
            ))
        }
    }

    async fn prepare_session(
        &self,
        session_id: &str,
        policy: &SandboxPolicy,
    ) -> Result<SandboxHandle, SandboxError> {
        if !self.available {
            return Err(SandboxError::Unavailable(
                self.unavailable_reason
                    .clone()
                    .unwrap_or_else(|| "mock driver unavailable".into()),
            ));
        }
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| SandboxError::Execution("mock session lock poisoned".into()))?;
        guard.insert(
            session_id.to_string(),
            MockSession {
                policy: policy.clone(),
                files: BTreeMap::new(),
                symlinks: std::collections::BTreeSet::new(),
            },
        );
        Ok(SandboxHandle {
            session_id: session_id.to_string(),
            driver_name: self.name().to_string(),
        })
    }

    async fn exec(
        &self,
        handle: &SandboxHandle,
        spec: ExecSpec,
        cancel: loom_core::CancellationToken,
        on_output: &mut (dyn FnMut(ExecEvent) + Send),
    ) -> Result<ExecOutcome, SandboxError> {
        if !self.available {
            return Err(SandboxError::Unavailable(
                self.unavailable_reason
                    .clone()
                    .unwrap_or_else(|| "mock driver unavailable".into()),
            ));
        }
        if cancel.is_cancelled() {
            return Ok(ExecOutcome {
                cancelled: true,
                ..ExecOutcome::default()
            });
        }
        self.exec_calls.fetch_add(1, Ordering::SeqCst);
        // Ensure the session exists and the workdir stays inside policy scope.
        let workdir = normalize_lexical(&spec.workdir);
        self.with_session(handle, |session| {
            if !spec.workdir.as_os_str().is_empty() {
                session
                    .policy
                    .check_read(&workdir)
                    .map_err(|(kind, hint)| {
                        SandboxError::denied(kind, workdir.display().to_string(), hint)
                    })?;
            }
            Ok(())
        })?;
        let outcome = self
            .scripted_exec
            .lock()
            .map_err(|_| SandboxError::Execution("mock exec lock poisoned".into()))?
            .pop_front()
            .unwrap_or_else(|| {
                let stdout = format!("mock-exec: {}\n", spec.command);
                Ok(ExecOutcome {
                    stdout,
                    exit_code: Some(0),
                    ..ExecOutcome::default()
                })
            })?;
        if !outcome.stdout.is_empty() {
            on_output(ExecEvent::Stdout(outcome.stdout.clone()));
        }
        if !outcome.stderr.is_empty() {
            on_output(ExecEvent::Stderr(outcome.stderr.clone()));
        }
        Ok(outcome)
    }

    async fn spawn_task(
        &self,
        handle: &SandboxHandle,
        spec: TaskSpec,
    ) -> Result<TaskHandle, SandboxError> {
        self.with_session(handle, |_| Ok(()))?;
        Ok(TaskHandle { id: spec.id })
    }

    async fn fs_read(
        &self,
        handle: &SandboxHandle,
        path: &Path,
        cancel: loom_core::CancellationToken,
    ) -> Result<Vec<u8>, SandboxError> {
        if cancel.is_cancelled() {
            return Err(SandboxError::Execution("read cancelled".into()));
        }
        let path = normalize_lexical(path);
        self.with_session(handle, |session| {
            session.policy.check_read(&path).map_err(|(kind, hint)| {
                SandboxError::denied(kind, path.display().to_string(), hint)
            })?;
            session.files.get(&path).cloned().ok_or_else(|| {
                SandboxError::execution(format!("path not found: {}", path.display()))
            })
        })
    }

    async fn fs_write_atomic(
        &self,
        handle: &SandboxHandle,
        path: &Path,
        bytes: &[u8],
        cancel: loom_core::CancellationToken,
    ) -> Result<(), SandboxError> {
        if cancel.is_cancelled() {
            return Err(SandboxError::Execution("write cancelled".into()));
        }
        let path = normalize_lexical(path);
        self.with_session(handle, |session| {
            session.policy.check_write(&path).map_err(|(kind, hint)| {
                SandboxError::denied(kind, path.display().to_string(), hint)
            })?;
            session.files.insert(path.clone(), bytes.to_vec());
            Ok(())
        })
    }

    async fn fs_metadata(
        &self,
        handle: &SandboxHandle,
        path: &Path,
        cancel: loom_core::CancellationToken,
    ) -> Result<FsMetadata, SandboxError> {
        if cancel.is_cancelled() {
            return Err(SandboxError::Execution("metadata cancelled".into()));
        }
        let path = normalize_lexical(path);
        self.with_session(handle, |session| {
            session.policy.check_read(&path).map_err(|(kind, hint)| {
                SandboxError::denied(kind, path.display().to_string(), hint)
            })?;
            if session.symlinks.contains(&path) {
                return Ok(FsMetadata {
                    len: 0,
                    is_file: false,
                    is_dir: false,
                    is_symlink: true,
                });
            }
            if let Some(bytes) = session.files.get(&path) {
                return Ok(FsMetadata {
                    len: bytes.len() as u64,
                    is_file: true,
                    is_dir: false,
                    is_symlink: false,
                });
            }
            let is_dir = session
                .files
                .keys()
                .any(|candidate| candidate.starts_with(&path) && candidate != &path);
            if is_dir {
                return Ok(FsMetadata {
                    len: 0,
                    is_file: false,
                    is_dir: true,
                    is_symlink: false,
                });
            }
            Err(SandboxError::execution(format!(
                "path not found: {}",
                path.display()
            )))
        })
    }

    async fn fs_search(
        &self,
        handle: &SandboxHandle,
        query: SearchQuery,
        cancel: loom_core::CancellationToken,
    ) -> Result<Vec<SearchMatch>, SandboxError> {
        if cancel.is_cancelled() {
            return Err(SandboxError::Execution("search cancelled".into()));
        }
        self.with_session(handle, |session| {
            let mut matches = Vec::new();
            match query {
                SearchQuery::Glob {
                    root,
                    pattern,
                    path,
                } => {
                    let base = resolve_mock_path(
                        &session.policy.workspace_root,
                        root.as_path(),
                        path.as_deref(),
                    );
                    session.policy.check_read(&base).map_err(|(kind, hint)| {
                        SandboxError::denied(kind, base.display().to_string(), hint)
                    })?;
                    for file in session.files.keys() {
                        if session.policy.is_read_denied(file) || !file.starts_with(&base) {
                            continue;
                        }
                        let relative = file
                            .strip_prefix(&base)
                            .unwrap_or(file)
                            .to_string_lossy()
                            .replace('\\', "/");
                        if glob_match(&pattern, &relative) {
                            matches.push(SearchMatch {
                                path: file.display().to_string(),
                                line_number: None,
                                line: None,
                            });
                        }
                    }
                }
                SearchQuery::Grep {
                    root,
                    pattern,
                    path,
                    glob,
                } => {
                    let base = resolve_mock_path(
                        &session.policy.workspace_root,
                        root.as_path(),
                        path.as_deref(),
                    );
                    session.policy.check_read(&base).map_err(|(kind, hint)| {
                        SandboxError::denied(kind, base.display().to_string(), hint)
                    })?;
                    for (file, bytes) in &session.files {
                        if session.policy.is_read_denied(file) || !file.starts_with(&base) {
                            continue;
                        }
                        if let Some(glob_pattern) = &glob {
                            let relative = file
                                .strip_prefix(&base)
                                .unwrap_or(file)
                                .to_string_lossy()
                                .replace('\\', "/");
                            if !glob_match(glob_pattern, &relative) {
                                continue;
                            }
                        }
                        let text = String::from_utf8_lossy(bytes);
                        for (index, line) in text.lines().enumerate() {
                            if line.contains(&pattern) {
                                matches.push(SearchMatch {
                                    path: file.display().to_string(),
                                    line_number: Some((index + 1) as u64),
                                    line: Some(line.to_string()),
                                });
                            }
                        }
                    }
                }
            }
            Ok(matches)
        })
    }

    async fn set_network_allowlist(
        &self,
        handle: &SandboxHandle,
        domains: &[String],
    ) -> Result<(), SandboxError> {
        self.with_session(handle, |_| Ok(()))?;
        self.network_allowlists
            .lock()
            .map_err(|_| SandboxError::execution("mock allowlist lock poisoned"))?
            .insert(handle.session_id.clone(), domains.to_vec());
        Ok(())
    }

    async fn destroy(&self, handle: &SandboxHandle) -> Result<(), SandboxError> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| SandboxError::Execution("mock session lock poisoned".into()))?;
        guard.remove(&handle.session_id);
        self.network_allowlists
            .lock()
            .map_err(|_| SandboxError::execution("mock allowlist lock poisoned"))?
            .remove(&handle.session_id);
        Ok(())
    }
}

fn resolve_mock_path(root: &Path, request_root: &Path, path: Option<&str>) -> PathBuf {
    let base = match path {
        Some(path) => {
            let candidate = Path::new(path);
            if candidate.is_absolute() {
                candidate.to_path_buf()
            } else {
                request_root.join(candidate)
            }
        }
        None => request_root.to_path_buf(),
    };
    if base == Path::new("") {
        root.to_path_buf()
    } else {
        normalize_lexical(&base)
    }
}

/// Minimal glob matcher supporting `*`, `**` and `?`.
pub fn glob_match(pattern: &str, candidate: &str) -> bool {
    fn inner(pattern: &[u8], candidate: &[u8]) -> bool {
        if pattern.is_empty() {
            return candidate.is_empty();
        }
        match pattern[0] {
            b'*' => {
                if pattern.get(1) == Some(&b'*') {
                    let rest = &pattern[2..];
                    if rest.first() == Some(&b'/') && inner(&rest[1..], candidate) {
                        return true;
                    }
                    if rest.is_empty() {
                        return true;
                    }
                    for index in 0..=candidate.len() {
                        if inner(rest, &candidate[index..]) {
                            return true;
                        }
                    }
                    false
                } else {
                    let rest = &pattern[1..];
                    for index in 0..=candidate.len() {
                        if inner(rest, &candidate[index..]) {
                            return true;
                        }
                    }
                    false
                }
            }
            b'?' => !candidate.is_empty() && inner(&pattern[1..], &candidate[1..]),
            other => {
                !candidate.is_empty()
                    && candidate[0] == other
                    && inner(&pattern[1..], &candidate[1..])
            }
        }
    }
    inner(pattern.as_bytes(), candidate.as_bytes())
}

/// Helper to construct a structured denial for tests.
pub fn read_denied(path: &Path, hint: impl Into<String>) -> SandboxError {
    SandboxError::denied(DenyKind::Read, path.display().to_string(), hint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{
        EnvPolicy, NetworkPolicy, ResourceLimits, SandboxMode, WorkspaceMountMode,
    };

    fn policy(root: &Path) -> SandboxPolicy {
        SandboxPolicy {
            mode: SandboxMode::WorkspaceWrite,
            workspace_root: root.to_path_buf(),
            mount_mode: WorkspaceMountMode::BindMount,
            extra_read_paths: Vec::new(),
            extra_write_paths: Vec::new(),
            deny_read_paths: Vec::new(),
            deny_write_paths: vec![root.join(".git")],
            network: NetworkPolicy::Deny,
            env: EnvPolicy::default(),
            limits: ResourceLimits::default(),
        }
    }

    #[tokio::test]
    async fn default_probe_and_allowlist_fail_closed() {
        struct BareDriver;
        #[async_trait]
        impl SandboxDriver for BareDriver {
            fn name(&self) -> &'static str {
                "bare"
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
            async fn destroy(&self, _handle: &SandboxHandle) -> Result<(), SandboxError> {
                Ok(())
            }
        }
        let driver = BareDriver;
        assert!(matches!(
            driver.probe().await,
            Err(SandboxError::Unavailable(_))
        ));
        let handle = SandboxHandle {
            session_id: "s".into(),
            driver_name: "bare".into(),
        };
        assert!(matches!(
            driver.set_network_allowlist(&handle, &["a".into()]).await,
            Err(SandboxError::Unavailable(_))
        ));
    }

    #[tokio::test]
    async fn unavailable_driver_fails_closed() {
        let driver = MockDriver::unavailable("seatbelt missing");
        let err = driver
            .prepare_session("s", &policy(Path::new("/tmp/ws")))
            .await
            .unwrap_err();
        assert!(matches!(err, SandboxError::Unavailable(_)));
        assert!(err.to_string().contains("fail") || err.to_string().contains("unavailable"));
    }

    #[tokio::test]
    async fn session_fs_enforces_policy() {
        let root = Path::new("/tmp/ws");
        let driver = MockDriver::new();
        let handle = driver.prepare_session("s", &policy(root)).await.unwrap();
        let cancel = loom_core::CancellationToken::new();
        driver
            .fs_write_atomic(&handle, &root.join("a.txt"), b"hello", cancel.clone())
            .await
            .unwrap();
        assert_eq!(
            driver
                .fs_read(&handle, &root.join("a.txt"), cancel.clone())
                .await
                .unwrap(),
            b"hello"
        );
        let err = driver
            .fs_write_atomic(&handle, &root.join(".git/hooks/x"), b"x", cancel.clone())
            .await
            .unwrap_err();
        assert_eq!(
            err.denial_prefix().as_deref(),
            Some("[sandbox-denied:write]")
        );
        let err = driver
            .fs_read(&handle, Path::new("/etc/passwd"), cancel.clone())
            .await
            .unwrap_err();
        assert_eq!(
            err.denial_prefix().as_deref(),
            Some("[sandbox-denied:read]")
        );
    }
    #[test]
    fn globstar_matches_zero_directory_components() {
        assert!(glob_match("**/*.txt", "hello.txt"));
        assert!(glob_match("**/*.txt", "sub/hello.txt"));
        assert!(!glob_match("**/*.txt", "hello.rs"));
    }
}
