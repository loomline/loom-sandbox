//! Canonicalized policy path matching shared by sandbox FS and search backends.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use loom_sandbox_core::{DenyKind, SandboxPolicy, normalize_lexical, path_matches_any};

/// Cloneable, dynamically updatable sandbox policy shared by the shell, FS,
/// search, control, and session surfaces of one sandbox session.
#[derive(Clone, Debug)]
pub struct SharedPolicy {
    inner: Arc<RwLock<SandboxPathPolicy>>,
}

impl SharedPolicy {
    pub fn new(policy: SandboxPolicy) -> Self {
        Self {
            inner: Arc::new(RwLock::new(SandboxPathPolicy::new(policy))),
        }
    }

    pub fn snapshot(&self) -> SandboxPolicy {
        self.inner
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .policy()
            .clone()
    }

    pub fn path_policy(&self) -> SandboxPathPolicy {
        self.inner
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    pub fn set(&self, policy: SandboxPolicy) {
        let mut guard = self.inner.write().unwrap_or_else(|err| err.into_inner());
        *guard = SandboxPathPolicy::new(policy);
    }
}

/// Canonicalized view of a [`SandboxPolicy`] used for host-side path checks.
#[derive(Debug, Clone)]
pub struct SandboxPathPolicy {
    policy: SandboxPolicy,
    original_workspace_root: PathBuf,
}

impl SandboxPathPolicy {
    pub fn new(mut policy: SandboxPolicy) -> Self {
        let original_workspace_root = normalize_lexical(&if policy.workspace_root.is_absolute() {
            policy.workspace_root.clone()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(&policy.workspace_root))
                .unwrap_or_else(|_| policy.workspace_root.clone())
        });
        policy.workspace_root = canonicalize_with_missing(&policy.workspace_root);
        policy.extra_read_paths = policy
            .extra_read_paths
            .iter()
            .map(|p| canonicalize_with_missing(p))
            .collect();
        policy.extra_write_paths = policy
            .extra_write_paths
            .iter()
            .map(|p| canonicalize_with_missing(p))
            .collect();
        policy.deny_read_paths = expand_deny_paths(&policy.deny_read_paths);
        policy.deny_write_paths = expand_deny_paths(&policy.deny_write_paths);
        Self {
            policy,
            original_workspace_root,
        }
    }

    pub fn policy(&self) -> &SandboxPolicy {
        &self.policy
    }

    pub fn workspace_root(&self) -> &Path {
        &self.policy.workspace_root
    }

    /// Resolve a user-supplied path to an absolute path, canonicalizing host
    /// prefixes outside the workspace so `/var` -> `/private/var` style root
    /// symlinks do not cause false denials. Symlinks *inside* the workspace are
    /// preserved so the no-follow opener rejects them.
    pub fn prepare(&self, path: &Path) -> PathBuf {
        let candidate = if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.policy.workspace_root.join(path)
        };
        let lex = normalize_lexical(&candidate);
        // Preserve components inside the workspace without following symlinks,
        // mapping a non-canonical workspace alias (for example `/var` ->
        // `/private/var`) onto the canonical root first.
        if lex.starts_with(&self.policy.workspace_root) {
            return lex;
        }
        if let Ok(relative) = lex.strip_prefix(&self.original_workspace_root) {
            return if relative.as_os_str().is_empty() {
                self.policy.workspace_root.clone()
            } else {
                self.policy.workspace_root.join(relative)
            };
        }
        let in_scope = self
            .policy
            .extra_read_paths
            .iter()
            .chain(self.policy.extra_write_paths.iter())
            .any(|root| lex.starts_with(root));
        if in_scope {
            lex
        } else {
            canonicalize_with_missing(&lex)
        }
    }

    /// Lexical absolute path mapped onto the canonical workspace root without
    /// resolving symlinks outside it.
    fn raw_lexical(&self, path: &Path) -> PathBuf {
        let candidate = if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.original_workspace_root.join(path)
        };
        let lex = normalize_lexical(&candidate);
        if let Ok(relative) = lex.strip_prefix(&self.original_workspace_root) {
            return if relative.as_os_str().is_empty() {
                self.policy.workspace_root.clone()
            } else {
                self.policy.workspace_root.join(relative)
            };
        }
        lex
    }

    /// Check read access against policy, returning a structured denial.
    pub fn check_read(&self, path: &Path) -> Result<PathBuf, (DenyKind, PathBuf, String)> {
        if self.policy.mode == loom_sandbox_core::SandboxMode::DangerFullAccess {
            return Ok(self.prepare(path));
        }
        let raw = self.raw_lexical(path);
        if self.policy.is_read_denied(&raw) {
            let hint = format!("path {} is on the sandbox deny-read list", raw.display());
            return Err((DenyKind::Read, raw, hint));
        }
        let prepared = self.prepare(path);
        if let Err((kind, hint)) = self.policy.check_read(&prepared) {
            return Err((kind, prepared, hint));
        }
        Ok(prepared)
    }

    /// Check write access against policy, returning a structured denial.
    pub fn check_write(&self, path: &Path) -> Result<PathBuf, (DenyKind, PathBuf, String)> {
        if self.policy.mode == loom_sandbox_core::SandboxMode::DangerFullAccess {
            return Ok(self.prepare(path));
        }
        let raw = self.raw_lexical(path);
        if self.policy.is_write_denied(&raw) || self.policy.is_read_denied(&raw) {
            let hint = format!("path {} is on the sandbox deny-write list", raw.display());
            return Err((DenyKind::Write, raw, hint));
        }
        let prepared = self.prepare(path);
        if let Err((kind, hint)) = self.policy.check_write(&prepared) {
            return Err((kind, prepared, hint));
        }
        Ok(prepared)
    }

    /// Check a raw already-canonical path (used by search walkers).
    pub fn check_read_raw(&self, path: &Path) -> Result<(), (DenyKind, String)> {
        self.policy.check_read(path)
    }

    /// True when `path` is denied for reads without scope checks.
    pub fn is_read_denied(&self, path: &Path) -> bool {
        let raw = self.raw_lexical(path);
        if path_matches_any(&raw, &self.policy.deny_read_paths) {
            return true;
        }
        let prepared = self.prepare(path);
        if self.policy.is_read_denied(&prepared) {
            return true;
        }
        // Also honor deny entries directly against the caller's raw path.
        path_matches_any(path, &self.policy.deny_read_paths)
    }
}

/// Keep both the lexical deny entry and its resolved symlink target so a
/// workspace symlink (for example `.git -> .real_git`) cannot retarget a
/// protected path.
fn expand_deny_paths(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for path in paths {
        let preserved = canonicalize_preserving_final(path);
        let resolved = canonicalize_with_missing(path);
        if !out.contains(&preserved) {
            out.push(preserved);
        }
        if !out.contains(&resolved) {
            out.push(resolved);
        }
    }
    out
}

/// Canonicalize the parent of `path` while preserving the final component
/// (including symlinks and a trailing `*` wildcard). Used for deny lists so a
/// symlinked `.git` or `.env` cannot retarget its own protection rule.
pub fn canonicalize_preserving_final(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let wildcard = raw.ends_with('*');
    let base: PathBuf = if wildcard {
        PathBuf::from(&raw[..raw.len() - 1])
    } else {
        path.to_path_buf()
    };
    let (parent, name) = match (base.parent(), base.file_name()) {
        (Some(parent), Some(name)) => (parent.to_path_buf(), Some(name.to_os_string())),
        _ => (base.clone(), None),
    };
    let mut resolved = canonicalize_prefix(&parent);
    if let Some(name) = name {
        resolved.push(name);
    }
    if wildcard {
        resolved = PathBuf::from(format!("{}*", resolved.to_string_lossy()));
    }
    normalize_lexical(&resolved)
}

/// Canonicalize the deepest existing ancestor of `path`, appending any missing
/// suffix segments (and preserving a trailing `*` wildcard character).
pub fn canonicalize_with_missing(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let wildcard = raw.ends_with('*');
    let base: PathBuf = if wildcard {
        PathBuf::from(&raw[..raw.len() - 1])
    } else {
        path.to_path_buf()
    };
    let mut resolved = canonicalize_prefix(&base);
    if wildcard {
        let mut raw = resolved.to_string_lossy().into_owned();
        raw.push('*');
        resolved = PathBuf::from(raw);
    }
    normalize_lexical(&resolved)
}

fn canonicalize_prefix(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let mut current = abs.clone();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canon) = std::fs::canonicalize(&current) {
            let mut resolved = canon;
            for part in suffix.into_iter().rev() {
                resolved.push(part);
            }
            return normalize_lexical(&resolved);
        }
        match current.file_name().map(|name| name.to_os_string()) {
            Some(name) => {
                let Some(parent) = current.parent().map(Path::to_path_buf) else {
                    break;
                };
                if parent == current {
                    break;
                }
                suffix.push(name);
                current = parent;
            }
            None => break,
        }
    }
    normalize_lexical(&abs)
}
