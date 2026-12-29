//! Canonicalized policy path matching shared by sandbox FS and search backends.

use std::path::{Path, PathBuf};

use loom_sandbox_core::{DenyKind, SandboxPolicy, normalize_lexical, path_matches_any};

/// Canonicalized view of a [`SandboxPolicy`] used for host-side path checks.
#[derive(Debug, Clone)]
pub struct SandboxPathPolicy {
    policy: SandboxPolicy,
}

impl SandboxPathPolicy {
    pub fn new(mut policy: SandboxPolicy) -> Self {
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
        policy.deny_read_paths = policy
            .deny_read_paths
            .iter()
            .map(|p| canonicalize_with_missing(p))
            .collect();
        policy.deny_write_paths = policy
            .deny_write_paths
            .iter()
            .map(|p| canonicalize_with_missing(p))
            .collect();
        Self { policy }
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
        let in_scope = lex.starts_with(&self.policy.workspace_root)
            || self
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

    /// Check read access against policy, returning a structured denial.
    pub fn check_read(&self, path: &Path) -> Result<PathBuf, (DenyKind, PathBuf, String)> {
        let prepared = self.prepare(path);
        if let Err((kind, hint)) = self.policy.check_read(&prepared) {
            return Err((kind, prepared, hint));
        }
        Ok(prepared)
    }

    /// Check write access against policy, returning a structured denial.
    pub fn check_write(&self, path: &Path) -> Result<PathBuf, (DenyKind, PathBuf, String)> {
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
        let prepared = self.prepare(path);
        if self.policy.is_read_denied(&prepared) {
            return true;
        }
        // Also honor deny entries directly against the raw path.
        path_matches_any(path, &self.policy.deny_read_paths)
    }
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
