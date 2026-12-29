//! Orphaned per-session resource detection and cleanup.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::SandboxError;

/// Marker file written into per-session resource directories.
pub const OWNER_MARKER_FILE: &str = ".loom-sandbox-owner";

pub fn current_pid() -> u32 {
    std::process::id()
}

/// Record the owning host pid for a resource directory.
pub fn mark_owned_dir(dir: &Path, pid: u32) -> Result<(), SandboxError> {
    fs::create_dir_all(dir).map_err(|err| {
        SandboxError::execution(format!("create resource dir {}: {err}", dir.display()))
    })?;
    if fs::symlink_metadata(dir).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(SandboxError::execution(format!(
            "refusing to own resource directory through symlink: {}",
            dir.display()
        )));
    }
    let marker_path = dir.join(OWNER_MARKER_FILE);
    if fs::symlink_metadata(&marker_path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(SandboxError::execution(format!(
            "refusing to write owner marker through symlink: {}",
            marker_path.display()
        )));
    }
    fs::write(&marker_path, pid.to_string()).map_err(|err| {
        SandboxError::execution(format!("write owner marker in {}: {err}", dir.display()))
    })
}

pub fn pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let pid = pid as i32;
        if pid <= 0 {
            return false;
        }
        let rc = unsafe { libc::kill(pid, 0) };
        if rc == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

fn marker_pid(dir: &Path) -> Option<u32> {
    fs::read_to_string(dir.join(OWNER_MARKER_FILE))
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok())
}

/// Session temp directories embed `-<pid>-<sequence>`; parse that pid as a
/// fallback for directories created without an owner marker.
fn name_pid(dir: &Path) -> Option<u32> {
    let name = dir.file_name()?.to_string_lossy();
    let mut parts = name.rsplitn(3, '-');
    let _sequence = parts.next()?;
    parts.next()?.parse::<u32>().ok()
}

fn orphaned_owner_pid(dir: &Path, name_fallback: bool) -> Option<u32> {
    let pid = marker_pid(dir).or_else(|| name_fallback.then(|| name_pid(dir)).flatten())?;
    (!pid_alive(pid)).then_some(pid)
}

/// Remove stale resource directories directly under `base` that carry an
/// owner marker, and one level of marked child directories (for example
/// `<state_dir>/sandbox/<session>/proxy`).
pub fn cleanup_orphaned_dirs(base: &Path) -> Vec<PathBuf> {
    cleanup(base, false)
}

/// Like [`cleanup_orphaned_dirs`] but also recognizes generated session temp
/// directory names that embed `-<pid>-<sequence>` without a marker file.
pub fn cleanup_orphaned_dirs_with_name_fallback(base: &Path) -> Vec<PathBuf> {
    cleanup(base, true)
}

fn cleanup(base: &Path, name_fallback: bool) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(base) else {
        return Vec::new();
    };
    let mut removed = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let is_real_dir = entry
            .file_type()
            .map(|kind| kind.is_dir() && !kind.is_symlink())
            .unwrap_or(false);
        if !is_real_dir {
            continue;
        }
        if orphaned_owner_pid(&path, name_fallback).is_some() {
            if fs::remove_dir_all(&path).is_ok() {
                removed.push(path);
            }
        } else if fs::symlink_metadata(path.join(OWNER_MARKER_FILE)).is_err() {
            // Also descend one level into unmarked session roots (for example
            // `<state_dir>/sandbox/<session>/proxy`), but only when a nested
            // directory owns an explicit marker.
            if let Ok(children) = fs::read_dir(&path) {
                for child in children.flatten() {
                    let child_path = child.path();
                    let child_is_dir = child
                        .file_type()
                        .map(|kind| kind.is_dir() && !kind.is_symlink())
                        .unwrap_or(false);
                    if child_is_dir
                        && marker_pid(&child_path).is_some_and(|pid| !pid_alive(pid))
                        && fs::remove_dir_all(&child_path).is_ok()
                    {
                        removed.push(child_path);
                    }
                }
            }
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removes_stale_session_dirs_and_keeps_live_ones() {
        let base = tempfile::tempdir().unwrap();
        let stale = base.path().join("sess-1999999999-0");
        fs::create_dir_all(&stale).unwrap();
        fs::write(stale.join("profile.sb"), b"x").unwrap();

        let live = base.path().join(format!("sess-{}-1", current_pid()));
        fs::create_dir_all(&live).unwrap();

        let marked_stale = base.path().join("marked");
        mark_owned_dir(&marked_stale, 1_999_999_999).unwrap();

        let removed = cleanup_orphaned_dirs_with_name_fallback(base.path());
        assert!(removed.contains(&stale), "{removed:?}");
        assert!(removed.contains(&marked_stale), "{removed:?}");
        assert!(live.exists());
        assert!(!stale.exists());
        assert!(!marked_stale.exists());
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_does_not_follow_symlinked_directories() {
        let base = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let child = outside.path().join("child");
        fs::create_dir_all(&child).unwrap();
        mark_owned_dir(&child, 1_999_999_999).unwrap();
        std::os::unix::fs::symlink(outside.path(), base.path().join("escape")).unwrap();

        let removed = cleanup_orphaned_dirs(base.path());
        assert!(!removed.contains(&child));
        assert!(child.exists());
    }
}
