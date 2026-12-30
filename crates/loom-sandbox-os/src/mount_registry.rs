//! Global registry and lease-based lifecycle management for synthetic `bwrap`
//! mount targets created in `WorkspaceWrite` mode.
//!
//! Planning types are cross-platform so `plan_bwrap` and its tests compile and
//! run on every OS. Syscall-backed target creation, co-ownership leases, stale
//! recovery, and post-exit cleanup run on Linux.

use std::path::{Path, PathBuf};

use loom_sandbox_core::SandboxError;

/// Inode identity used to detect replacement attacks and preserve pre-existing
/// empty host objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
}

/// Kind of synthetic mount placeholder required under a writable mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SyntheticMountTargetKind {
    EmptyFile,
    EmptyDirectory,
}

/// One placeholder mount target emitted by `plan_bwrap`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntheticMountTarget {
    pub path: PathBuf,
    pub kind: SyntheticMountTargetKind,
    /// Set when the host already had a real empty object at `path` before
    /// acquisition so the registry records it as preserved (`owned = false`)
    /// and never unlinks it.
    pub preserves_pre_existing: Option<FileIdentity>,
}

/// Default per-euid registry directory:
/// `<canonical(/tmp)>/loom-sandbox-bwrap-targets-<euid>`.
pub fn default_registry_root() -> PathBuf {
    #[cfg(unix)]
    {
        let tmp = std::fs::canonicalize("/tmp").unwrap_or_else(|_| PathBuf::from("/tmp"));
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        tmp.join(format!("loom-sandbox-bwrap-targets-{euid}"))
    }
    #[cfg(not(unix))]
    {
        std::env::temp_dir().join("loom-sandbox-bwrap-targets")
    }
}

/// Deterministic FNV-1a 64-bit hash used to key path marker directories.
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Ensure the registry root exists when a `bwrap` command protects it inside a
/// writable bind mount.
#[cfg(target_os = "linux")]
pub fn ensure_registry_root(registry_root: &Path) -> Result<(), SandboxError> {
    let _ = linux::open_or_create_registry_root(registry_root)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn ensure_registry_root(_registry_root: &Path) -> Result<(), SandboxError> {
    Ok(())
}

/// Acquire synthetic mount placeholders and return an idempotent cleanup guard.
#[cfg(target_os = "linux")]
pub fn acquire_synthetic_targets(
    targets: &[SyntheticMountTarget],
    registry_root: &Path,
) -> Result<MountCleanupGuard, SandboxError> {
    if targets.is_empty() {
        return Ok(MountCleanupGuard::empty());
    }
    let acquired = linux::acquire_all(targets, registry_root)?;
    Ok(MountCleanupGuard {
        inner: std::sync::Mutex::new(Some(acquired)),
    })
}

#[cfg(not(target_os = "linux"))]
pub fn acquire_synthetic_targets(
    targets: &[SyntheticMountTarget],
    _registry_root: &Path,
) -> Result<MountCleanupGuard, SandboxError> {
    if !targets.is_empty() {
        return Err(SandboxError::Unavailable(
            "synthetic bwrap mount registry is only supported on Linux".into(),
        ));
    }
    Ok(MountCleanupGuard::empty())
}

/// Idempotent post-exit cleanup guard for acquired synthetic mount targets.
pub struct MountCleanupGuard {
    #[cfg(target_os = "linux")]
    inner: std::sync::Mutex<Option<linux::AcquiredMountTargets>>,
}

impl std::fmt::Debug for MountCleanupGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MountCleanupGuard").finish()
    }
}

impl MountCleanupGuard {
    pub fn empty() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self {
                inner: std::sync::Mutex::new(None),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self {}
        }
    }

    /// Release all leases and unlink any owned placeholders with no remaining
    /// active co-owners. Safe to call multiple times.
    pub fn cleanup_now(&self) {
        #[cfg(target_os = "linux")]
        {
            let acquired = self
                .inner
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .take();
            if let Some(acquired) = acquired {
                linux::release_all(acquired);
            }
        }
    }
}

impl Drop for MountCleanupGuard {
    fn drop(&mut self) {
        self.cleanup_now();
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::{CStr, CString};
    use std::fs::File;
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Component, Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use loom_sandbox_core::{DenyKind, SandboxError};

    use super::{FileIdentity, SyntheticMountTarget, SyntheticMountTargetKind, fnv1a64};

    static NEXT_LEASE_ID: AtomicU64 = AtomicU64::new(1);
    const LOCK_FILE_NAME: &str = "lock";
    const PATHS_DIR_NAME: &str = "paths";
    const OBJECTS_DIR_NAME: &str = "objects";
    const NAME_FILE_NAME: &str = "name";
    const EXISTING_MARKER_NAME: &str = "existing";

    pub(super) struct AcquiredMountTargets {
        registry_root: PathBuf,
        items: Vec<AcquiredTarget>,
        rollback_fd: Option<OwnedFd>,
    }

    struct AcquiredTarget {
        path: PathBuf,
        kind: SyntheticMountTargetKind,
        owned: bool,
        parent_fd: OwnedFd,
        // Held open so the kernel cannot reuse the inode while we own a lease.
        _leaf_fd: OwnedFd,
        parent_id: FileIdentity,
        leaf_id: FileIdentity,
        leaf_name: CString,
        path_hash_name: String,
        object_dir_name: String,
        lease_name: String,
        lease_file: Option<File>,
    }

    fn identity_of(stat: &libc::stat) -> FileIdentity {
        FileIdentity {
            dev: stat.st_dev,
            ino: stat.st_ino,
        }
    }

    fn fstat_fd(fd: RawFd) -> Result<libc::stat, SandboxError> {
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::fstat(fd, &mut stat) };
        if rc != 0 {
            return Err(SandboxError::execution(format!(
                "fstat failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(stat)
    }

    fn fstatat_nofollow(parent_fd: RawFd, name: &CStr) -> Result<Option<libc::stat>, SandboxError> {
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                parent_fd,
                name.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            return Ok(Some(stat));
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        Err(SandboxError::execution(format!(
            "fstatat {:?} failed: {err}",
            name
        )))
    }

    fn is_empty_regular_file(stat: &libc::stat) -> bool {
        (stat.st_mode & libc::S_IFMT) == libc::S_IFREG && stat.st_size == 0 && stat.st_nlink == 1
    }

    fn is_empty_dir_at(parent_fd: RawFd, name: &CStr) -> Result<bool, SandboxError> {
        let fd_rc = unsafe {
            libc::openat(
                parent_fd,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd_rc < 0 {
            return Err(SandboxError::execution(format!(
                "openat dir {:?} failed: {}",
                name,
                std::io::Error::last_os_error()
            )));
        }
        // fdopendir takes ownership of fd_rc on success.
        let dir = unsafe { libc::fdopendir(fd_rc) };
        if dir.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd_rc) };
            return Err(SandboxError::execution(format!(
                "fdopendir {:?} failed: {err}",
                name
            )));
        }
        let mut empty = true;
        loop {
            unsafe { *libc::__errno_location() = 0 };
            let entry = unsafe { libc::readdir(dir) };
            if entry.is_null() {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error().unwrap_or(0) != 0 {
                    unsafe { libc::closedir(dir) };
                    return Err(SandboxError::execution(format!(
                        "readdir {:?} failed: {err}",
                        name
                    )));
                }
                break;
            }
            let d_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            if d_name != c"." && d_name != c".." {
                empty = false;
                break;
            }
        }
        unsafe { libc::closedir(dir) };
        Ok(empty)
    }

    fn list_dir_entries(dir_fd: RawFd) -> Result<Vec<String>, SandboxError> {
        let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(SandboxError::execution(format!(
                "dup dir fd failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let dir = unsafe { libc::fdopendir(dup_fd) };
        if dir.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(dup_fd) };
            return Err(SandboxError::execution(format!("fdopendir failed: {err}")));
        }
        let mut entries = Vec::new();
        loop {
            unsafe { *libc::__errno_location() = 0 };
            let entry = unsafe { libc::readdir(dir) };
            if entry.is_null() {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error().unwrap_or(0) != 0 {
                    unsafe { libc::closedir(dir) };
                    return Err(SandboxError::execution(format!("readdir failed: {err}")));
                }
                break;
            }
            let d_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            if d_name != c"." && d_name != c".." {
                entries.push(d_name.to_string_lossy().into_owned());
            }
        }
        unsafe { libc::closedir(dir) };
        Ok(entries)
    }

    fn open_subdir(
        parent_fd: RawFd,
        name: &str,
        create: bool,
        mode: libc::mode_t,
    ) -> Result<Option<OwnedFd>, SandboxError> {
        let cname = CString::new(name)
            .map_err(|_| SandboxError::execution("registry entry contains NUL byte"))?;
        if create {
            let rc = unsafe { libc::mkdirat(parent_fd, cname.as_ptr(), mode) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EEXIST) {
                    return Err(SandboxError::execution(format!(
                        "mkdirat {name} failed: {err}"
                    )));
                }
            }
        }
        let fd_rc = unsafe {
            libc::openat(
                parent_fd,
                cname.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd_rc < 0 {
            let err = std::io::Error::last_os_error();
            if !create && err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(None);
            }
            return Err(SandboxError::execution(format!(
                "openat dir {name} failed: {err}"
            )));
        }
        Ok(Some(unsafe { OwnedFd::from_raw_fd(fd_rc) }))
    }

    pub(super) fn open_or_create_registry_root(
        registry_root: &Path,
    ) -> Result<OwnedFd, SandboxError> {
        if !registry_root.is_absolute()
            || registry_root
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(SandboxError::execution(format!(
                "bwrap registry root must be an absolute lexical path: {}",
                registry_root.display()
            )));
        }
        let root_c = CString::new(registry_root.as_os_str().as_bytes())
            .map_err(|_| SandboxError::execution("registry root contains NUL byte"))?;
        let mut created = false;
        let mk = unsafe { libc::mkdir(root_c.as_ptr(), 0o700) };
        if mk == 0 {
            created = true;
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                return Err(SandboxError::execution(format!(
                    "create bwrap registry root {}: {err}",
                    registry_root.display()
                )));
            }
        }
        let fd_rc = unsafe {
            libc::open(
                root_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd_rc < 0 {
            return Err(SandboxError::execution(format!(
                "open bwrap registry root {}: {}",
                registry_root.display(),
                std::io::Error::last_os_error()
            )));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd_rc) };
        let stat = fstat_fd(fd.as_raw_fd())?;
        let euid = unsafe { libc::geteuid() };
        if (stat.st_mode & libc::S_IFMT) != libc::S_IFDIR || stat.st_uid != euid {
            return Err(SandboxError::execution(format!(
                "bwrap registry root {} has invalid type or owner (uid {}, expected {euid})",
                registry_root.display(),
                stat.st_uid
            )));
        }
        if created && unsafe { libc::fchmod(fd.as_raw_fd(), 0o700) } != 0 {
            return Err(SandboxError::execution(format!(
                "fchmod bwrap registry root {}: {}",
                registry_root.display(),
                std::io::Error::last_os_error()
            )));
        }
        let stat = fstat_fd(fd.as_raw_fd())?;
        if (stat.st_mode & 0o777) != 0o700 {
            return Err(SandboxError::execution(format!(
                "bwrap registry root {} must have mode 0700 (found {:o})",
                registry_root.display(),
                stat.st_mode & 0o777
            )));
        }
        Ok(fd)
    }

    fn lock_registry(root_fd: RawFd, registry_root: &Path) -> Result<File, SandboxError> {
        let lock_c = CString::new(LOCK_FILE_NAME).expect("lock filename");
        let fd_rc = unsafe {
            libc::openat(
                root_fd,
                lock_c.as_ptr(),
                libc::O_CREAT | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd_rc < 0 {
            return Err(SandboxError::execution(format!(
                "open bwrap registry lock {}: {}",
                registry_root.display(),
                std::io::Error::last_os_error()
            )));
        }
        let file = unsafe { File::from_raw_fd(fd_rc) };
        let stat = fstat_fd(file.as_raw_fd())?;
        let euid = unsafe { libc::geteuid() };
        if (stat.st_mode & libc::S_IFMT) != libc::S_IFREG
            || stat.st_uid != euid
            || (stat.st_mode & 0o077) != 0
        {
            return Err(SandboxError::execution(format!(
                "bwrap registry lock {} has invalid type, owner, or mode",
                registry_root.display()
            )));
        }
        file.lock().map_err(|err| {
            SandboxError::execution(format!(
                "lock bwrap registry {}: {err}",
                registry_root.display()
            ))
        })?;
        Ok(file)
    }

    fn open_parent_and_leaf(path: &Path) -> Result<(OwnedFd, CString), SandboxError> {
        if !path.is_absolute() {
            return Err(SandboxError::execution(format!(
                "synthetic mount target must be absolute: {}",
                path.display()
            )));
        }
        let mut components = Vec::new();
        for component in path.components() {
            match component {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(part) => components.push(part.to_os_string()),
                Component::ParentDir | Component::Prefix(_) => {
                    return Err(SandboxError::denied(
                        DenyKind::Write,
                        path.display().to_string(),
                        "synthetic mount target contains invalid path component",
                    ));
                }
            }
        }
        if components.is_empty() {
            return Err(SandboxError::execution("cannot mount filesystem root"));
        }
        let root_fd_rc = unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if root_fd_rc < 0 {
            return Err(SandboxError::execution(format!(
                "open filesystem root failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut dir_fd = unsafe { OwnedFd::from_raw_fd(root_fd_rc) };
        let last = components.len() - 1;
        for part in &components[..last] {
            let cname = CString::new(part.as_bytes())
                .map_err(|_| SandboxError::execution("path contains NUL byte"))?;
            let fd_rc = unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    cname.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd_rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ELOOP)
                    || err.raw_os_error() == Some(libc::ENOTDIR)
                {
                    return Err(SandboxError::denied(
                        DenyKind::Write,
                        path.display().to_string(),
                        "writable ancestor traverses a symlink or non-directory",
                    ));
                }
                return Err(SandboxError::execution(format!(
                    "traverse parent of {}: {err}",
                    path.display()
                )));
            }
            dir_fd = unsafe { OwnedFd::from_raw_fd(fd_rc) };
        }
        let leaf_name = CString::new(components[last].as_bytes())
            .map_err(|_| SandboxError::execution("leaf path contains NUL byte"))?;
        Ok((dir_fd, leaf_name))
    }

    fn is_pid_dead(pid: u32) -> bool {
        if pid == 0 {
            return true;
        }
        if pid == std::process::id() {
            return false;
        }
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    }

    fn parse_lease_pid(name: &str) -> Option<u32> {
        let (pid, seq) = name.split_once('-')?;
        if seq.is_empty() || !seq.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        pid.parse::<u32>().ok()
    }

    fn open_lease_readonly(dir_fd: RawFd, name: &str) -> Option<File> {
        let cname = CString::new(name).ok()?;
        let fd_rc = unsafe {
            libc::openat(
                dir_fd,
                cname.as_ptr(),
                libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd_rc < 0 {
            return None;
        }
        Some(unsafe { File::from_raw_fd(fd_rc) })
    }

    fn unlink_if_exists(dir_fd: RawFd, name: &str, is_dir: bool) {
        if let Ok(cname) = CString::new(name) {
            let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };
            unsafe {
                libc::unlinkat(dir_fd, cname.as_ptr(), flags);
            }
        }
    }

    fn sweep_stale_path_marker(paths_fd: Option<RawFd>, object_dir_fd: RawFd, lease_name: &str) {
        let Some(paths_fd) = paths_fd else {
            return;
        };
        let Some(name_bytes) = read_marker_file(object_dir_fd, NAME_FILE_NAME) else {
            return;
        };
        let hash_name = format!("{:016x}", fnv1a64(&name_bytes));
        if let Ok(Some(path_dir)) = open_subdir(paths_fd, &hash_name, false, 0o700) {
            unlink_if_exists(path_dir.as_raw_fd(), lease_name, false);
            drop(path_dir);
            unlink_if_exists(paths_fd, &hash_name, true);
        }
    }

    fn read_marker_file(dir_fd: RawFd, name: &str) -> Option<Vec<u8>> {
        use std::io::Read;
        let cname = CString::new(name).ok()?;
        let fd_rc = unsafe {
            libc::openat(
                dir_fd,
                cname.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd_rc < 0 {
            return None;
        }
        let mut file = unsafe { File::from_raw_fd(fd_rc) };
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).ok()?;
        Some(buf)
    }

    /// Inspect `object_dir` leases, removing stale entries and returning
    /// `(has_active_lease, saw_stale_lease, has_existing_marker)`.
    fn scan_object_dir(
        paths_fd: Option<RawFd>,
        object_dir_fd: RawFd,
    ) -> Result<(bool, bool, bool), SandboxError> {
        let mut has_active = false;
        let mut saw_stale = false;
        let mut has_existing = false;
        for entry in list_dir_entries(object_dir_fd)? {
            if entry == NAME_FILE_NAME {
                continue;
            }
            if entry == EXISTING_MARKER_NAME {
                has_existing = true;
                continue;
            }
            let Some(pid) = parse_lease_pid(&entry) else {
                continue;
            };
            let dead = is_pid_dead(pid);
            let stale = if dead {
                true
            } else if let Some(file) = open_lease_readonly(object_dir_fd, &entry) {
                match file.try_lock() {
                    Ok(()) => {
                        drop(file);
                        true
                    }
                    Err(std::fs::TryLockError::WouldBlock) => false,
                    Err(_) => false,
                }
            } else {
                false
            };
            if stale {
                saw_stale = true;
                unlink_if_exists(object_dir_fd, &entry, false);
                sweep_stale_path_marker(paths_fd, object_dir_fd, &entry);
            } else {
                has_active = true;
            }
        }
        Ok((has_active, saw_stale, has_existing))
    }

    fn write_marker_file(dir_fd: RawFd, name: &str, content: &[u8]) -> Result<(), SandboxError> {
        let cname = CString::new(name)
            .map_err(|_| SandboxError::execution("marker filename contains NUL byte"))?;
        let fd_rc = unsafe {
            libc::openat(
                dir_fd,
                cname.as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd_rc < 0 {
            return Err(SandboxError::execution(format!(
                "write marker {name} failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut file = unsafe { File::from_raw_fd(fd_rc) };
        file.write_all(content)
            .map_err(|err| SandboxError::execution(format!("write marker {name}: {err}")))
    }

    fn open_leaf_pinned(
        parent_fd: RawFd,
        leaf_name: &CStr,
        kind: SyntheticMountTargetKind,
        path: &Path,
    ) -> Result<(OwnedFd, libc::stat), SandboxError> {
        let mut flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        if kind == SyntheticMountTargetKind::EmptyDirectory {
            flags |= libc::O_DIRECTORY;
        }
        let fd_rc = unsafe { libc::openat(parent_fd, leaf_name.as_ptr(), flags) };
        if fd_rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) || err.raw_os_error() == Some(libc::ENOTDIR)
            {
                return Err(SandboxError::denied(
                    DenyKind::Write,
                    path.display().to_string(),
                    "synthetic mount target is a symlink or wrong file type",
                ));
            }
            return Err(SandboxError::execution(format!(
                "open synthetic mount target {}: {err}",
                path.display()
            )));
        }
        let leaf_fd = unsafe { OwnedFd::from_raw_fd(fd_rc) };
        let stat = fstat_fd(leaf_fd.as_raw_fd())?;
        Ok((leaf_fd, stat))
    }

    fn validate_placeholder(
        parent_fd: RawFd,
        leaf_name: &CStr,
        kind: SyntheticMountTargetKind,
        stat: &libc::stat,
        path: &Path,
    ) -> Result<(), SandboxError> {
        match kind {
            SyntheticMountTargetKind::EmptyFile => {
                if !is_empty_regular_file(stat) {
                    return Err(SandboxError::denied(
                        DenyKind::Write,
                        path.display().to_string(),
                        "existing path is not an empty single-link regular file",
                    ));
                }
            }
            SyntheticMountTargetKind::EmptyDirectory => {
                if (stat.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                    return Err(SandboxError::denied(
                        DenyKind::Write,
                        path.display().to_string(),
                        "existing path is not a directory",
                    ));
                }
                if !is_empty_dir_at(parent_fd, leaf_name)? {
                    return Err(SandboxError::denied(
                        DenyKind::Write,
                        path.display().to_string(),
                        "existing directory is not empty",
                    ));
                }
            }
        }
        Ok(())
    }

    fn create_placeholder(
        parent_fd: RawFd,
        leaf_name: &CStr,
        kind: SyntheticMountTargetKind,
        path: &Path,
    ) -> Result<bool, SandboxError> {
        match kind {
            SyntheticMountTargetKind::EmptyDirectory => {
                let rc = unsafe { libc::mkdirat(parent_fd, leaf_name.as_ptr(), 0o555) };
                if rc == 0 {
                    Ok(true)
                } else {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EEXIST) {
                        Ok(false)
                    } else {
                        Err(SandboxError::execution(format!(
                            "create synthetic directory {}: {err}",
                            path.display()
                        )))
                    }
                }
            }
            SyntheticMountTargetKind::EmptyFile => {
                let fd_rc = unsafe {
                    libc::openat(
                        parent_fd,
                        leaf_name.as_ptr(),
                        libc::O_CREAT
                            | libc::O_EXCL
                            | libc::O_WRONLY
                            | libc::O_NOFOLLOW
                            | libc::O_CLOEXEC,
                        0o444,
                    )
                };
                if fd_rc >= 0 {
                    unsafe { libc::close(fd_rc) };
                    Ok(true)
                } else {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EEXIST) {
                        Ok(false)
                    } else {
                        Err(SandboxError::execution(format!(
                            "create synthetic file {}: {err}",
                            path.display()
                        )))
                    }
                }
            }
        }
    }

    fn acquire_one(
        root_fd: RawFd,
        target: &SyntheticMountTarget,
    ) -> Result<AcquiredTarget, SandboxError> {
        let (parent_fd, leaf_name) = open_parent_and_leaf(&target.path)?;
        let parent_id = identity_of(&fstat_fd(parent_fd.as_raw_fd())?);
        let paths_root = open_subdir(root_fd, PATHS_DIR_NAME, true, 0o700)?
            .ok_or_else(|| SandboxError::execution("missing paths registry dir"))?;
        let objects_root = open_subdir(root_fd, OBJECTS_DIR_NAME, true, 0o700)?
            .ok_or_else(|| SandboxError::execution("missing objects registry dir"))?;

        let existing_stat = fstatat_nofollow(parent_fd.as_raw_fd(), &leaf_name)?;
        let created_by_us = if existing_stat.is_none() {
            if target.preserves_pre_existing.is_some() {
                return Err(SandboxError::execution(format!(
                    "pre-existing target {} disappeared before acquisition",
                    target.path.display()
                )));
            }
            create_placeholder(parent_fd.as_raw_fd(), &leaf_name, target.kind, &target.path)?
        } else {
            false
        };

        let (leaf_fd, leaf_stat) =
            open_leaf_pinned(parent_fd.as_raw_fd(), &leaf_name, target.kind, &target.path)?;
        if let Err(err) = validate_placeholder(
            parent_fd.as_raw_fd(),
            &leaf_name,
            target.kind,
            &leaf_stat,
            &target.path,
        ) {
            if created_by_us {
                let flags = if target.kind == SyntheticMountTargetKind::EmptyDirectory {
                    libc::AT_REMOVEDIR
                } else {
                    0
                };
                unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf_name.as_ptr(), flags) };
            }
            return Err(err);
        }
        let leaf_id = identity_of(&leaf_stat);

        let object_dir_name = format!(
            "object-{}-{}-{}-{}",
            parent_id.dev, parent_id.ino, leaf_id.dev, leaf_id.ino
        );
        let object_dir = open_subdir(objects_root.as_raw_fd(), &object_dir_name, true, 0o700)?
            .ok_or_else(|| SandboxError::execution("missing object marker dir"))?;
        let (has_active, saw_stale, has_existing_marker) =
            scan_object_dir(Some(paths_root.as_raw_fd()), object_dir.as_raw_fd())?;

        // Determine ownership:
        // - Created by us -> owned = true.
        // - Active synthetic lease (and not marked existing) -> co-owner (owned = true).
        // - Stale synthetic lease (and not marked existing) -> stale takeover (owned = true).
        // - Pre-existing empty host object -> owned = false and persist `existing` marker.
        let owned = if created_by_us {
            true
        } else if has_existing_marker || target.preserves_pre_existing == Some(leaf_id) {
            false
        } else {
            has_active || saw_stale
        };

        if !owned {
            write_marker_file(object_dir.as_raw_fd(), EXISTING_MARKER_NAME, b"1")?;
        }
        write_marker_file(
            object_dir.as_raw_fd(),
            NAME_FILE_NAME,
            target.path.as_os_str().as_bytes(),
        )?;

        let path_hash_name = format!("{:016x}", fnv1a64(target.path.as_os_str().as_bytes()));
        let path_dir = open_subdir(paths_root.as_raw_fd(), &path_hash_name, true, 0o700)?
            .ok_or_else(|| SandboxError::execution("missing path marker dir"))?;
        let seq = NEXT_LEASE_ID.fetch_add(1, Ordering::Relaxed);
        let lease_name = format!("{}-{seq}", std::process::id());
        let lease_c = CString::new(lease_name.clone()).expect("lease name");
        let lease_fd_rc = unsafe {
            libc::openat(
                path_dir.as_raw_fd(),
                lease_c.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if lease_fd_rc < 0 {
            if created_by_us {
                let flags = if target.kind == SyntheticMountTargetKind::EmptyDirectory {
                    libc::AT_REMOVEDIR
                } else {
                    0
                };
                unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf_name.as_ptr(), flags) };
            }
            return Err(SandboxError::execution(format!(
                "create lease marker {} failed: {}",
                lease_name,
                std::io::Error::last_os_error()
            )));
        }
        let lease_file = unsafe { File::from_raw_fd(lease_fd_rc) };
        lease_file.lock().map_err(|err| {
            unlink_if_exists(path_dir.as_raw_fd(), &lease_name, false);
            if created_by_us {
                let flags = if target.kind == SyntheticMountTargetKind::EmptyDirectory {
                    libc::AT_REMOVEDIR
                } else {
                    0
                };
                unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf_name.as_ptr(), flags) };
            }
            SandboxError::execution(format!("lock lease marker {lease_name}: {err}"))
        })?;
        let link_rc = unsafe {
            libc::linkat(
                path_dir.as_raw_fd(),
                lease_c.as_ptr(),
                object_dir.as_raw_fd(),
                lease_c.as_ptr(),
                0,
            )
        };
        if link_rc != 0 {
            let err = std::io::Error::last_os_error();
            drop(lease_file);
            unlink_if_exists(path_dir.as_raw_fd(), &lease_name, false);
            if created_by_us {
                let flags = if target.kind == SyntheticMountTargetKind::EmptyDirectory {
                    libc::AT_REMOVEDIR
                } else {
                    0
                };
                unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf_name.as_ptr(), flags) };
            }
            return Err(SandboxError::execution(format!(
                "hardlink lease marker {lease_name}: {err}"
            )));
        }

        Ok(AcquiredTarget {
            path: target.path.clone(),
            kind: target.kind,
            owned,
            parent_fd,
            _leaf_fd: leaf_fd,
            parent_id,
            leaf_id,
            leaf_name,
            path_hash_name,
            object_dir_name,
            lease_name,
            lease_file: Some(lease_file),
        })
    }

    pub(super) fn acquire_all(
        targets: &[SyntheticMountTarget],
        registry_root: &Path,
    ) -> Result<AcquiredMountTargets, SandboxError> {
        let rollback_fd_rc =
            unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        let rollback_fd = if rollback_fd_rc >= 0 {
            Some(unsafe { OwnedFd::from_raw_fd(rollback_fd_rc) })
        } else {
            None
        };
        let root_fd = open_or_create_registry_root(registry_root)?;
        let _lock = lock_registry(root_fd.as_raw_fd(), registry_root)?;
        let mut items = Vec::with_capacity(targets.len());
        for target in targets {
            match acquire_one(root_fd.as_raw_fd(), target) {
                Ok(item) => items.push(item),
                Err(err) => {
                    for mut item in items.into_iter().rev() {
                        release_one(root_fd.as_raw_fd(), &mut item);
                    }
                    return Err(err);
                }
            }
        }
        Ok(AcquiredMountTargets {
            registry_root: registry_root.to_path_buf(),
            items,
            rollback_fd,
        })
    }

    fn release_one(root_fd: RawFd, item: &mut AcquiredTarget) {
        // Release our flock before scanning so other leases reflect the truth.
        let _ = item.lease_file.take();
        let paths_root = open_subdir(root_fd, PATHS_DIR_NAME, false, 0o700)
            .ok()
            .flatten();
        if let Some(paths_root) = &paths_root
            && let Ok(Some(path_dir)) =
                open_subdir(paths_root.as_raw_fd(), &item.path_hash_name, false, 0o700)
        {
            unlink_if_exists(path_dir.as_raw_fd(), &item.lease_name, false);
            drop(path_dir);
            unlink_if_exists(paths_root.as_raw_fd(), &item.path_hash_name, true);
        }
        let objects_root = open_subdir(root_fd, OBJECTS_DIR_NAME, false, 0o700)
            .ok()
            .flatten();
        let mut should_unlink = item.owned;
        if let Some(objects_root) = &objects_root
            && let Ok(Some(object_dir)) = open_subdir(
                objects_root.as_raw_fd(),
                &item.object_dir_name,
                false,
                0o700,
            )
        {
            unlink_if_exists(object_dir.as_raw_fd(), &item.lease_name, false);
            if let Ok((has_active, _saw_stale, has_existing)) = scan_object_dir(
                paths_root.as_ref().map(|fd| fd.as_raw_fd()),
                object_dir.as_raw_fd(),
            ) {
                if has_active || has_existing {
                    should_unlink = false;
                }
                if !has_active {
                    unlink_if_exists(object_dir.as_raw_fd(), NAME_FILE_NAME, false);
                    unlink_if_exists(object_dir.as_raw_fd(), EXISTING_MARKER_NAME, false);
                    drop(object_dir);
                    unlink_if_exists(objects_root.as_raw_fd(), &item.object_dir_name, true);
                }
            }
        }
        if should_unlink {
            let parent_ok = fstat_fd(item.parent_fd.as_raw_fd())
                .map(|stat| identity_of(&stat) == item.parent_id)
                .unwrap_or(false);
            if parent_ok
                && let Ok(Some(stat)) =
                    fstatat_nofollow(item.parent_fd.as_raw_fd(), &item.leaf_name)
                && identity_of(&stat) == item.leaf_id
            {
                match item.kind {
                    SyntheticMountTargetKind::EmptyFile => {
                        if is_empty_regular_file(&stat) {
                            unsafe {
                                libc::unlinkat(
                                    item.parent_fd.as_raw_fd(),
                                    item.leaf_name.as_ptr(),
                                    0,
                                );
                            }
                        }
                    }
                    SyntheticMountTargetKind::EmptyDirectory => {
                        if (stat.st_mode & libc::S_IFMT) == libc::S_IFDIR
                            && is_empty_dir_at(item.parent_fd.as_raw_fd(), &item.leaf_name)
                                .unwrap_or(false)
                        {
                            unsafe {
                                libc::unlinkat(
                                    item.parent_fd.as_raw_fd(),
                                    item.leaf_name.as_ptr(),
                                    libc::AT_REMOVEDIR,
                                );
                            }
                        }
                    }
                }
            }
        }
        let _ = &item.path;
    }

    pub(super) fn release_all(mut acquired: AcquiredMountTargets) {
        // Free the reserved descriptor before opening the registry to lock.
        drop(acquired.rollback_fd.take());
        let Ok(root_fd) = open_or_create_registry_root(&acquired.registry_root) else {
            return;
        };
        let Ok(_lock) = lock_registry(root_fd.as_raw_fd(), &acquired.registry_root) else {
            return;
        };
        for mut item in acquired.items.into_iter().rev() {
            release_one(root_fd.as_raw_fd(), &mut item);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::fs;

        fn test_registry() -> tempfile::TempDir {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::tempdir().unwrap();
            let perms = fs::Permissions::from_mode(0o700);
            fs::set_permissions(dir.path(), perms).unwrap();
            dir
        }

        #[test]
        fn acquire_and_cleanup_removes_owned_file_and_dir() {
            let ws = tempfile::tempdir().unwrap();
            let reg = test_registry();
            let file_path = ws.path().join("missing-file");
            let dir_path = ws.path().join(".git");
            let targets = vec![
                SyntheticMountTarget {
                    path: file_path.clone(),
                    kind: SyntheticMountTargetKind::EmptyFile,
                    preserves_pre_existing: None,
                },
                SyntheticMountTarget {
                    path: dir_path.clone(),
                    kind: SyntheticMountTargetKind::EmptyDirectory,
                    preserves_pre_existing: None,
                },
            ];
            let guard = super::super::acquire_synthetic_targets(&targets, reg.path()).unwrap();
            assert!(file_path.exists());
            assert!(dir_path.is_dir());
            guard.cleanup_now();
            assert!(!file_path.exists());
            assert!(!dir_path.exists());
            // Idempotent second cleanup.
            guard.cleanup_now();
        }

        #[test]
        fn co_ownership_cleans_up_when_creator_exits_before_borrower() {
            let ws = tempfile::tempdir().unwrap();
            let reg = test_registry();
            let target_path = ws.path().join(".git");
            let targets = vec![SyntheticMountTarget {
                path: target_path.clone(),
                kind: SyntheticMountTargetKind::EmptyDirectory,
                preserves_pre_existing: None,
            }];
            let creator = super::super::acquire_synthetic_targets(&targets, reg.path()).unwrap();
            let borrower = super::super::acquire_synthetic_targets(&targets, reg.path()).unwrap();
            assert!(target_path.is_dir());

            // Creator exits FIRST; borrower must keep the placeholder alive.
            creator.cleanup_now();
            assert!(
                target_path.is_dir(),
                "placeholder must survive while borrower holds a lease"
            );

            // Borrower exits LAST; placeholder must now be unlinked.
            borrower.cleanup_now();
            assert!(
                !target_path.exists(),
                "last co-owner must unlink the synthetic placeholder"
            );
        }

        #[test]
        fn preserves_pre_existing_empty_object() {
            let ws = tempfile::tempdir().unwrap();
            let reg = test_registry();
            let file_path = ws.path().join("empty.txt");
            fs::write(&file_path, b"").unwrap();
            let stat = fs::symlink_metadata(&file_path).unwrap();
            use std::os::unix::fs::MetadataExt;
            let id = FileIdentity {
                dev: stat.dev(),
                ino: stat.ino(),
            };
            let targets = vec![SyntheticMountTarget {
                path: file_path.clone(),
                kind: SyntheticMountTargetKind::EmptyFile,
                preserves_pre_existing: Some(id),
            }];
            let guard = super::super::acquire_synthetic_targets(&targets, reg.path()).unwrap();
            guard.cleanup_now();
            assert!(
                file_path.exists(),
                "pre-existing host empty file must never be deleted"
            );
        }

        #[test]
        fn rejects_non_empty_or_symlink_and_rolls_back_earlier_targets() {
            let ws = tempfile::tempdir().unwrap();
            let reg = test_registry();
            let first = ws.path().join("first-created");
            let occupied = ws.path().join("occupied");
            fs::write(&occupied, b"user-data").unwrap();
            let targets = vec![
                SyntheticMountTarget {
                    path: first.clone(),
                    kind: SyntheticMountTargetKind::EmptyFile,
                    preserves_pre_existing: None,
                },
                SyntheticMountTarget {
                    path: occupied.clone(),
                    kind: SyntheticMountTargetKind::EmptyFile,
                    preserves_pre_existing: None,
                },
            ];
            let err = super::super::acquire_synthetic_targets(&targets, reg.path()).unwrap_err();
            assert!(err.to_string().contains("[sandbox-denied:write]"), "{err}");
            assert!(!first.exists(), "rollback must clean up earlier targets");
            assert_eq!(fs::read(&occupied).unwrap(), b"user-data");
        }

        #[test]
        fn replacement_attack_prevents_unlink_of_replaced_file() {
            let ws = tempfile::tempdir().unwrap();
            let reg = test_registry();
            let file_path = ws.path().join("target");
            let targets = vec![SyntheticMountTarget {
                path: file_path.clone(),
                kind: SyntheticMountTargetKind::EmptyFile,
                preserves_pre_existing: None,
            }];
            let guard = super::super::acquire_synthetic_targets(&targets, reg.path()).unwrap();
            fs::remove_file(&file_path).unwrap();
            fs::write(&file_path, b"replacement").unwrap();
            guard.cleanup_now();
            assert_eq!(
                fs::read(&file_path).unwrap(),
                b"replacement",
                "cleanup must not delete a replaced file"
            );
        }

        #[test]
        fn stale_lease_takeover_cleans_up_placeholder() {
            let ws = tempfile::tempdir().unwrap();
            let reg = test_registry();
            let target_path = ws.path().join(".loom");
            let targets = vec![SyntheticMountTarget {
                path: target_path.clone(),
                kind: SyntheticMountTargetKind::EmptyDirectory,
                preserves_pre_existing: None,
            }];
            // Simulate a crashed process: placeholder exists + unlocked lease file.
            fs::create_dir(&target_path).unwrap();
            let parent_stat = fs::symlink_metadata(ws.path()).unwrap();
            let leaf_stat = fs::symlink_metadata(&target_path).unwrap();
            use std::os::unix::fs::MetadataExt;
            let obj_dir = reg.path().join("objects").join(format!(
                "object-{}-{}-{}-{}",
                parent_stat.dev(),
                parent_stat.ino(),
                leaf_stat.dev(),
                leaf_stat.ino()
            ));
            fs::create_dir_all(&obj_dir).unwrap();
            fs::write(obj_dir.join("999999-1"), b"").unwrap();
            let guard = super::super::acquire_synthetic_targets(&targets, reg.path()).unwrap();
            guard.cleanup_now();
            assert!(
                !target_path.exists(),
                "stale lease takeover must clean up the placeholder on exit"
            );
        }
    }
}
