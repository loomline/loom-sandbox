//! Host-side `SandboxFsBackend` enforcing the policy with `openat` +
//! `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` path traversal.

use std::io::{Read, Write};
use std::path::{Component, Path};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use loom_core::CancellationToken;
use loom_sandbox_core::{AuditLog, AuditRecord, DenyKind, SandboxError, SandboxPolicy};

use loom_tools::fs::{FsBackend, FsError, FsMetadata, FsWriteOptions};

use crate::path_policy::{SandboxPathPolicy, SharedPolicy};
use crate::stats::SandboxStats;

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

/// Policy-enforcing filesystem backend executing inside the host tool process.
#[derive(Clone)]
pub struct SandboxFsBackend {
    path_policy: SharedPolicy,
    audit: Option<Arc<AuditLog>>,
    stats: Option<Arc<SandboxStats>>,
    session_id: String,
}

impl std::fmt::Debug for SandboxFsBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxFsBackend")
            .field(
                "workspace_root",
                &self.path_policy.snapshot().workspace_root,
            )
            .finish()
    }
}

impl SandboxFsBackend {
    pub fn new(policy: SandboxPolicy) -> Self {
        Self {
            path_policy: SharedPolicy::new(policy),
            audit: None,
            stats: None,
            session_id: "default".to_string(),
        }
    }

    pub fn with_shared_policy(policy: SharedPolicy) -> Self {
        Self {
            path_policy: policy,
            audit: None,
            stats: None,
            session_id: "default".to_string(),
        }
    }

    pub fn shared_policy(&self) -> SharedPolicy {
        self.path_policy.clone()
    }

    pub fn with_audit(mut self, audit: Arc<AuditLog>) -> Self {
        self.session_id = audit.session_id().to_string();
        self.audit = Some(audit);
        self
    }

    pub fn with_stats(mut self, stats: Arc<SandboxStats>) -> Self {
        self.stats = Some(stats);
        self
    }

    pub fn policy(&self) -> SandboxPolicy {
        self.path_policy.snapshot()
    }

    pub fn path_policy(&self) -> SandboxPathPolicy {
        self.path_policy.path_policy()
    }

    fn deny(&self, kind: DenyKind, target: &Path, hint: impl Into<String>) -> FsError {
        let hint = hint.into();
        let target_str = target.display().to_string();
        if let Some(stats) = &self.stats {
            stats.record(kind);
        }
        if let Some(audit) = &self.audit {
            let _ = audit.append(AuditRecord::denial(
                self.session_id.clone(),
                kind,
                target_str.clone(),
                hint.clone(),
            ));
        }
        let err = SandboxError::denied(kind, target_str, hint);
        FsError::permission(err.to_string())
    }
}

#[cfg(unix)]
fn open_last_and_traverse(
    path: &Path,
    kind: DenyKind,
    open_final: impl FnOnce(
        std::os::fd::RawFd,
        &std::ffi::CStr,
    ) -> Result<std::os::fd::OwnedFd, FsError>,
    backend: &SandboxFsBackend,
) -> Result<std::os::fd::OwnedFd, FsError> {
    use std::ffi::CString;
    use std::os::fd::{FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;

    let components = path_components(path)?;
    if components.is_empty() {
        return Err(FsError::tool_error("cannot open filesystem root"));
    }
    let root_c = CString::new("/").expect("root cstring");
    let root_fd_rc = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd_rc < 0 {
        return Err(FsError::tool_error(format!(
            "failed to open filesystem root: {}",
            std::io::Error::last_os_error()
        )));
    }
    let mut dir_fd: OwnedFd = unsafe { OwnedFd::from_raw_fd(root_fd_rc) };
    let last = components.len() - 1;
    for name in &components[..last] {
        let cstr = CString::new(name.as_bytes())
            .map_err(|_| FsError::tool_error("path contains interior NUL byte"))?;
        let fd_rc = unsafe {
            libc::openat(
                std::os::fd::AsRawFd::as_raw_fd(&dir_fd) as RawFd,
                cstr.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd_rc < 0 {
            let err = std::io::Error::last_os_error();
            return Err(map_open_error(
                backend,
                &err,
                path,
                kind,
                "refusing to traverse symlink or non-directory component",
            ));
        }
        dir_fd = unsafe { OwnedFd::from_raw_fd(fd_rc) };
    }
    let final_c = CString::new(components[last].as_bytes())
        .map_err(|_| FsError::tool_error("path contains interior NUL byte"))?;
    open_final(std::os::fd::AsRawFd::as_raw_fd(&dir_fd) as RawFd, &final_c)
}

#[cfg(unix)]
fn map_open_error(
    backend: &SandboxFsBackend,
    err: &std::io::Error,
    path: &Path,
    kind: DenyKind,
    symlink_hint: &str,
) -> FsError {
    let raw = err.raw_os_error().unwrap_or(0);
    if raw == libc::ELOOP || raw == libc::ENOTDIR {
        return backend.deny(kind, path, symlink_hint);
    }
    if raw == libc::ENOENT {
        return FsError::tool_error(format!("path not found: {}", path.display()));
    }
    if raw == libc::EACCES || raw == libc::EPERM {
        return FsError::permission(format!("permission denied: {}", path.display()));
    }
    FsError::tool_error(format!("{}: {err}", path.display()))
}

#[cfg(unix)]
fn path_components(path: &Path) -> Result<Vec<std::ffi::OsString>, FsError> {
    use std::os::unix::ffi::OsStringExt;

    let mut out = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(part) => out.push(part.to_os_string()),
            Component::ParentDir => {
                return Err(FsError::permission(format!(
                    "refusing path containing '..': {}",
                    path.display()
                )));
            }
            Component::Prefix(_) => {
                return Err(FsError::tool_error("unsupported path prefix"));
            }
        }
    }
    let _ = std::ffi::OsString::from_vec;
    Ok(out)
}

#[cfg(unix)]
fn read_file_nofollow(backend: &SandboxFsBackend, path: &Path) -> Result<Vec<u8>, FsError> {
    use std::os::fd::FromRawFd;

    let fd = open_last_and_traverse(
        path,
        DenyKind::Read,
        |dir_fd, name| {
            let fd_rc = unsafe {
                libc::openat(
                    dir_fd,
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd_rc < 0 {
                let err = std::io::Error::last_os_error();
                let raw = err.raw_os_error().unwrap_or(0);
                if raw == libc::ELOOP {
                    return Err(backend.deny(DenyKind::Read, path, "refusing to follow symlink"));
                }
                if raw == libc::ENOENT {
                    return Err(FsError::tool_error(format!(
                        "path not found: {}",
                        path.display()
                    )));
                }
                if raw == libc::EISDIR {
                    return Err(FsError::tool_error(format!(
                        "path is a directory: {}",
                        path.display()
                    )));
                }
                return Err(FsError::tool_error(format!("{}: {err}", path.display())));
            }
            Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd_rc) })
        },
        backend,
    )?;
    let mut file = std::fs::File::from(fd);
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|err| FsError::tool_error(format!("read {}: {err}", path.display())))?;
    Ok(bytes)
}

#[cfg(unix)]
fn metadata_nofollow(
    backend: &SandboxFsBackend,
    path: &Path,
    kind: DenyKind,
) -> Result<FsMetadata, FsError> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    // Traverse parent directories with O_NOFOLLOW, then fstatat the final entry.
    let components = path_components(path)?;
    if components.is_empty() {
        return Err(FsError::tool_error("cannot stat filesystem root"));
    }
    let root_c = CString::new("/").expect("root cstring");
    let root_fd_rc = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd_rc < 0 {
        return Err(FsError::tool_error(format!(
            "failed to open filesystem root: {}",
            std::io::Error::last_os_error()
        )));
    }
    let mut dir_fd: OwnedFd = unsafe { OwnedFd::from_raw_fd(root_fd_rc) };
    let last = components.len() - 1;
    for name in &components[..last] {
        let cstr = CString::new(name.as_bytes())
            .map_err(|_| FsError::tool_error("path contains interior NUL byte"))?;
        let fd_rc = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                cstr.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd_rc < 0 {
            let err = std::io::Error::last_os_error();
            return Err(map_open_error(
                backend,
                &err,
                path,
                kind,
                "refusing to traverse symlink component",
            ));
        }
        dir_fd = unsafe { OwnedFd::from_raw_fd(fd_rc) };
    }
    let final_c = CString::new(components[last].as_bytes())
        .map_err(|_| FsError::tool_error("path contains interior NUL byte"))?;
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            final_c.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Err(FsError::tool_error(format!(
                "path not found: {}",
                path.display()
            )));
        }
        return Err(FsError::tool_error(format!(
            "metadata {}: {err}",
            path.display()
        )));
    }
    let mode = stat.st_mode & libc::S_IFMT;
    Ok(FsMetadata {
        len: stat.st_size as u64,
        is_file: mode == libc::S_IFREG,
        is_dir: mode == libc::S_IFDIR,
        is_symlink: mode == libc::S_IFLNK,
    })
}

#[cfg(unix)]
fn write_atomic_nofollow(
    backend: &SandboxFsBackend,
    path: &Path,
    bytes: &[u8],
    create_parents: bool,
) -> Result<(), FsError> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;

    let components = path_components(path)?;
    if components.is_empty() {
        return Err(FsError::tool_error("cannot write filesystem root"));
    }
    let root_c = CString::new("/").expect("root cstring");
    let root_fd_rc = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd_rc < 0 {
        return Err(FsError::tool_error(format!(
            "failed to open filesystem root: {}",
            std::io::Error::last_os_error()
        )));
    }
    let mut dir_fd: OwnedFd = unsafe { OwnedFd::from_raw_fd(root_fd_rc) };
    let last = components.len() - 1;
    for name in &components[..last] {
        let cstr = CString::new(name.as_bytes())
            .map_err(|_| FsError::tool_error("path contains interior NUL byte"))?;
        let mut fd_rc = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                cstr.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd_rc < 0 {
            let err = std::io::Error::last_os_error();
            if create_parents && err.raw_os_error() == Some(libc::ENOENT) {
                let mk = unsafe { libc::mkdirat(dir_fd.as_raw_fd(), cstr.as_ptr(), 0o755) };
                if mk < 0 {
                    let mk_err = std::io::Error::last_os_error();
                    if mk_err.raw_os_error() != Some(libc::EEXIST) {
                        return Err(FsError::tool_error(format!(
                            "create parent directory for {}: {mk_err}",
                            path.display()
                        )));
                    }
                }
                fd_rc = unsafe {
                    libc::openat(
                        dir_fd.as_raw_fd(),
                        cstr.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if fd_rc < 0 {
                    let err2 = std::io::Error::last_os_error();
                    return Err(map_open_error(
                        backend,
                        &err2,
                        path,
                        DenyKind::Write,
                        "refusing to traverse symlink component",
                    ));
                }
            } else {
                return Err(map_open_error(
                    backend,
                    &err,
                    path,
                    DenyKind::Write,
                    "refusing to traverse symlink component",
                ));
            }
        }
        dir_fd = unsafe { OwnedFd::from_raw_fd(fd_rc) };
    }
    let parent_fd = dir_fd.as_raw_fd();
    let final_name = &components[last];
    let final_c = CString::new(final_name.as_bytes())
        .map_err(|_| FsError::tool_error("path contains interior NUL byte"))?;
    // Refuse to replace a symlink or directory.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            parent_fd,
            final_c.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        let mode = stat.st_mode & libc::S_IFMT;
        if mode == libc::S_IFLNK {
            return Err(backend.deny(
                DenyKind::Write,
                path,
                "refusing to write through symlink target",
            ));
        }
        if mode == libc::S_IFDIR {
            return Err(FsError::tool_error(format!(
                "cannot write to directory: {}",
                path.display()
            )));
        }
    }
    let existing_mode = if rc == 0 && (stat.st_mode & libc::S_IFMT) == libc::S_IFREG {
        Some(stat.st_mode & 0o7777)
    } else {
        None
    };
    let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let temp_name = format!(".loom-sandbox-tmp-{}-{id}", std::process::id());
    let temp_c = CString::new(temp_name.clone()).expect("temp name cstring");
    let create_mode: libc::c_uint = if existing_mode.is_some() {
        0o600
    } else {
        0o666
    };
    let fd_rc = unsafe {
        libc::openat(
            parent_fd,
            temp_c.as_ptr(),
            libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            create_mode,
        )
    };
    if fd_rc < 0 {
        let err = std::io::Error::last_os_error();
        return Err(FsError::tool_error(format!(
            "create temporary file for {}: {err}",
            path.display()
        )));
    }
    let temp_fd: RawFd = fd_rc;
    let write_result = (|| -> std::io::Result<()> {
        let mut file = unsafe { std::fs::File::from_raw_fd(temp_fd) };
        file.write_all(bytes)?;
        if let Some(mode) = existing_mode
            && unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_result {
        unsafe {
            libc::unlinkat(parent_fd, temp_c.as_ptr(), 0);
        }
        return Err(FsError::tool_error(format!(
            "write {}: {err}",
            path.display()
        )));
    }
    let rename_rc =
        unsafe { libc::renameat(parent_fd, temp_c.as_ptr(), parent_fd, final_c.as_ptr()) };
    if rename_rc < 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::unlinkat(parent_fd, temp_c.as_ptr(), 0);
        }
        return Err(FsError::tool_error(format!(
            "rename into {}: {err}",
            path.display()
        )));
    }
    Ok(())
}

#[async_trait]
impl FsBackend for SandboxFsBackend {
    async fn metadata(
        &self,
        path: &Path,
        cancel: CancellationToken,
    ) -> Result<FsMetadata, FsError> {
        if cancel.is_cancelled() {
            return Err(FsError::cancelled("metadata cancelled"));
        }
        let prepared = match self.path_policy.path_policy().check_read(path) {
            Ok(path) => path,
            Err((kind, target, hint)) => return Err(self.deny(kind, &target, hint)),
        };
        let backend = self.clone();
        tokio::task::spawn_blocking(move || {
            #[cfg(unix)]
            {
                metadata_nofollow(&backend, &prepared, DenyKind::Read)
            }
            #[cfg(not(unix))]
            {
                let meta = std::fs::symlink_metadata(&prepared)
                    .map_err(|err| FsError::tool_error(format!("{err}")))?;
                Ok(FsMetadata {
                    len: meta.len(),
                    is_file: meta.is_file(),
                    is_dir: meta.is_dir(),
                    is_symlink: meta.file_type().is_symlink(),
                })
            }
        })
        .await
        .map_err(|err| FsError::tool_error(format!("metadata task failed: {err}")))?
    }

    async fn read_bytes(&self, path: &Path, cancel: CancellationToken) -> Result<Vec<u8>, FsError> {
        if cancel.is_cancelled() {
            return Err(FsError::cancelled("read cancelled"));
        }
        let prepared = match self.path_policy.path_policy().check_read(path) {
            Ok(path) => path,
            Err((kind, target, hint)) => return Err(self.deny(kind, &target, hint)),
        };
        let backend = self.clone();
        tokio::task::spawn_blocking(move || {
            #[cfg(unix)]
            {
                read_file_nofollow(&backend, &prepared)
            }
            #[cfg(not(unix))]
            {
                if std::fs::symlink_metadata(&prepared)
                    .is_ok_and(|meta| meta.file_type().is_symlink())
                {
                    return Err(backend.deny(
                        DenyKind::Read,
                        &prepared,
                        "refusing to read symlink",
                    ));
                }
                std::fs::read(&prepared).map_err(|err| {
                    FsError::tool_error(format!("read {}: {err}", prepared.display()))
                })
            }
        })
        .await
        .map_err(|err| FsError::tool_error(format!("read task failed: {err}")))?
    }

    async fn write_atomic(
        &self,
        path: &Path,
        bytes: &[u8],
        options: FsWriteOptions,
        cancel: CancellationToken,
    ) -> Result<(), FsError> {
        if cancel.is_cancelled() {
            return Err(FsError::cancelled("write cancelled"));
        }
        let prepared = match self.path_policy.path_policy().check_write(path) {
            Ok(path) => path,
            Err((kind, target, hint)) => return Err(self.deny(kind, &target, hint)),
        };
        let backend = self.clone();
        let data = bytes.to_vec();
        let create_parents = options.create_parents;
        tokio::task::spawn_blocking(move || {
            #[cfg(unix)]
            {
                write_atomic_nofollow(&backend, &prepared, &data, create_parents)
            }
            #[cfg(not(unix))]
            {
                if let Some(parent) = prepared.parent()
                    && create_parents
                {
                    std::fs::create_dir_all(parent)
                        .map_err(|err| FsError::tool_error(format!("{err}")))?;
                }
                if std::fs::symlink_metadata(&prepared)
                    .is_ok_and(|meta| meta.file_type().is_symlink())
                {
                    return Err(backend.deny(
                        DenyKind::Write,
                        &prepared,
                        "refusing to write through symlink target",
                    ));
                }
                std::fs::write(&prepared, &data).map_err(|err| {
                    FsError::tool_error(format!("write {}: {err}", prepared.display()))
                })
            }
        })
        .await
        .map_err(|err| FsError::tool_error(format!("write task failed: {err}")))?
    }

    async fn verify_write_target(
        &self,
        path: &Path,
        _options: &FsWriteOptions,
        cancel: CancellationToken,
    ) -> Result<(), FsError> {
        if cancel.is_cancelled() {
            return Err(FsError::cancelled("write cancelled"));
        }
        let prepared = match self.path_policy.path_policy().check_write(path) {
            Ok(path) => path,
            Err((kind, target, hint)) => return Err(self.deny(kind, &target, hint)),
        };
        let backend = self.clone();
        tokio::task::spawn_blocking(move || {
            #[cfg(unix)]
            {
                match metadata_nofollow(&backend, &prepared, DenyKind::Write) {
                    Ok(meta) if meta.is_symlink => Err(backend.deny(
                        DenyKind::Write,
                        &prepared,
                        "refusing to write through symlink target",
                    )),
                    Ok(_) => Ok(()),
                    Err(err)
                        if err.kind == loom_core::ErrorKind::ToolError
                            && err.message.contains("path not found") =>
                    {
                        Ok(())
                    }
                    Err(err) => Err(err),
                }
            }
            #[cfg(not(unix))]
            {
                if std::fs::symlink_metadata(&prepared)
                    .is_ok_and(|meta| meta.file_type().is_symlink())
                {
                    return Err(backend.deny(
                        DenyKind::Write,
                        &prepared,
                        "refusing to write through symlink target",
                    ));
                }
                Ok(())
            }
        })
        .await
        .map_err(|err| FsError::tool_error(format!("verify task failed: {err}")))?
    }

    async fn verify_read_target(
        &self,
        path: &Path,
        _root: &Path,
        _display_path: &str,
        cancel: CancellationToken,
    ) -> Result<(), FsError> {
        if cancel.is_cancelled() {
            return Err(FsError::cancelled("read cancelled"));
        }
        let prepared = match self.path_policy.path_policy().check_read(path) {
            Ok(path) => path,
            Err((kind, target, hint)) => return Err(self.deny(kind, &target, hint)),
        };
        let backend = self.clone();
        tokio::task::spawn_blocking(move || {
            #[cfg(unix)]
            {
                match metadata_nofollow(&backend, &prepared, DenyKind::Read) {
                    Ok(meta) if meta.is_symlink => {
                        Err(backend.deny(DenyKind::Read, &prepared, "refusing to read symlink"))
                    }
                    Ok(_) => Ok(()),
                    Err(err)
                        if err.kind == loom_core::ErrorKind::ToolError
                            && err.message.contains("path not found") =>
                    {
                        Ok(())
                    }
                    Err(err) => Err(err),
                }
            }
            #[cfg(not(unix))]
            {
                if std::fs::symlink_metadata(&prepared)
                    .is_ok_and(|meta| meta.file_type().is_symlink())
                {
                    return Err(backend.deny(
                        DenyKind::Read,
                        &prepared,
                        "refusing to read symlink",
                    ));
                }
                Ok(())
            }
        })
        .await
        .map_err(|err| FsError::tool_error(format!("verify task failed: {err}")))?
    }
}
