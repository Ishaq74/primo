//! Read-only discovery of the current process's cgroup v2 placement.
//!
//! This reports kernel-visible prerequisites only. It does not prove that the
//! caller can create child cgroups, change controller settings, or enforce
//! limits. Those properties require a separate guarded setup and read-back
//! phase before any untrusted process is allowed to execute.

use crate::{
    linux_sandbox_plan::{MountAccess, MountPlan},
    security::{NetworkPolicy, ResourceLimits},
    workspace::Workspace,
};
use std::{
    collections::BTreeSet,
    fs,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

const REQUIRED_CONTROLLERS: [&str; 2] = ["memory", "pids"];
const MAX_CGROUP_CONTROL_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PROC_METADATA_BYTES: u64 = 4 * 1024 * 1024;
const MAX_BUBBLEWRAP_INFO_BYTES: usize = 4096;
const MAX_BUBBLEWRAP_VERSION_BYTES: usize = 256;

/// Bubblewrap release version parsed from its bounded --version output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct BubblewrapVersion {
    major: u32,
    minor: u32,
    patch: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BubblewrapVersionError {
    MissingVersion,
    InvalidVersion,
    UnsupportedVersion {
        found: BubblewrapVersion,
        minimum: BubblewrapVersion,
    },
}

impl BubblewrapVersion {
    const MINIMUM_FD_MOUNT_VERSION: Self = Self {
        major: 0,
        minor: 12,
        patch: 0,
    };

    pub(crate) fn parse(output: &str) -> Result<Self, BubblewrapVersionError> {
        let token = output
            .split_whitespace()
            .find(|token| {
                token
                    .strip_prefix('v')
                    .unwrap_or(token)
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_digit)
            })
            .ok_or(BubblewrapVersionError::MissingVersion)?;
        let token = token.strip_prefix('v').unwrap_or(token);
        if token.contains('-') {
            return Err(BubblewrapVersionError::InvalidVersion);
        }
        let version = token
            .split_once('+')
            .map_or(token, |(version, _build)| version);
        let mut components = version.split('.');
        let major = parse_version_component(components.next())?;
        let minor = parse_version_component(components.next())?;
        let patch = parse_version_component(components.next())?;
        if components.next().is_some() {
            return Err(BubblewrapVersionError::InvalidVersion);
        }
        Ok(Self {
            major,
            minor,
            patch,
        })
    }

    pub(crate) fn require_fd_mount_support(self) -> Result<(), BubblewrapVersionError> {
        if self < Self::MINIMUM_FD_MOUNT_VERSION {
            return Err(BubblewrapVersionError::UnsupportedVersion {
                found: self,
                minimum: Self::MINIMUM_FD_MOUNT_VERSION,
            });
        }
        Ok(())
    }
}

impl std::fmt::Display for BubblewrapVersionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingVersion => formatter.write_str("Bubblewrap --version output contains no version"),
            Self::InvalidVersion => formatter.write_str("Bubblewrap version is not a stable major.minor.patch value"),
            Self::UnsupportedVersion { found, minimum } => write!(
                formatter,
                "Bubblewrap {found} is too old; version {minimum} or newer is required for bind-fd mounts"
            ),
        }
    }
}

impl std::error::Error for BubblewrapVersionError {}

impl std::fmt::Display for BubblewrapVersion {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

fn parse_version_component(component: Option<&str>) -> Result<u32, BubblewrapVersionError> {
    let component = component.ok_or(BubblewrapVersionError::InvalidVersion)?;
    if component.is_empty() || !component.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(BubblewrapVersionError::InvalidVersion);
    }
    component
        .parse()
        .map_err(|_| BubblewrapVersionError::InvalidVersion)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CgroupV2Probe {
    mount_point: PathBuf,
    current_cgroup: PathBuf,
    available_controllers: BTreeSet<String>,
    enabled_for_children: BTreeSet<String>,
}

impl CgroupV2Probe {
    pub(crate) fn mount_point(&self) -> &Path {
        &self.mount_point
    }

    pub(crate) fn current_cgroup(&self) -> &Path {
        &self.current_cgroup
    }

    pub(crate) fn available_controllers(&self) -> &BTreeSet<String> {
        &self.available_controllers
    }

    pub(crate) fn enabled_for_children(&self) -> &BTreeSet<String> {
        &self.enabled_for_children
    }

    /// Controllers visible in the current cgroup and enabled for its children.
    /// This still says nothing about write permission or successful limit setup.
    pub(crate) fn required_controllers_enabled_for_children(&self) -> bool {
        REQUIRED_CONTROLLERS.iter().all(|controller| {
            self.available_controllers.contains(*controller)
                && self.enabled_for_children.contains(*controller)
        })
    }
}

#[derive(Debug)]
pub(crate) enum CgroupProbeError {
    Io { path: PathBuf, source: io::Error },
    TooLarge { path: PathBuf, limit: u64 },
    CgroupV2MountNotFound,
    UnifiedCgroupEntryNotFound,
    CgroupPathOutsideMount,
    InvalidCgroupPath,
    InvalidMountInfo,
}

impl std::fmt::Display for CgroupProbeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(formatter, "reading {}: {source}", path.display())
            }
            Self::TooLarge { path, limit } => write!(
                formatter,
                "proc metadata {} exceeds the {limit}-byte read limit",
                path.display()
            ),
            Self::CgroupV2MountNotFound => formatter.write_str("no cgroup v2 mount found"),
            Self::UnifiedCgroupEntryNotFound => {
                formatter.write_str("no unified cgroup v2 entry found in /proc/self/cgroup")
            }
            Self::CgroupPathOutsideMount => {
                formatter.write_str("the process cgroup path is outside the cgroup2 mount root")
            }
            Self::InvalidCgroupPath => {
                formatter.write_str("the process cgroup path is not a normalized absolute path")
            }
            Self::InvalidMountInfo => formatter.write_str("invalid /proc mountinfo entry"),
        }
    }
}

impl std::error::Error for CgroupProbeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Inspect procfs without modifying cgroup state. The argument is the procfs
/// root, which also makes parsing testable with a synthetic proc tree.
pub(crate) fn probe_cgroup_v2(proc_root: &Path) -> Result<CgroupV2Probe, CgroupProbeError> {
    let mountinfo_path = proc_root.join("self/mountinfo");
    let mountinfo = read_to_string(&mountinfo_path)?;
    let (mount_root, mount_point) =
        find_cgroup2_mount(&mountinfo)?.ok_or(CgroupProbeError::CgroupV2MountNotFound)?;
    if !is_normalized_absolute_path(&mount_root)
        || !is_normalized_absolute_path(&mount_point)
    {
        return Err(CgroupProbeError::InvalidMountInfo);
    }

    let cgroup_path_file = proc_root.join("self/cgroup");
    let cgroup_text = read_to_string(&cgroup_path_file)?;
    let cgroup_path =
        find_unified_cgroup(&cgroup_text).ok_or(CgroupProbeError::UnifiedCgroupEntryNotFound)?;
    if !is_normalized_absolute_path(&cgroup_path) {
        return Err(CgroupProbeError::InvalidCgroupPath);
    }
    let relative_path = cgroup_path
        .strip_prefix(&mount_root)
        .map_err(|_| CgroupProbeError::CgroupPathOutsideMount)?;
    let current_cgroup = mount_point.join(relative_path);
    if !current_cgroup.starts_with(&mount_point) {
        return Err(CgroupProbeError::CgroupPathOutsideMount);
    }

    let controllers_path = current_cgroup.join("cgroup.controllers");
    let subtree_path = current_cgroup.join("cgroup.subtree_control");
    let available_controllers = read_words(&controllers_path)?;
    // The read representation is a whitespace-separated controller list.
    // The +/- prefixes belong to writes to cgroup.subtree_control, not reads.
    let enabled_for_children = read_words(&subtree_path)?;

    Ok(CgroupV2Probe {
        mount_point,
        current_cgroup,
        available_controllers,
        enabled_for_children,
    })
}

/// Open the discovered cgroup directory relative to a retained filesystem-root
/// descriptor. openat2 resolves the complete path beneath that descriptor and
/// refuses symlinks and magic links in every component.
pub(crate) fn open_cgroup_directory(
    filesystem_root: &File,
    mount_point: &Path,
    current_cgroup: &Path,
) -> Result<File, CgroupDirectoryOpenError> {
    if !is_normalized_absolute_path(mount_point)
        || !is_normalized_absolute_path(current_cgroup)
    {
        return Err(CgroupDirectoryOpenError::InvalidPath);
    }
    let relative_cgroup = current_cgroup
        .strip_prefix(mount_point)
        .map_err(|_| CgroupDirectoryOpenError::OutsideMount)?;
    let relative_path = mount_point
        .strip_prefix("/")
        .map_err(|_| CgroupDirectoryOpenError::InvalidPath)?
        .join(relative_cgroup);
    let relative_path = if relative_path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        relative_path.as_path()
    };
    if relative_path.components().any(|component| {
        !matches!(component, Component::Normal(_) | Component::CurDir)
    }) {
        return Err(CgroupDirectoryOpenError::InvalidPath);
    }

    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(relative_path.as_os_str().as_bytes())
        .map_err(|_| CgroupDirectoryOpenError::InvalidPath)?;
    #[repr(C)]
    struct OpenHow { flags: u64, mode: u64, resolve: u64 }
    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;
    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };

    // SAFETY: the root descriptor and syscall inputs remain valid for the call.
    // A successful descriptor is owned exactly once below.
    let descriptor = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            filesystem_root.as_raw_fd(),
            path.as_ptr(),
            &how,
            std::mem::size_of::<OpenHow>(),
        )
    } as libc::c_int;
    if descriptor < 0 {
        return Err(CgroupDirectoryOpenError::Io(io::Error::last_os_error()));
    }
    // SAFETY: openat2 returned a new descriptor and ownership is transferred once.
    let directory = unsafe { File::from_raw_fd(descriptor) };
    let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes the provided structure on success.
    if unsafe { libc::fstatfs(directory.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
        return Err(CgroupDirectoryOpenError::Io(io::Error::last_os_error()));
    }
    // SAFETY: fstatfs succeeded and initialized the structure.
    let filesystem = unsafe { filesystem.assume_init() };
    const CGROUP2_SUPER_MAGIC: libc::c_long = 0x6367_7270;
    if filesystem.f_type as libc::c_long != CGROUP2_SUPER_MAGIC {
        return Err(CgroupDirectoryOpenError::NotCgroup2);
    }
    Ok(directory)
}

#[derive(Debug)]
pub(crate) enum CgroupDirectoryOpenError {
    InvalidPath,
    OutsideMount,
    NotCgroup2,
    Io(io::Error),
}

impl std::fmt::Display for CgroupDirectoryOpenError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPath => formatter.write_str("cgroup directory path is not normalized"),
            Self::OutsideMount => formatter.write_str("cgroup directory is outside its mount"),
            Self::NotCgroup2 => formatter.write_str("opened directory is not on cgroup v2"),
            Self::Io(source) => write!(formatter, "opening cgroup directory: {source}"),
        }
    }
}

impl std::error::Error for CgroupDirectoryOpenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(source) => Some(source),
            _ => None,
        }
    }
}

/// A single safe cgroup directory name, never a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CgroupChildName(std::ffi::CString);

impl CgroupChildName {
    pub(crate) fn new(value: &str) -> Result<Self, CgroupChildNameError> {
        if value.is_empty()
            || value.len() > 255
            || value == "."
            || value == ".."
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(CgroupChildNameError::Invalid);
        }
        let value = std::ffi::CString::new(value).map_err(|_| CgroupChildNameError::Invalid)?;
        Ok(Self(value))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CgroupChildNameError {
    Invalid,
}

impl std::fmt::Display for CgroupChildNameError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("cgroup child name must be one safe ASCII path component")
    }
}

impl std::error::Error for CgroupChildNameError {}

/// Ensure the child name still identifies the directory handle retained at creation.
/// The caller must exclusively control the parent between this check and removal.
fn verify_cgroup_child_handle_identity(
    parent: &File,
    name: &CgroupChildName,
    expected_child: &File,
) -> Result<(), CgroupChildRemoveError> {
    let mut expected = std::mem::MaybeUninit::<libc::stat>::uninit();
    let mut named = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat/fstatat initialize their output structures on success.
    if unsafe { libc::fstat(expected_child.as_raw_fd(), expected.as_mut_ptr()) } != 0
        || unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                name.0.as_ptr(),
                named.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
    {
        return Err(CgroupChildRemoveError::Io {
            path: PathBuf::from(name.0.to_string_lossy().as_ref()),
            source: io::Error::last_os_error(),
        });
    }
    // SAFETY: both stat calls succeeded and initialized their structures.
    let expected = unsafe { expected.assume_init() };
    let named = unsafe { named.assume_init() };
    if expected.st_dev != named.st_dev || expected.st_ino != named.st_ino {
        return Err(CgroupChildRemoveError::EntryReplaced);
    }
    Ok(())
}

/// Create and open one child cgroup relative to a retained parent directory.
///
/// This mutates cgroupfs by creating an empty child. The caller must
/// exclusively control the parent directory, establish that it is a delegated
/// cgroup, and separately handle controller activation, no-internal-process
/// constraints, limit writes/readback, process placement, and final removal.
/// No process is moved or started here. If opening or validating the new child
/// fails, this function attempts to remove the empty child before returning;
/// a cleanup failure is included in the returned error.
pub(crate) fn create_cgroup_child(
    parent: &File,
    name: &CgroupChildName,
) -> Result<File, CgroupChildCreateError> {
    // Validate the parent filesystem before creating anything. This keeps a
    // failed preflight from leaving an ordinary directory behind.
    let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes the structure on success.
    if unsafe { libc::fstatfs(parent.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
        return Err(CgroupChildCreateError::Io(io::Error::last_os_error()));
    }
    // SAFETY: fstatfs succeeded and initialized the structure.
    let filesystem = unsafe { filesystem.assume_init() };
    const CGROUP2_SUPER_MAGIC: libc::c_long = 0x6367_7270;
    if filesystem.f_type as libc::c_long != CGROUP2_SUPER_MAGIC {
        return Err(CgroupChildCreateError::NotCgroup2);
    }

    // SAFETY: parent is a borrowed directory descriptor and the name is a
    // validated, NUL-terminated single component.
    let created = unsafe { libc::mkdirat(parent.as_raw_fd(), name.0.as_ptr(), 0o700) };
    if created != 0 {
        return Err(CgroupChildCreateError::Io(io::Error::last_os_error()));
    }

    // SAFETY: the same retained parent descriptor and validated component are
    // used for a no-follow directory open. Ownership transfers on success.
    let descriptor = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.0.as_ptr(),
            libc::O_RDONLY
                | libc::O_DIRECTORY
                | libc::O_CLOEXEC
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK,
        )
    };
    if descriptor < 0 {
        return Err(rollback_created_cgroup_child(
            parent,
            name,
            io::Error::last_os_error(),
        ));
    }

    // SAFETY: openat returned a new descriptor, transferred exactly once.
    let child = unsafe { File::from_raw_fd(descriptor) };
    let mut child_filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes the structure on success.
    if unsafe { libc::fstatfs(child.as_raw_fd(), child_filesystem.as_mut_ptr()) } != 0 {
        let source = io::Error::last_os_error();
        drop(child);
        return Err(rollback_created_cgroup_child(parent, name, source));
    }
    // SAFETY: fstatfs succeeded and initialized the structure.
    let child_filesystem = unsafe { child_filesystem.assume_init() };
    if child_filesystem.f_type as libc::c_long != CGROUP2_SUPER_MAGIC {
        drop(child);
        return Err(rollback_created_cgroup_child(
            parent,
            name,
            io::Error::new(
                io::ErrorKind::InvalidData,
                "created child is not on cgroup v2",
            ),
        ));
    }
    Ok(child)
}

/// Best-effort rollback for a child created by this function.
///
/// The caller's exclusive-control requirement prevents another actor from
/// replacing the name between mkdirat and this removal. AT_REMOVEDIR ensures
/// that this never recursively removes content or removes a non-directory.
/// ENOENT means the entry has already disappeared, so there is nothing left
/// for this function to clean up.
fn rollback_created_cgroup_child(
    parent: &File,
    name: &CgroupChildName,
    operation: io::Error,
) -> CgroupChildCreateError {
    // SAFETY: parent is borrowed and name is one validated component.
    let removed = unsafe {
        libc::unlinkat(parent.as_raw_fd(), name.0.as_ptr(), libc::AT_REMOVEDIR)
    };
    if removed == 0 {
        return CgroupChildCreateError::Io(operation);
    }

    let cleanup = io::Error::last_os_error();
    if cleanup.kind() == io::ErrorKind::NotFound {
        return CgroupChildCreateError::Io(operation);
    }

    CgroupChildCreateError::Io(io::Error::new(
        operation.kind(),
        format!(
            "{operation}; rollback of newly created child {} also failed: {cleanup}",
            name.0.to_string_lossy()
        ),
    ))
}


/// Remove one previously created child cgroup, but only after proving it
/// contains no processes, child cgroups, or enabled child controllers.
///
/// The caller must exclusively control the parent directory while removing
/// children. The opened child's device/inode is checked against the name before
/// unlinkat; the kernel remains the final authority and refuses removal if a
/// process or child appears after the read-only checks.
pub(crate) fn remove_empty_cgroup_child(
    parent: &File,
    name: &CgroupChildName,
) -> Result<(), CgroupChildRemoveError> {
    let mut parent_filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes the structure on success.
    if unsafe { libc::fstatfs(parent.as_raw_fd(), parent_filesystem.as_mut_ptr()) } != 0 {
        return Err(CgroupChildRemoveError::Io {
            path: PathBuf::from("."),
            source: io::Error::last_os_error(),
        });
    }
    // SAFETY: fstatfs succeeded and initialized the structure.
    let parent_filesystem = unsafe { parent_filesystem.assume_init() };
    const CGROUP2_SUPER_MAGIC: libc::c_long = 0x6367_7270;
    if parent_filesystem.f_type as libc::c_long != CGROUP2_SUPER_MAGIC {
        return Err(CgroupChildRemoveError::NotCgroup2);
    }

    // SAFETY: parent is borrowed and name is a validated single component.
    // O_NOFOLLOW prevents a substituted symlink from being traversed.
    let descriptor = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.0.as_ptr(),
            libc::O_RDONLY
                | libc::O_DIRECTORY
                | libc::O_CLOEXEC
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK,
        )
    };
    if descriptor < 0 {
        return Err(CgroupChildRemoveError::Io {
            path: PathBuf::from(name.0.to_string_lossy().as_ref()),
            source: io::Error::last_os_error(),
        });
    }
    // SAFETY: openat returned a new descriptor, transferred exactly once.
    let child = unsafe { File::from_raw_fd(descriptor) };
    let mut opened_stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    let mut named_stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat/fstatat initialize their output structures on success.
    if unsafe { libc::fstat(child.as_raw_fd(), opened_stat.as_mut_ptr()) } != 0
        || unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                name.0.as_ptr(),
                named_stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
    {
        return Err(CgroupChildRemoveError::Io {
            path: PathBuf::from(name.0.to_string_lossy().as_ref()),
            source: io::Error::last_os_error(),
        });
    }
    // SAFETY: both stat calls succeeded and initialized their structures.
    let opened_stat = unsafe { opened_stat.assume_init() };
    let named_stat = unsafe { named_stat.assume_init() };
    if opened_stat.st_dev != named_stat.st_dev || opened_stat.st_ino != named_stat.st_ino {
        return Err(CgroupChildRemoveError::EntryReplaced);
    }
    let mut child_filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes the structure on success.
    if unsafe { libc::fstatfs(child.as_raw_fd(), child_filesystem.as_mut_ptr()) } != 0 {
        return Err(CgroupChildRemoveError::Io {
            path: PathBuf::from(name.0.to_string_lossy().as_ref()),
            source: io::Error::last_os_error(),
        });
    }
    // SAFETY: fstatfs succeeded and initialized the structure.
    let child_filesystem = unsafe { child_filesystem.assume_init() };
    if child_filesystem.f_type as libc::c_long != CGROUP2_SUPER_MAGIC {
        return Err(CgroupChildRemoveError::NotCgroup2);
    }

    let cgroup_type = read_cgroup_control(&child, "cgroup.type")
        .map_err(CgroupChildRemoveError::Readback)?;
    if cgroup_type.trim() != "domain" {
        return Err(CgroupChildRemoveError::NotDomain);
    }
    let subtree_control = read_cgroup_control(&child, "cgroup.subtree_control")
        .map_err(CgroupChildRemoveError::Readback)?;
    if !subtree_control.trim().is_empty() {
        return Err(CgroupChildRemoveError::ControllersStillEnabled);
    }
    let processes = read_cgroup_control(&child, "cgroup.procs")
        .map_err(CgroupChildRemoveError::Readback)?;
    if !processes.trim().is_empty() {
        return Err(CgroupChildRemoveError::NotEmpty);
    }
    let events = read_cgroup_control(&child, "cgroup.events")
        .map_err(CgroupChildRemoveError::Readback)?;
    if parse_cgroup_populated(&events).map_err(CgroupChildRemoveError::Events)? {
        return Err(CgroupChildRemoveError::NotEmpty);
    }

    let child_path = PathBuf::from(format!("/proc/self/fd/{}", child.as_raw_fd()));
    let entries = fs::read_dir(&child_path).map_err(|source| CgroupChildRemoveError::Io {
        path: child_path.clone(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| CgroupChildRemoveError::Io {
            path: child_path.clone(),
            source,
        })?;
        let file_type = entry.file_type().map_err(|source| CgroupChildRemoveError::Io {
            path: entry.path(),
            source,
        })?;
        if file_type.is_dir() {
            return Err(CgroupChildRemoveError::HasChildCgroups);
        }
    }

    let mut current_stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstatat initializes the structure on success.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.0.as_ptr(),
            current_stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(CgroupChildRemoveError::Io {
            path: PathBuf::from(name.0.to_string_lossy().as_ref()),
            source: io::Error::last_os_error(),
        });
    }
    // SAFETY: fstatat succeeded and initialized the structure.
    let current_stat = unsafe { current_stat.assume_init() };
    if opened_stat.st_dev != current_stat.st_dev || opened_stat.st_ino != current_stat.st_ino {
        return Err(CgroupChildRemoveError::EntryReplaced);
    }

    // SAFETY: parent is a retained directory descriptor and name is one safe
    // component. The kernel refuses removal if the cgroup became populated or
    // acquired a child after the checks above.
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.0.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
        return Err(CgroupChildRemoveError::Io {
            path: PathBuf::from(name.0.to_string_lossy().as_ref()),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) enum CgroupChildRemoveError {
    NotCgroup2,
    NotDomain,
    NotEmpty,
    ControllersStillEnabled,
    HasChildCgroups,
    EntryReplaced,
    Readback(CgroupLimitVerificationError),
    Events(CgroupKillError),
    Io { path: PathBuf, source: io::Error },
}

impl std::fmt::Display for CgroupChildRemoveError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotCgroup2 => formatter.write_str("cgroup child is not on cgroup v2"),
            Self::NotDomain => formatter.write_str("cgroup child is not a domain cgroup"),
            Self::NotEmpty => formatter.write_str("cgroup child still contains processes"),
            Self::ControllersStillEnabled => formatter.write_str("cgroup child still has controllers enabled for children"),
            Self::HasChildCgroups => formatter.write_str("cgroup child still contains child cgroups"),
            Self::EntryReplaced => formatter.write_str("cgroup child name no longer refers to the opened directory"),
            Self::Readback(source) => write!(formatter, "checking cgroup child before removal: {source}"),
            Self::Events(source) => write!(formatter, "parsing cgroup child events: {source}"),
            Self::Io { path, source } => write!(formatter, "removing cgroup child {}: {source}", path.display()),
        }
    }
}

impl std::error::Error for CgroupChildRemoveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Readback(source) => Some(source),
            Self::Events(source) => Some(source),
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub(crate) enum CgroupChildCreateError {
    NotCgroup2,
    Io(io::Error),
}

impl std::fmt::Display for CgroupChildCreateError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotCgroup2 => formatter.write_str("parent directory is not on cgroup v2"),
            Self::Io(source) => write!(formatter, "creating cgroup child: {source}"),
        }
    }
}

impl std::error::Error for CgroupChildCreateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(source) => Some(source),
            Self::NotCgroup2 => None,
        }
    }
}

/// Read-only state needed before domain controllers may be enabled for children.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CgroupControllerReadiness {
    cgroup_type: String,
    process_count: usize,
    available_controllers: BTreeSet<String>,
    enabled_for_children: BTreeSet<String>,
}

impl CgroupControllerReadiness {
    pub(crate) fn process_count(&self) -> usize { self.process_count }

    /// Point-in-time preflight only; the kernel rechecks this when controls are written.
    pub(crate) fn may_enable_required_controllers(&self) -> bool {
        self.cgroup_type == "domain"
            && self.process_count == 0
            && REQUIRED_CONTROLLERS.iter().all(|name| self.available_controllers.contains(*name))
    }

    pub(crate) fn required_controllers_already_enabled(&self) -> bool {
        self.cgroup_type == "domain"
            && REQUIRED_CONTROLLERS.iter().all(|name| {
                self.available_controllers.contains(*name)
                    && self.enabled_for_children.contains(*name)
            })
    }
}

/// Inspect the parent before any controller activation attempt. This function
/// is read-only and its result is not a reservation against concurrent changes.
pub(crate) fn probe_cgroup_controller_readiness(
    cgroup_directory: &File,
) -> Result<CgroupControllerReadiness, CgroupControllerReadinessError> {
    let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes the structure on success.
    if unsafe { libc::fstatfs(cgroup_directory.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
        return Err(CgroupControllerReadinessError::Io {
            path: PathBuf::from("."),
            source: io::Error::last_os_error(),
        });
    }
    // SAFETY: fstatfs succeeded and initialized the structure.
    let filesystem = unsafe { filesystem.assume_init() };
    const CGROUP2_SUPER_MAGIC: libc::c_long = 0x6367_7270;
    if filesystem.f_type as libc::c_long != CGROUP2_SUPER_MAGIC {
        return Err(CgroupControllerReadinessError::NotCgroup2);
    }

    let cgroup_type = read_control_text(cgroup_directory, "cgroup.type")?;
    let process_list = read_control_text(cgroup_directory, "cgroup.procs")?;
    let available = read_control_text(cgroup_directory, "cgroup.controllers")?;
    let enabled = read_control_text(cgroup_directory, "cgroup.subtree_control")?;
    parse_cgroup_controller_readiness(&cgroup_type, &process_list, &available, &enabled)
}

/// Owns only the controller activations performed by one setup operation.
///
/// Release is explicit and fallible: callers must first empty/remove their
/// execution child cgroups, then call release before dismantling the management
/// cgroup. Drop cannot safely perform this I/O or report cleanup failures.
pub(crate) struct CgroupControllerLease {
    activated: Vec<&'static str>,
}

impl CgroupControllerLease {
    pub(crate) fn owns_required_controllers(&self) -> bool {
        REQUIRED_CONTROLLERS.iter().all(|required| self.activated.contains(required))
    }

    pub(crate) fn release(
        &mut self,
        parent: &File,
    ) -> Result<(), CgroupControllerActivationError> {
        release_controller_activations(parent, &self.activated)?;
        self.activated.clear();
        Ok(())
    }
}

impl CgroupControllerActivationError {
    /// Recover ownership of controllers whose rollback could not be verified.
    ///
    /// If the post-rollback probe itself failed, the lease conservatively
    /// retains every controller activated by the failed operation.
    pub(crate) fn residual_lease(&self) -> Option<CgroupControllerLease> {
        match self {
            Self::Rollback { remaining, .. } if !remaining.is_empty() => {
                Some(CgroupControllerLease {
                    activated: remaining.clone(),
                })
            }
            _ => None,
        }
    }
}

/// Enable the resource controllers for child cgroups after a fresh preflight.
///
/// Each missing controller is written as one complete cgroup command.
/// Controllers enabled by this call are tracked separately from controllers
/// that were already enabled. On a later write or verification failure, only
/// this call's successful activations are disabled, in reverse order. A
/// rollback failure is reported alongside the original failure. The kernel
/// rechecks the no-internal-process rule for every write.
pub(crate) fn enable_required_cgroup_controllers(
    parent: &File,
) -> Result<CgroupControllerLease, CgroupControllerActivationError> {
    let readiness = probe_cgroup_controller_readiness(parent)
        .map_err(CgroupControllerActivationError::Readiness)?;
    if readiness.required_controllers_already_enabled() {
        return Ok(CgroupControllerLease { activated: Vec::new() });
    }
    if !readiness.may_enable_required_controllers() {
        return Err(CgroupControllerActivationError::NotReady {
            cgroup_type: readiness.cgroup_type,
            process_count: readiness.process_count,
        });
    }

    let mut activated = Vec::new();
    for controller in required_controllers_to_activate(&readiness) {
        if let Err(cause) = write_controller_command(parent, controller, true) {
            return Err(rollback_controller_activations(parent, &activated, cause));
        }
        activated.push(controller);
    }

    let verification = match probe_cgroup_controller_readiness(parent) {
        Ok(verified) if verified.required_controllers_already_enabled() => {
            return Ok(CgroupControllerLease { activated });
        },
        Ok(_) => CgroupControllerActivationError::Verification,
        Err(source) => CgroupControllerActivationError::Readiness(source),
    };
    Err(rollback_controller_activations(parent, &activated, verification))
}

fn required_controllers_to_activate(
    readiness: &CgroupControllerReadiness,
) -> Vec<&'static str> {
    REQUIRED_CONTROLLERS
        .iter()
        .copied()
        .filter(|controller| !readiness.enabled_for_children.contains(*controller))
        .collect()
}

fn controllers_to_release(
    activated: &[&'static str],
    enabled_for_children: &BTreeSet<String>,
) -> Vec<&'static str> {
    activated
        .iter()
        .rev()
        .copied()
        .filter(|controller| enabled_for_children.contains(*controller))
        .collect()
}

fn release_controller_activations(
    parent: &File,
    activated: &[&'static str],
) -> Result<(), CgroupControllerActivationError> {
    if activated.is_empty() {
        return Ok(());
    }

    // Do not write based on stale ownership assumptions. A caller must
    // exclusively control this parent for the whole lease lifetime.
    let before = probe_cgroup_controller_readiness(parent)
        .map_err(|error| CgroupControllerActivationError::Release {
            failures: vec![CgroupControllerActivationError::Readiness(error)],
        })?;

    let mut failures = Vec::new();
    for controller in controllers_to_release(activated, &before.enabled_for_children) {
        if let Err(error) = write_controller_command(parent, controller, false) {
            failures.push(error);
        }
    }

    match probe_cgroup_controller_readiness(parent) {
        Ok(current) => {
            for controller in activated {
                if current.enabled_for_children.contains(*controller) {
                    failures.push(CgroupControllerActivationError::RollbackVerification(
                        (*controller).to_owned(),
                    ));
                }
            }
        }
        Err(error) => failures.push(CgroupControllerActivationError::Readiness(error)),
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(CgroupControllerActivationError::Release { failures })
    }
}

fn rollback_controller_activations(
    parent: &File,
    activated: &[&'static str],
    cause: CgroupControllerActivationError,
) -> CgroupControllerActivationError {
    if activated.is_empty() {
        return cause;
    }

    let mut failures = Vec::new();
    for controller in activated.iter().rev() {
        if let Err(error) = write_controller_command(parent, *controller, false) {
            failures.push(error);
        }
    }

    let mut remaining = Vec::new();
    match probe_cgroup_controller_readiness(parent) {
        Ok(current) => {
            for controller in activated {
                if current.enabled_for_children.contains(*controller) {
                    remaining.push(*controller);
                    failures.push(CgroupControllerActivationError::RollbackVerification(
                        (*controller).to_owned(),
                    ));
                }
            }
        }
        Err(error) => {
            // The state is unknown, so retain ownership conservatively and
            // let the caller retry with a fresh probe before any relocation.
            remaining.extend_from_slice(activated);
            failures.push(CgroupControllerActivationError::Readiness(error));
        }
    }

    if failures.is_empty() {
        cause
    } else {
        CgroupControllerActivationError::Rollback {
            cause: Box::new(cause),
            failures,
            remaining,
        }
    }
}

fn write_controller_command(
    parent: &File,
    controller: &'static str,
    enable: bool,
) -> Result<(), CgroupControllerActivationError> {
    let path = PathBuf::from("cgroup.subtree_control");
    let control = std::ffi::CString::new("cgroup.subtree_control")
        .expect("static control name contains no NUL");
    let operation = if enable { "activating" } else { "disabling" };
    let command = format!("{}{controller}\n", if enable { "+" } else { "-" });
    // SAFETY: parent is borrowed and the fixed control name is NUL-terminated.
    // O_NOFOLLOW prevents a symlink from redirecting the control-file open.
    let descriptor = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            control.as_ptr(),
            libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if descriptor < 0 {
        return Err(CgroupControllerActivationError::Io {
            path,
            source: io::Error::last_os_error(),
            operation,
        });
    }
    // SAFETY: openat returned a new descriptor, transferred exactly once.
    let file = unsafe { File::from_raw_fd(descriptor) };
    loop {
        // cgroup control commands must be delivered in one write operation.
        // SAFETY: command remains alive and readable for the duration of write.
        let written = unsafe {
            libc::write(file.as_raw_fd(), command.as_ptr().cast(), command.len())
        };
        if written < 0 {
            let source = io::Error::last_os_error();
            if source.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(CgroupControllerActivationError::Io { path, source, operation });
        }
        if written as usize != command.len() {
            return Err(CgroupControllerActivationError::Io {
                path,
                source: io::Error::new(
                    io::ErrorKind::WriteZero,
                    "cgroup.subtree_control accepted only a partial command",
                ),
                operation,
            });
        }
        return Ok(());
    }
}

#[derive(Debug)]
pub(crate) enum CgroupControllerActivationError {
    Readiness(CgroupControllerReadinessError),
    NotReady { cgroup_type: String, process_count: usize },
    Io { path: PathBuf, source: io::Error, operation: &'static str },
    Verification,
    RollbackVerification(String),
    Rollback {
        cause: Box<CgroupControllerActivationError>,
        failures: Vec<CgroupControllerActivationError>,
        remaining: Vec<&'static str>,
    },
    Release {
        failures: Vec<CgroupControllerActivationError>,
    },
}

impl std::fmt::Display for CgroupControllerActivationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Readiness(source) => write!(formatter, "checking cgroup controller readiness: {source}"),
            Self::NotReady { cgroup_type, process_count } => write!(
                formatter,
                "cannot enable domain controllers: cgroup type is {cgroup_type:?} with {process_count} process(es)",
            ),
            Self::Io { path, source, operation } => {
                write!(formatter, "{operation} cgroup controller via {}: {source}", path.display())
            }
            Self::Verification => formatter.write_str("required cgroup controllers were not enabled after activation"),
            Self::RollbackVerification(controller) => write!(formatter, "controller {controller} remained enabled after rollback"),
            Self::Rollback { cause, failures, .. } => {
                write!(formatter, "{cause}; rollback also had {} failure(s): ", failures.len())?;
                for (index, failure) in failures.iter().enumerate() {
                    if index > 0 { formatter.write_str("; ")?; }
                    write!(formatter, "{failure}")?;
                }
                Ok(())
            }
            Self::Release { failures } => {
                write!(formatter, "releasing cgroup controller lease had {} failure(s): ", failures.len())?;
                for (index, failure) in failures.iter().enumerate() {
                    if index > 0 { formatter.write_str("; ")?; }
                    write!(formatter, "{failure}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for CgroupControllerActivationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Readiness(source) => Some(source),
            Self::Io { source, .. } => Some(source),
            Self::Rollback { cause, .. } => Some(cause.as_ref()),
            _ => None,
        }
    }
}

/// Kill every process in a cgroup subtree and wait until the kernel reports it empty.
///
 /// This requires the cgroup v2 cgroup.kill control (Linux kernels that expose
 /// it). If it is unavailable, this helper refuses to claim process-tree
 /// teardown; no weaker PID enumeration fallback is attempted here.
pub(crate) fn kill_cgroup_processes_and_wait(
    cgroup_directory: &File,
    timeout: Duration,
) -> Result<(), CgroupKillError> {
    if timeout.is_zero() {
        return Err(CgroupKillError::InvalidTimeout);
    }

    let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes the structure on success.
    if unsafe { libc::fstatfs(cgroup_directory.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
        return Err(CgroupKillError::Io {
            path: PathBuf::from("."),
            source: io::Error::last_os_error(),
        });
    }
    // SAFETY: fstatfs succeeded and initialized the structure.
    let filesystem = unsafe { filesystem.assume_init() };
    const CGROUP2_SUPER_MAGIC: libc::c_long = 0x6367_7270;
    if filesystem.f_type as libc::c_long != CGROUP2_SUPER_MAGIC {
        return Err(CgroupKillError::NotCgroup2);
    }

    let path = PathBuf::from("cgroup.kill");
    let control = std::ffi::CString::new("cgroup.kill")
        .expect("static control name contains no NUL");
    // SAFETY: directory is borrowed and the fixed control name is NUL-terminated.
    // O_NOFOLLOW prevents a symlink from redirecting the kill control.
    let descriptor = unsafe {
        libc::openat(
            cgroup_directory.as_raw_fd(),
            control.as_ptr(),
            libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if descriptor < 0 {
        let source = io::Error::last_os_error();
        if source.kind() == io::ErrorKind::NotFound {
            return Err(CgroupKillError::Unsupported);
        }
        return Err(CgroupKillError::Io { path, source });
    }
    // SAFETY: openat returned a new descriptor, transferred exactly once.
    let file = unsafe { File::from_raw_fd(descriptor) };
    let command = b"1\n";
    loop {
        // SAFETY: command remains alive and readable for the duration of write.
        let written = unsafe {
            libc::write(file.as_raw_fd(), command.as_ptr().cast(), command.len())
        };
        if written < 0 {
            let source = io::Error::last_os_error();
            if source.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(CgroupKillError::Io { path, source });
        }
        if written as usize != command.len() {
            return Err(CgroupKillError::Io {
                path,
                source: io::Error::new(
                    io::ErrorKind::WriteZero,
                    "cgroup.kill accepted only a partial command",
                ),
            });
        }
        break;
    }

    let started = Instant::now();
    loop {
        let events = read_control_text(cgroup_directory, "cgroup.events")
            .map_err(CgroupKillError::Readback)?;
        if !parse_cgroup_populated(&events)? {
            return Ok(());
        }
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            return Err(CgroupKillError::TimedOut);
        }
        std::thread::sleep(Duration::from_millis(10).min(timeout - elapsed));
    }
}

fn parse_cgroup_populated(events: &str) -> Result<bool, CgroupKillError> {
    let mut populated = None;
    for line in events.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("populated") {
            continue;
        }
        let value = match (fields.next(), fields.next()) {
            (Some("0"), None) => false,
            (Some("1"), None) => true,
            _ => return Err(CgroupKillError::InvalidEvents(line.to_owned())),
        };
        if populated.replace(value).is_some() {
            return Err(CgroupKillError::InvalidEvents(line.to_owned()));
        }
    }
    populated.ok_or_else(|| CgroupKillError::InvalidEvents(events.to_owned()))
}

#[derive(Debug)]
pub(crate) enum CgroupKillError {
    NotCgroup2,
    NotDomain,
    NotEmpty,
    HasChildControllers,
    HasChildCgroups,
    Unsupported,
    InvalidTimeout,
    Io { path: PathBuf, source: io::Error },
    Readback(CgroupControllerReadinessError),
    InvalidEvents(String),
    TimedOut,
}

impl std::fmt::Display for CgroupKillError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotCgroup2 => formatter.write_str("kill target is not on cgroup v2"),
            Self::NotDomain => formatter.write_str("kill target must be a domain cgroup"),
            Self::NotEmpty => formatter.write_str("sandbox cgroup must be empty before launch"),
            Self::HasChildControllers => formatter.write_str("sandbox cgroup must not enable controllers for child cgroups"),
            Self::HasChildCgroups => formatter.write_str("sandbox cgroup must be a leaf without child cgroups"),
            Self::Unsupported => formatter.write_str("cgroup.kill is not available"),
            Self::InvalidTimeout => formatter.write_str("cgroup kill timeout must be non-zero"),
            Self::Io { path, source } => {
                write!(formatter, "killing cgroup via {}: {source}", path.display())
            }
            Self::Readback(source) => write!(formatter, "waiting for cgroup teardown: {source}"),
            Self::InvalidEvents(value) => write!(formatter, "invalid cgroup.events contents {value:?}"),
            Self::TimedOut => formatter.write_str("cgroup remained populated after kill timeout"),
        }
    }
}

impl std::error::Error for CgroupKillError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Readback(source) => Some(source),
            _ => None,
        }
    }
}

/// Require a dedicated, empty cgroup-v2 domain leaf and a usable cgroup.kill
/// control before placing the Bubblewrap monitor and sandbox child inside it.
fn open_cgroup_kill_writer(
    cgroup_directory: &File,
) -> Result<File, CgroupKillError> {
    let path = PathBuf::from("cgroup.kill");
    let control = std::ffi::CString::new("cgroup.kill")
        .expect("static control name contains no NUL");
    // SAFETY: directory is borrowed and the fixed control name is NUL-terminated.
    // O_NOFOLLOW prevents a symlink from redirecting the control-file lookup.
    let descriptor = unsafe {
        libc::openat(
            cgroup_directory.as_raw_fd(),
            control.as_ptr(),
            libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if descriptor < 0 {
        let source = io::Error::last_os_error();
        if source.kind() == io::ErrorKind::NotFound {
            return Err(CgroupKillError::Unsupported);
        }
        return Err(CgroupKillError::Io { path, source });
    }
    // SAFETY: openat returned a new descriptor, transferred exactly once.
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

/// Require a dedicated, empty cgroup-v2 domain leaf and a usable cgroup.kill
/// control before placing the Bubblewrap monitor and sandbox child inside it.
fn validate_sandbox_cgroup(
    cgroup_directory: &File,
) -> Result<(), CgroupKillError> {
    let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes the structure on success.
    if unsafe { libc::fstatfs(cgroup_directory.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
        return Err(CgroupKillError::Io {
            path: PathBuf::from("."),
            source: io::Error::last_os_error(),
        });
    }
    // SAFETY: fstatfs succeeded and initialized the structure.
    let filesystem = unsafe { filesystem.assume_init() };
    const CGROUP2_SUPER_MAGIC: libc::c_long = 0x6367_7270;
    if filesystem.f_type as libc::c_long != CGROUP2_SUPER_MAGIC {
        return Err(CgroupKillError::NotCgroup2);
    }

    let cgroup_type = read_control_text(cgroup_directory, "cgroup.type")
        .map_err(CgroupKillError::Readback)?;
    if cgroup_type.trim() != "domain" {
        return Err(CgroupKillError::NotDomain);
    }

    let subtree_control = read_control_text(cgroup_directory, "cgroup.subtree_control")
        .map_err(CgroupKillError::Readback)?;
    if !subtree_control.trim().is_empty() {
        return Err(CgroupKillError::HasChildControllers);
    }

    let events = read_control_text(cgroup_directory, "cgroup.events")
        .map_err(CgroupKillError::Readback)?;
    if parse_cgroup_populated(&events)? {
        return Err(CgroupKillError::NotEmpty);
    }

    let directory_path =
        PathBuf::from(format!("/proc/self/fd/{}", cgroup_directory.as_raw_fd()));
    let entries = fs::read_dir(&directory_path).map_err(|source| CgroupKillError::Io {
        path: directory_path.clone(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| CgroupKillError::Io {
            path: directory_path.clone(),
            source,
        })?;
        let file_type = entry.file_type().map_err(|source| CgroupKillError::Io {
            path: entry.path(),
            source,
        })?;
        if file_type.is_dir() {
            return Err(CgroupKillError::HasChildCgroups);
        }
    }

    drop(open_cgroup_kill_writer(cgroup_directory)?);
    Ok(())
}

fn configure_inherited_directories(
    command: &mut Command,
    directories: &[&File],
) -> Result<(), CgroupBlockedLaunchError> {
    configure_inherited_descriptors(command, directories, &[])
}

fn configure_inherited_descriptors(
    command: &mut Command,
    directories: &[&File],
    additional_descriptors: &[RawFd],
) -> Result<(), CgroupBlockedLaunchError> {
    let mut descriptors = validate_inherited_directories(directories)?;
    for descriptor in additional_descriptors {
        if *descriptor <= libc::STDERR_FILENO {
            return Err(CgroupBlockedLaunchError::InheritedDescriptorReserved(
                *descriptor,
            ));
        }
        // SAFETY: the caller keeps each additional descriptor alive through spawn.
        let flags = unsafe { libc::fcntl(*descriptor, libc::F_GETFD) };
        if flags < 0 {
            return Err(CgroupBlockedLaunchError::InvalidInheritedDescriptor {
                descriptor: *descriptor,
                source: io::Error::last_os_error(),
            });
        }
        if flags & libc::FD_CLOEXEC == 0 {
            return Err(CgroupBlockedLaunchError::InheritedDescriptorNotCloseOnExec(
                *descriptor,
            ));
        }
        if descriptors.contains(descriptor) {
            return Err(CgroupBlockedLaunchError::InvalidInheritedDescriptor {
                descriptor: *descriptor,
                source: io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "duplicate inherited descriptor",
                ),
            });
        }
        descriptors.push(*descriptor);
    }
    if descriptors.is_empty() {
        return Ok(());
    }

    use std::os::unix::process::CommandExt;

    // The parent keeps every descriptor owner alive. Only the post-fork child
    // clears FD_CLOEXEC, and only for this explicit allowlist.
    // SAFETY: the pre-exec closure only calls fcntl on descriptors retained by
    // the caller. It performs no allocation, locking, or Rust-owned shared
    // state interaction after fork.
    unsafe {
        command.pre_exec(move || {
            for descriptor in &descriptors {
                let flags = libc::fcntl(*descriptor, libc::F_GETFD);
                if flags < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::fcntl(*descriptor, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    Ok(())
}

fn configure_parent_death_signal(command: &mut Command) {
    use std::os::unix::process::CommandExt;

    let expected_parent = unsafe { libc::getpid() };
    // SAFETY: this pre-exec closure performs only syscalls. The parent PID
    // check closes the race where the broker exits before the signal is set.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(
                libc::PR_SET_PDEATHSIG,
                libc::SIGKILL as libc::c_ulong,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != expected_parent {
                return Err(io::Error::from_raw_os_error(libc::EPIPE));
            }
            Ok(())
        });
    }
}

fn validate_inherited_directories(
    directories: &[&File],
) -> Result<Vec<RawFd>, CgroupBlockedLaunchError> {
    let mut descriptors = Vec::with_capacity(directories.len());

    for directory in directories {
        let descriptor = directory.as_raw_fd();
        if descriptor <= libc::STDERR_FILENO {
            return Err(CgroupBlockedLaunchError::InheritedDescriptorReserved(
                descriptor,
            ));
        }
        let metadata = directory.metadata().map_err(|source| {
            CgroupBlockedLaunchError::InvalidInheritedDescriptor { descriptor, source }
        })?;
        if !metadata.is_dir() {
            return Err(CgroupBlockedLaunchError::InheritedDescriptorNotDirectory(
                descriptor,
            ));
        }

        // SAFETY: directory owns this descriptor for the duration of validation.
        let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFD) };
        if flags < 0 {
            return Err(CgroupBlockedLaunchError::InvalidInheritedDescriptor {
                descriptor,
                source: io::Error::last_os_error(),
            });
        }
        if flags & libc::FD_CLOEXEC == 0 {
            return Err(CgroupBlockedLaunchError::InheritedDescriptorNotCloseOnExec(
                descriptor,
            ));
        }
        descriptors.push(descriptor);
    }

    Ok(descriptors)
}

fn clear_descriptor_close_on_exec(descriptor: RawFd) -> io::Result<()> {
    // SAFETY: fcntl only inspects/updates flags on this live descriptor.
    let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: F_SETFD updates only descriptor flags.
    if unsafe { libc::fcntl(descriptor, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

struct CgroupWatchdog {
    process: Child,
    disarm_writer: Option<std::os::unix::net::UnixStream>,
}

impl Drop for CgroupWatchdog {
    fn drop(&mut self) {
        // Closing an armed control socket tells the helper to kill the cgroup.
        // Reap it before returning so an early-return path cannot leave a
        // zombie or abandon the kill request by terminating the helper.
        self.disarm_writer.take();
        let _ = self.process.wait();
    }
}

impl CgroupWatchdog {
    fn ensure_running(&mut self) -> Result<(), CgroupBlockedLaunchError> {
        match self
            .process
            .try_wait()
            .map_err(CgroupBlockedLaunchError::WatchdogStatus)?
        {
            None => Ok(()),
            Some(status) => Err(CgroupBlockedLaunchError::WatchdogExited(status.code())),
        }
    }

    fn disarm(&mut self) -> Result<(), CgroupBlockedLaunchError> {
        if let Some(status) = self
            .process
            .try_wait()
            .map_err(CgroupBlockedLaunchError::WatchdogStatus)?
        {
            self.disarm_writer.take();
            return Err(CgroupBlockedLaunchError::WatchdogExited(status.code()));
        }
        if let Some(mut writer) = self.disarm_writer.take() {
            writer
                .write_all(&[0])
                .map_err(CgroupBlockedLaunchError::WatchdogDisarm)?;
            drop(writer);
        }

        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match self
                .process
                .try_wait()
                .map_err(CgroupBlockedLaunchError::WatchdogStatus)?
            {
                Some(status) if status.success() => return Ok(()),
                Some(status) => {
                    return Err(CgroupBlockedLaunchError::WatchdogExited(status.code()));
                }
                None if Instant::now() >= deadline => {
                    let _ = self.process.kill();
                    let _ = self.process.wait();
                    return Err(CgroupBlockedLaunchError::WatchdogTimeout);
                }
                None => thread::sleep(Duration::from_millis(5)),
            }
        }
    }
}

fn spawn_cgroup_watchdog(
    cgroup_directory: &File,
) -> Result<CgroupWatchdog, CgroupBlockedLaunchError> {
    let kill_writer =
        open_cgroup_kill_writer(cgroup_directory)
            .map_err(CgroupBlockedLaunchError::TeardownUnavailable)?;
    let (control_reader, disarm_writer) =
        std::os::unix::net::UnixStream::pair().map_err(CgroupBlockedLaunchError::WatchdogSpawn)?;
    let kill_fd = kill_writer.as_raw_fd();
    let control_fd = control_reader.as_raw_fd();
    set_descriptor_close_on_exec(kill_fd)?;
    set_descriptor_close_on_exec(control_fd)?;
    set_descriptor_close_on_exec(disarm_writer.as_raw_fd())?;

    // SAFETY: getpid has no preconditions.
    let parent_pid = unsafe { libc::getpid() };
    let executable = std::env::current_exe().map_err(CgroupBlockedLaunchError::WatchdogSpawn)?;
    let mut command = Command::new(executable);
    command
        .arg("__sandbox-watchdog")
        .arg(parent_pid.to_string())
        .arg(kill_fd.to_string())
        .arg(control_fd.to_string())
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    use std::os::unix::process::CommandExt;

    // SAFETY: the closure only changes descriptor flags using fcntl. The
    // parent keeps both descriptors alive until spawn returns.
    unsafe {
        command.pre_exec(move || {
            clear_descriptor_close_on_exec(kill_fd)?;
            clear_descriptor_close_on_exec(control_fd)?;
            Ok(())
        });
    }

    let process = command
        .spawn()
        .map_err(CgroupBlockedLaunchError::WatchdogSpawn)?;
    drop(kill_writer);
    drop(control_reader);

    let mut watchdog = CgroupWatchdog {
        process,
        disarm_writer: Some(disarm_writer),
    };
    let writer = watchdog
        .disarm_writer
        .as_mut()
        .expect("watchdog control writer is present before disarm");
    writer
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(CgroupBlockedLaunchError::WatchdogSpawn)?;
    let mut ready = [0_u8; 1];
    writer
        .read_exact(&mut ready)
        .map_err(CgroupBlockedLaunchError::WatchdogSpawn)?;
    writer
        .set_read_timeout(None)
        .map_err(CgroupBlockedLaunchError::WatchdogSpawn)?;
    if ready != [b'R'] {
        return Err(CgroupBlockedLaunchError::WatchdogSpawn(io::Error::new(
            io::ErrorKind::InvalidData,
            "sandbox watchdog sent an invalid readiness byte",
        )));
    }
    watchdog.ensure_running()?;
    Ok(watchdog)
}

fn write_current_pid_to_cgroup_procs(descriptor: RawFd) -> io::Result<()> {
    // SAFETY: getpid has no preconditions and is async-signal-safe.
    let process_id = unsafe { libc::getpid() };
    if process_id <= 0 {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }

    let mut buffer = [0_u8; 16];
    let mut cursor = buffer.len();
    cursor -= 1;
    buffer[cursor] = b'\\n';
    let mut value = process_id as u32;
    loop {
        cursor -= 1;
        buffer[cursor] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }

    let bytes = &buffer[cursor..];
    loop {
        // SAFETY: bytes points to a live stack buffer for the duration of write.
        let written = unsafe {
            libc::write(descriptor, bytes.as_ptr().cast(), bytes.len())
        };
        if written == bytes.len() as isize {
            return Ok(());
        }
        if written < 0 {
            let source = io::Error::last_os_error();
            if source.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(source);
        }
        return Err(io::Error::from_raw_os_error(libc::EIO));
    }
}

fn configure_child_cgroup_placement(
    command: &mut Command,
    cgroup_directory: &File,
) -> Result<File, CgroupProcessPlacementError> {
    let control = std::ffi::CString::new("cgroup.procs")
        .expect("static control name contains no NUL");
    // SAFETY: cgroup_directory is a live directory handle and control is NUL-terminated.
    let descriptor = unsafe {
        libc::openat(
            cgroup_directory.as_raw_fd(),
            control.as_ptr(),
            libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if descriptor < 0 {
        return Err(CgroupProcessPlacementError::Io {
            path: PathBuf::from("cgroup.procs"),
            source: io::Error::last_os_error(),
        });
    }
    // SAFETY: openat returned a new descriptor, transferred exactly once.
    let writer = unsafe { File::from_raw_fd(descriptor) };
    let writer_descriptor = writer.as_raw_fd();

    use std::os::unix::process::CommandExt;

    // The writer stays CLOEXEC: it is available in pre_exec, then closed by
    // exec before Bubblewrap starts. Descendants inherit cgroup membership.
    // SAFETY: the closure only calls getpid/write and uses a live descriptor
    // retained by writer until Command::spawn returns.
    unsafe {
        command.pre_exec(move || write_current_pid_to_cgroup_procs(writer_descriptor));
    }
    Ok(writer)
}

fn cleanup_bootstrap_failure(
    child: &mut Child,
    cgroup_directory: &File,
    watchdog: &mut CgroupWatchdog,
    primary: CgroupBlockedLaunchError,
) -> CgroupBlockedLaunchError {
    match kill_cgroup_processes_and_wait(cgroup_directory, Duration::from_secs(5)) {
        Ok(()) => {
            let wait = child.wait().map_err(|source| CgroupKillError::Io {
                path: PathBuf::from("waitpid"),
                source,
            });
            match wait {
                Ok(_) => match watchdog.disarm() {
                    Ok(()) => primary,
                    Err(error) => error,
                },
                Err(error) => CgroupBlockedLaunchError::TeardownUnavailable(error),
            }
        }
        Err(cleanup_error) => {
            // A failed subtree kill must not turn bootstrap cleanup into an
            // unbounded wait. Try the direct child as a last resort, but only
            // wait for a bounded interval and preserve every failure.
            let direct_kill_error = child.kill().err();
            let reap_deadline = Instant::now() + Duration::from_secs(5);
            let mut reap_error = None;
            let mut reaped = false;
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => {
                        reaped = true;
                        break;
                    }
                    Ok(None) if Instant::now() < reap_deadline => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Ok(None) => break,
                    Err(source) => {
                        reap_error = Some(source);
                        break;
                    }
                }
            }

            let mut message = cleanup_error.to_string();
            if let Some(source) = direct_kill_error {
                message.push_str(&format!("; direct Bubblewrap kill failed: {source}"));
            }
            if let Some(source) = reap_error {
                message.push_str(&format!("; direct Bubblewrap wait failed: {source}"));
            } else if !reaped {
                message.push_str("; direct Bubblewrap exit was not confirmed within 5 seconds");
            }

            CgroupBlockedLaunchError::TeardownUnavailable(CgroupKillError::Io {
                path: PathBuf::from("cgroup teardown / waitpid"),
                source: io::Error::new(io::ErrorKind::Other, message),
            })
        }
    }
}

/// Spawn Bubblewrap behind its post-setup block-fd barrier and place both its monitor and
/// sandbox child in the target cgroup before allowing setup or payload execution.
///
/// The executable must be a trusted Bubblewrap binary. The mount plan owns
/// every source handle and generates the matching bind-fd arguments and
/// descriptor allowlist together. This function owns info-fd, block-fd, and
/// the isolated --proc /proc mount; it requires --unshare-user, --unshare-pid,
/// and an explicit -- command separator, and reserves /proc against
/// caller-provided mounts.
/// Only the plan's source handles and the info-fd descriptor are made
/// inheritable in the Bubblewrap process; block-fd uses the standard input pipe. The monitor also receives a
/// parent-death signal; --die-with-parent ties the sandbox child to the monitor.
///
/// The parent verifies that both processes inherited cgroup membership. It
/// then waits until the sandbox child is blocked in the post-setup block-fd
/// read, verifies the final mount namespace, and only then releases the payload. Any failure after spawn triggers cgroup teardown and reaping.
fn network_namespace_option(policy: NetworkPolicy) -> Option<&'static str> {
    match policy {
        NetworkPolicy::Deny => Some("--unshare-net"),
        NetworkPolicy::Allow => None,
    }
}

pub(crate) struct BlockedBubblewrap {
    child: Child,
    watchdog: CgroupWatchdog,
}

impl Drop for BlockedBubblewrap {
    fn drop(&mut self) {
        // An early return from supervision must not drop Child while it is
        // still running. Closing the watchdog channel requests a subtree kill;
        // wait for that helper before the direct-child reap attempt.
        self.watchdog.disarm_writer.take();
        let _ = self.watchdog.process.wait();

        let reap_until = Instant::now() + Duration::from_secs(5);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if Instant::now() < reap_until => {
                    thread::sleep(Duration::from_millis(10));
                }
                Ok(None) | Err(_) => break,
            }
        }

        // The watchdog may have failed to terminate the subtree. Make one
        // last bounded attempt to terminate and reap the direct Bubblewrap
        // process; this does not claim that descendants have been removed.
        let _ = self.child.kill();
        let reap_until = Instant::now() + Duration::from_secs(5);
        while Instant::now() < reap_until {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => thread::sleep(Duration::from_millis(10)),
                Err(_) => return,
            }
        }
    }
}

pub(crate) fn spawn_blocked_bubblewrap(
    executable: &Path,
    mount_plan: &MountPlan,
    arguments: &[std::ffi::OsString],
    network_policy: NetworkPolicy,
    limits: ResourceLimits,
    cgroup_directory: &File,
) -> Result<BlockedBubblewrap, CgroupBlockedLaunchError> {
    if !executable.is_absolute() {
        return Err(CgroupBlockedLaunchError::ExecutableMustBeAbsolute);
    }
    if limits.wall_time_seconds == 0
        || limits.max_output_bytes == 0
        || limits.max_processes == 0
        || limits.max_memory_bytes == 0
        || limits.max_disk_bytes == 0
    {
        return Err(CgroupBlockedLaunchError::InvalidResourceLimits);
    }
    let separator = arguments
        .iter()
        .position(|argument| argument == std::ffi::OsStr::new("--"))
        .ok_or(CgroupBlockedLaunchError::MissingCommandSeparator)?;
    if separator + 1 == arguments.len() {
        return Err(CgroupBlockedLaunchError::MissingCommand);
    }
    let bubblewrap_options = &arguments[..separator];

    if !bubblewrap_options
        .iter()
        .any(|argument| argument == std::ffi::OsStr::new("--unshare-user"))
    {
        return Err(CgroupBlockedLaunchError::MissingUserNamespace);
    }
    if !bubblewrap_options
        .iter()
        .any(|argument| argument == std::ffi::OsStr::new("--unshare-pid"))
    {
        return Err(CgroupBlockedLaunchError::MissingPidNamespace);
    }
    if bubblewrap_options.iter().any(|argument| {
        argument == std::ffi::OsStr::new("--proc")
            || argument.to_string_lossy().starts_with("--proc=")
    }) {
        return Err(CgroupBlockedLaunchError::CallerOwnsProcMount);
    }
    if bubblewrap_options.iter().any(|argument| {
        matches!(
            argument.to_string_lossy().as_ref(),
            "--unshare-net" | "--share-net" | "--unshare-all"
        )
    }) {
        return Err(CgroupBlockedLaunchError::CallerOwnsNetworkNamespace);
    }
    if bubblewrap_options.iter().any(|argument| {
        argument == std::ffi::OsStr::new("--info-fd")
            || argument.to_string_lossy().starts_with("--info-fd=")
    }) {
        return Err(CgroupBlockedLaunchError::CallerOwnsInfoFd);
    }
    if bubblewrap_options.iter().any(|argument| {
        argument == std::ffi::OsStr::new("--userns-block-fd")
            || argument.to_string_lossy().starts_with("--userns-block-fd=")
    }) {
        return Err(CgroupBlockedLaunchError::CallerOwnsUsernsBlockFd);
    }
    if bubblewrap_options.iter().any(|argument| {
        argument == std::ffi::OsStr::new("--block-fd")
            || argument.to_string_lossy().starts_with("--block-fd=")
    }) {
        return Err(CgroupBlockedLaunchError::CallerOwnsBlockFd);
    }
    if bubblewrap_options.iter().any(|argument| {
        argument == std::ffi::OsStr::new("--bind-fd")
            || argument.to_string_lossy().starts_with("--bind-fd=")
            || argument == std::ffi::OsStr::new("--ro-bind-fd")
            || argument.to_string_lossy().starts_with("--ro-bind-fd=")
    }) {
        return Err(CgroupBlockedLaunchError::CallerOwnsBindFd);
    }
    const UNPLANNED_MOUNT_OPTIONS: [&str; 12] = [
        "--bind",
        "--ro-bind",
        "--dev-bind",
        "--ro-dev-bind",
        "--bind-try",
        "--ro-bind-try",
        "--dev-bind-try",
        "--ro-dev-bind-try",
        "--bind-data",
        "--ro-bind-data",
        "--file",
        "--file-data",
    ];
    if bubblewrap_options.iter().any(|argument| {
        argument == std::ffi::OsStr::new("--args")
            || argument.to_string_lossy().starts_with("--args=")
    }) {
        return Err(CgroupBlockedLaunchError::CallerOwnsArgs);
    }
    if bubblewrap_options.iter().any(|argument| {
        UNPLANNED_MOUNT_OPTIONS.iter().any(|option| {
            argument == std::ffi::OsStr::new(option)
                || argument
                    .to_string_lossy()
                    .strip_prefix(option)
                    .is_some_and(|suffix| suffix.starts_with('='))
        })
    }) {
        return Err(CgroupBlockedLaunchError::CallerOwnsMounts);
    }

    if let Some(mount) = mount_plan.mounts().iter().find(|mount| {
        mount.destination() == Path::new("/proc")
            || mount.destination().starts_with("/proc")
    }) {
        return Err(CgroupBlockedLaunchError::ReservedMountDestination(
            mount.destination().to_path_buf(),
        ));
    }
    ensure_mount_sources_have_no_submounts(mount_plan)?;
    validate_sandbox_cgroup(cgroup_directory)
        .map_err(CgroupBlockedLaunchError::TeardownUnavailable)?;
    CgroupLimitPlan::from_resource_limits(limits)
        .apply_and_verify(cgroup_directory)
        .map_err(CgroupBlockedLaunchError::CgroupLimits)?;

    let executable_handle = open_trusted_bubblewrap(executable)?;
    let executable_path =
        PathBuf::from(format!("/proc/self/fd/{}", executable_handle.as_raw_fd()));
    let _version = probe_bubblewrap_version(&executable_handle)?;
    let mut watchdog = spawn_cgroup_watchdog(cgroup_directory)?;

    // The cgroup-procs pre-exec hook places the Bubblewrap monitor in the
    // target cgroup before exec. The sandbox child inherits that membership.
    // info-fd identifies the child; block-fd holds it after setup and before exec.
    let (mut info_reader, info_writer) =
        std::os::unix::net::UnixStream::pair().map_err(CgroupBlockedLaunchError::BootstrapPipe)?;
    for descriptor in [info_reader.as_raw_fd(), info_writer.as_raw_fd()] {
        set_descriptor_close_on_exec(descriptor)?;
    }

    let (mut mount_arguments, inherited_directories) = mount_plan.bubblewrap_arguments();
    let info_fd = info_writer.as_raw_fd();
    let mut launch_arguments = vec![
        std::ffi::OsString::from("--info-fd"),
        info_fd.to_string().into(),
        std::ffi::OsString::from("--block-fd"),
        std::ffi::OsString::from("0"),
        std::ffi::OsString::from("--proc"),
        std::ffi::OsString::from("/proc"),
    ];
    if let Some(option) = network_namespace_option(network_policy) {
        launch_arguments.push(std::ffi::OsString::from(option));
    }

    if !bubblewrap_options
        .iter()
        .any(|argument| argument == std::ffi::OsStr::new("--die-with-parent"))
    {
        launch_arguments.push(std::ffi::OsString::from("--die-with-parent"));
    }
    launch_arguments.append(&mut mount_arguments);
    launch_arguments.extend_from_slice(arguments);

    let mut command = Command::new(&executable_path);
    command
        .args(&launch_arguments)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    configure_inherited_descriptors(&mut command, &inherited_directories, &[info_fd])?;
    let cgroup_procs_writer = configure_child_cgroup_placement(&mut command, cgroup_directory)
        .map_err(CgroupBlockedLaunchError::Placement)?;
    configure_parent_death_signal(&mut command);

    watchdog.ensure_running()?;
    let mut child = command.spawn().map_err(CgroupBlockedLaunchError::Spawn)?;
    drop(cgroup_procs_writer);
    drop(info_writer);

    if let Err(error) = watchdog.ensure_running() {
        return Err(cleanup_bootstrap_failure(
            &mut child,
            cgroup_directory,
            &mut watchdog,
            error,
        ));
    }

    if let Err(error) = verify_process_in_cgroup(cgroup_directory, child.id()) {
        let primary = CgroupBlockedLaunchError::Placement(error);
        return Err(cleanup_bootstrap_failure(&mut child, cgroup_directory, &mut watchdog, primary));
    }

    let sandbox_pid = match read_bubblewrap_child_pid(&mut info_reader, child.id()) {
        Ok(process_id) => process_id,
        Err(error) => {
            return Err(cleanup_bootstrap_failure(
                &mut child,
                cgroup_directory,
                &mut watchdog,
                error,
            ));
        }
    };
    if let Err(error) = verify_process_in_cgroup(cgroup_directory, sandbox_pid) {
        let primary = CgroupBlockedLaunchError::SandboxProcessPlacement(error);
        return Err(cleanup_bootstrap_failure(&mut child, cgroup_directory, &mut watchdog, primary));
    }

    if let Err(error) = wait_for_bubblewrap_barrier(sandbox_pid) {
        return Err(cleanup_bootstrap_failure(
            &mut child,
            cgroup_directory,
            &mut watchdog,
            error,
        ));
    }

    if let Err(error) = verify_child_mount_plan(sandbox_pid, mount_plan) {
        return Err(cleanup_bootstrap_failure(
            &mut child,
            cgroup_directory,
            &mut watchdog,
            error,
        ));
    }

    if let Err(error) = watchdog.ensure_running() {
        return Err(cleanup_bootstrap_failure(
            &mut child,
            cgroup_directory,
            &mut watchdog,
            error,
        ));
    }

    let release = match child.stdin.as_mut() {
        Some(stdin) => stdin.write_all(&[0]),
        None => Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "Bubblewrap block-fd stdin was not created",
        )),
    };
    if let Err(source) = release {
        let primary = CgroupBlockedLaunchError::Release(source);
        return Err(cleanup_bootstrap_failure(&mut child, cgroup_directory, &mut watchdog, primary));
    }
    drop(child.stdin.take());
    Ok(BlockedBubblewrap { child, watchdog })
}

/// Supervise a launched Bubblewrap process and its complete cgroup subtree.
///
/// Both output streams are drained concurrently and retain at most
/// `max_output_bytes` each. The cgroup is killed and observed empty after the
/// launcher exits too, because descendants may outlive Bubblewrap and inherit
/// its output descriptors. A timeout or cancellation is returned only after
/// cgroup teardown has been confirmed. If teardown cannot be confirmed, the
/// function returns an I/O error instead of reporting a clean timeout/cancel.
fn disarm_cgroup_watchdog(
    watchdog: &mut CgroupWatchdog,
) -> Result<(), crate::execution::ExecutionError> {
    watchdog.disarm().map_err(|error| crate::execution::ExecutionError::Io {
        stage: "disarming Bubblewrap cgroup watchdog",
        message: error.to_string(),
    })
}

pub(crate) fn supervise_blocked_bubblewrap(
    mut blocked: BlockedBubblewrap,
    cgroup_directory: &File,
    limits: ResourceLimits,
    cancellation: &crate::execution::CancellationToken,
) -> Result<crate::execution::ExecutionOutput, crate::execution::ExecutionError> {
    use crate::execution::{ExecutionError, ExecutionOutput, ProcessStatus};

    let child = &mut blocked.child;
    let timeout = Duration::from_secs(limits.wall_time_seconds);
    let max_output_bytes = limits.max_output_bytes;

    if limits.wall_time_seconds == 0
        || limits.max_output_bytes == 0
        || limits.max_processes == 0
        || limits.max_memory_bytes == 0
        || limits.max_disk_bytes == 0
    {
        // No reader will be started for invalid parameters; close the read
        // ends so a still-running child cannot fill pipes while termination
        // is being attempted.
        drop(child.stdout.take());
        drop(child.stderr.take());
        terminate_blocked_cgroup(child, cgroup_directory)?;
        disarm_cgroup_watchdog(&mut blocked.watchdog)?;
        return Err(ExecutionError::InvalidDecision);
    }

    let stdout = match child.stdout.take() {
        Some(stdout) => stdout,
        None => {
            drop(child.stderr.take());
            terminate_blocked_cgroup(child, cgroup_directory)?;
            disarm_cgroup_watchdog(&mut blocked.watchdog)?;
            return Err(ExecutionError::Io {
                stage: "starting Bubblewrap stdout reader",
                message: "stdout pipe was not created".to_owned(),
            });
        }
    };
    let stderr = match child.stderr.take() {
        Some(stderr) => stderr,
        None => {
            drop(stdout);
            terminate_blocked_cgroup(child, cgroup_directory)?;
            disarm_cgroup_watchdog(&mut blocked.watchdog)?;
            return Err(ExecutionError::Io {
                stage: "starting Bubblewrap stderr reader",
                message: "stderr pipe was not created".to_owned(),
            });
        }
    };

    if let Err(error) = set_pipe_nonblocking(stdout.as_raw_fd())
        .and_then(|()| set_pipe_nonblocking(stderr.as_raw_fd()))
    {
        drop(stdout);
        drop(stderr);
        terminate_blocked_cgroup(child, cgroup_directory)?;
        disarm_cgroup_watchdog(&mut blocked.watchdog)?;
        return Err(ExecutionError::Io {
            stage: "configuring Bubblewrap output pipes",
            message: error.to_string(),
        });
    }

    // Nonblocking readers can be stopped and joined even if cgroup teardown
    // fails and a descendant keeps an output descriptor open.
    let stop_readers = Arc::new(AtomicBool::new(false));
    let stdout_stop = Arc::clone(&stop_readers);
    let stderr_stop = Arc::clone(&stop_readers);
    let stdout_reader = match thread::Builder::new()
        .name("primo-bwrap-stdout".to_owned())
        .spawn(move || read_bounded_interruptible(stdout, max_output_bytes, stdout_stop))
    {
        Ok(reader) => reader,
        Err(error) => {
            drop(stderr);
            terminate_blocked_cgroup(child, cgroup_directory)?;
            disarm_cgroup_watchdog(&mut blocked.watchdog)?;
            return Err(ExecutionError::Io {
                stage: "starting Bubblewrap stdout reader",
                message: error.to_string(),
            });
        }
    };
    let stderr_reader = match thread::Builder::new()
        .name("primo-bwrap-stderr".to_owned())
        .spawn(move || read_bounded_interruptible(stderr, max_output_bytes, stderr_stop))
    {
        Ok(reader) => reader,
        Err(error) => {
            let cleanup = terminate_blocked_cgroup(child, cgroup_directory);
            if cleanup.is_err() {
                stop_readers.store(true, Ordering::Release);
            } else {
                let drain_deadline = Instant::now() + Duration::from_secs(1);
                while !stdout_reader.is_finished() && Instant::now() < drain_deadline {
                    thread::sleep(Duration::from_millis(5));
                }
                if !stdout_reader.is_finished() {
                    stop_readers.store(true, Ordering::Release);
                }
            }
            let _ = stdout_reader.join();
            cleanup?;
            disarm_cgroup_watchdog(&mut blocked.watchdog)?;
            return Err(ExecutionError::Io {
                stage: "starting Bubblewrap stderr reader",
                message: error.to_string(),
            });
        }
    };

    let started = Instant::now();
    let status = loop {
        if let Err(error) = blocked.watchdog.ensure_running() {
            let cleanup = terminate_and_join_bubblewrap_readers(
                child, cgroup_directory, &stop_readers, stdout_reader, stderr_reader,
            );
            if cleanup.is_ok() {
                let _ = disarm_cgroup_watchdog(&mut blocked.watchdog);
            }
            return Err(ExecutionError::Io {
                stage: "checking Bubblewrap cgroup watchdog",
                message: error.to_string(),
            });
        }

        if cancellation.is_cancelled() {
            let _ = terminate_and_join_bubblewrap_readers(
                child, cgroup_directory, &stop_readers, stdout_reader, stderr_reader,
            )?;
            disarm_cgroup_watchdog(&mut blocked.watchdog)?;
            return Err(ExecutionError::Cancelled);
        }

        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(error) => {
                let _ = terminate_and_join_bubblewrap_readers(
                    child, cgroup_directory, &stop_readers, stdout_reader, stderr_reader,
                )?;
                disarm_cgroup_watchdog(&mut blocked.watchdog)?;
                return Err(ExecutionError::Io {
                    stage: "waiting for Bubblewrap",
                    message: error.to_string(),
                });
            }
        }

        if started.elapsed() >= timeout {
            let _ = terminate_and_join_bubblewrap_readers(
                child, cgroup_directory, &stop_readers, stdout_reader, stderr_reader,
            )?;
            disarm_cgroup_watchdog(&mut blocked.watchdog)?;
            return Err(ExecutionError::TimedOut {
                seconds: timeout
                    .as_secs()
                    .saturating_add(u64::from(timeout.subsec_nanos() > 0)),
            });
        }
        thread::sleep(Duration::from_millis(20));
    };

    // Bubblewrap may have exited while descendants remain in the cgroup.
    // Always kill and verify the whole subtree before returning output.
    let (stdout, stdout_truncated, stderr, stderr_truncated) =
        terminate_and_join_bubblewrap_readers(
            child, cgroup_directory, &stop_readers, stdout_reader, stderr_reader,
        )?;
    disarm_cgroup_watchdog(&mut blocked.watchdog)?;

    Ok(ExecutionOutput {
        status: ProcessStatus::from_exit_status(status),
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
    })
}

fn terminate_blocked_cgroup(
    child: &mut Child,
    cgroup_directory: &File,
) -> Result<(), crate::execution::ExecutionError> {
    match kill_cgroup_processes_and_wait(cgroup_directory, Duration::from_secs(5)) {
        Ok(()) => {
            // Reap the direct child as well; cgroup.events populated=0 means
            // it has exited, but wait() is still required to collect its status.
            child.wait().map_err(|error| crate::execution::ExecutionError::Io {
                stage: "reaping Bubblewrap",
                message: error.to_string(),
            })?;
            Ok(())
        }
        Err(error) => {
            // This only attempts to terminate the direct Bubblewrap process.
            // Bound the wait: a failed cgroup kill must not make supervision
            // hang forever on a child that cannot be reaped.
            let direct_kill_error = child.kill().err();
            let reap_deadline = Instant::now() + Duration::from_secs(5);
            let mut reap_error = None;
            let mut reaped = false;
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => {
                        reaped = true;
                        break;
                    }
                    Ok(None) if Instant::now() < reap_deadline => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Ok(None) => break,
                    Err(wait_error) => {
                        reap_error = Some(wait_error);
                        break;
                    }
                }
            }

            let mut message = error.to_string();
            if let Some(kill_error) = direct_kill_error {
                message.push_str(&format!("; direct Bubblewrap kill failed: {kill_error}"));
            }
            if let Some(wait_error) = reap_error {
                message.push_str(&format!("; direct Bubblewrap wait failed: {wait_error}"));
            } else if !reaped {
                message.push_str("; direct Bubblewrap exit was not confirmed within 5 seconds");
            }
            Err(crate::execution::ExecutionError::Io {
                stage: "verifying Bubblewrap cgroup teardown",
                message,
            })
        }
    }
}

fn set_pipe_nonblocking(descriptor: RawFd) -> io::Result<()> {
    // SAFETY: fcntl only inspects and updates flags on the live pipe descriptor.
    let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: descriptor remains owned by the caller and the flags are valid.
    if unsafe { libc::fcntl(descriptor, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn read_bounded_interruptible<R: Read>(
    mut reader: R,
    limit: usize,
    stop: Arc<AtomicBool>,
) -> io::Result<(Vec<u8>, bool)> {
    let mut captured = Vec::new();
    let mut buffer = [0_u8; 8 * 1024];
    let mut truncated = false;
    loop {
        if stop.load(Ordering::Acquire) {
            truncated = true;
            break;
        }
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                let remaining = limit.saturating_sub(captured.len());
                let keep = remaining.min(read);
                captured.extend_from_slice(&buffer[..keep]);
                truncated |= keep < read;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok((captured, truncated))
}

fn terminate_and_join_bubblewrap_readers(
    child: &mut Child,
    cgroup_directory: &File,
    stop_readers: &AtomicBool,
    stdout_reader: thread::JoinHandle<io::Result<(Vec<u8>, bool)>>,
    stderr_reader: thread::JoinHandle<io::Result<(Vec<u8>, bool)>>,
) -> Result<(Vec<u8>, bool, Vec<u8>, bool), crate::execution::ExecutionError> {
    let cleanup = terminate_blocked_cgroup(child, cgroup_directory);
    if cleanup.is_err() {
        // A failed cgroup kill can leave descendants holding the pipes open.
        // Ask both nonblocking readers to stop before joining them.
        stop_readers.store(true, Ordering::Release);
    } else {
        // Normally cgroup.events=populated 0 closes both pipes. Bound the
        // final drain anyway in case a descriptor was passed outside the tree.
        let drain_deadline = Instant::now() + Duration::from_secs(1);
        while (!stdout_reader.is_finished() || !stderr_reader.is_finished())
            && Instant::now() < drain_deadline
        {
            thread::sleep(Duration::from_millis(5));
        }
        if !stdout_reader.is_finished() || !stderr_reader.is_finished() {
            stop_readers.store(true, Ordering::Release);
        }
    }
    let readers = join_bubblewrap_readers(stdout_reader, stderr_reader);
    cleanup?;
    readers
}

fn join_bubblewrap_readers(
    stdout_reader: thread::JoinHandle<io::Result<(Vec<u8>, bool)>>,
    stderr_reader: thread::JoinHandle<io::Result<(Vec<u8>, bool)>>,
) -> Result<(Vec<u8>, bool, Vec<u8>, bool), crate::execution::ExecutionError> {
    use crate::execution::ExecutionError;

    // Join both readers before propagating either error so no reader is
    // accidentally detached after the other stream reports a failure.
    let stdout_result = stdout_reader.join();
    let stderr_result = stderr_reader.join();
    let (stdout, stdout_truncated) = stdout_result
        .map_err(|_| ExecutionError::ReaderPanicked { stream: "Bubblewrap stdout" })?
        .map_err(|error| ExecutionError::Io {
            stage: "reading Bubblewrap stdout",
            message: error.to_string(),
        })?;
    let (stderr, stderr_truncated) = stderr_result
        .map_err(|_| ExecutionError::ReaderPanicked { stream: "Bubblewrap stderr" })?
        .map_err(|error| ExecutionError::Io {
            stage: "reading Bubblewrap stderr",
            message: error.to_string(),
        })?;
    Ok((stdout, stdout_truncated, stderr, stderr_truncated))
}

#[derive(Debug)]
pub(crate) enum CgroupBlockedLaunchError {
    ExecutableMustBeAbsolute,
    ExecutableOpen { path: PathBuf, source: io::Error },
    ExecutableDescriptorReserved(RawFd),
    ExecutableNotTrusted(PathBuf),
    VersionProbe(io::Error),
    VersionOutputTooLarge,
    VersionTimeout,
    VersionCommandFailed(Option<i32>),
    InvalidBubblewrapVersionOutput,
    WatchdogSpawn(io::Error),
    WatchdogStatus(io::Error),
    WatchdogExited(Option<i32>),
    WatchdogDisarm(io::Error),
    WatchdogTimeout,
    BubblewrapVersion(BubblewrapVersionError),
    MissingCommandSeparator,
    MissingCommand,
    MissingUserNamespace,
    MissingPidNamespace,
    InvalidResourceLimits,
    CallerOwnsProcMount,
    CallerOwnsNetworkNamespace,
    CallerOwnsInfoFd,
    CallerOwnsUsernsBlockFd,
    CallerOwnsBlockFd,
    CallerOwnsBindFd,
    CallerOwnsMounts,
    CallerOwnsArgs,
    MountInfoProbe(CgroupProbeError),
    BarrierProbe(CgroupProbeError),
    BarrierTimeout,
    BootstrapPipe(io::Error),
    BootstrapInfo(io::Error),
    BubblewrapInfoTooLarge,
    InvalidBubblewrapInfo,
    NestedSourceMounts {
        source: PathBuf,
        mount_points: Vec<PathBuf>,
    },
    MountDestinationMissing(PathBuf),
    MountDestinationAmbiguous(PathBuf),
    ReservedMountDestination(PathBuf),
    MountAccessMismatch {
        destination: PathBuf,
        expected: MountAccess,
        actual: String,
    },
    NestedSandboxMounts {
        destination: PathBuf,
        mount_points: Vec<PathBuf>,
    },
    MountTargetUnavailable {
        destination: PathBuf,
        source: io::Error,
    },
    MountIdentityMismatch {
        source: PathBuf,
        destination: PathBuf,
    },
    TeardownUnavailable(CgroupKillError),
    CgroupLimits(CgroupLimitApplyError),
    InheritedDescriptorReserved(RawFd),
    InheritedDescriptorNotDirectory(RawFd),
    InvalidInheritedDescriptor { descriptor: RawFd, source: io::Error },
    InheritedDescriptorNotCloseOnExec(RawFd),
    Spawn(io::Error),
    Placement(CgroupProcessPlacementError),
    SandboxProcessPlacement(CgroupProcessPlacementError),
    Release(io::Error),
}

impl std::fmt::Display for CgroupBlockedLaunchError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ExecutableMustBeAbsolute => formatter.write_str("Bubblewrap executable path must be absolute"),
            Self::ExecutableOpen { path, source } => write!(formatter, "opening trusted Bubblewrap executable {}: {source}", path.display()),
            Self::ExecutableDescriptorReserved(descriptor) => write!(formatter, "Bubblewrap executable descriptor {descriptor} overlaps standard I/O"),
            Self::ExecutableNotTrusted(path) => write!(formatter, "Bubblewrap executable {} must be root-owned, regular, executable and not group/world-writable", path.display()),
            Self::VersionProbe(source) => write!(formatter, "probing Bubblewrap version: {source}"),
            Self::VersionOutputTooLarge => formatter.write_str("Bubblewrap --version output exceeded its size limit"),
            Self::VersionTimeout => formatter.write_str("Bubblewrap --version probe timed out"),
            Self::VersionCommandFailed(code) => write!(formatter, "Bubblewrap --version exited unsuccessfully (status {code:?})"),
            Self::InvalidBubblewrapVersionOutput => formatter.write_str("Bubblewrap --version output is not valid UTF-8"),
            Self::WatchdogSpawn(source) => write!(formatter, "starting the sandbox cgroup watchdog: {source}"),
            Self::WatchdogStatus(source) => write!(formatter, "checking the sandbox cgroup watchdog: {source}"),
            Self::WatchdogExited(code) => write!(formatter, "sandbox cgroup watchdog exited unexpectedly (status {code:?})"),
            Self::WatchdogDisarm(source) => write!(formatter, "disarming the sandbox cgroup watchdog: {source}"),
            Self::WatchdogTimeout => formatter.write_str("sandbox cgroup watchdog did not stop after disarm"),
            Self::BubblewrapVersion(source) => write!(formatter, "Bubblewrap version is unsupported: {source}"),
            Self::MissingCommandSeparator => formatter.write_str("Bubblewrap arguments must contain an explicit -- command separator"),
            Self::MissingCommand => formatter.write_str("Bubblewrap command is missing after the -- separator"),
            Self::MissingUserNamespace => formatter.write_str("Bubblewrap sandbox launch requires --unshare-user"),
            Self::MissingPidNamespace => formatter.write_str("Bubblewrap sandbox launch requires --unshare-pid"),
            Self::InvalidResourceLimits => formatter.write_str("sandbox resource limits must all be non-zero"),
            Self::CallerOwnsProcMount => formatter.write_str("caller must not supply --proc; the launcher owns the isolated procfs mount"),
            Self::CallerOwnsNetworkNamespace => formatter.write_str("caller must not supply network namespace options; the launcher applies the network policy"),
            Self::CallerOwnsInfoFd => formatter.write_str("caller must not supply --info-fd; the launcher owns it"),
            Self::CallerOwnsUsernsBlockFd => formatter.write_str("caller-supplied --userns-block-fd is unsupported by this launcher"),
            Self::CallerOwnsBlockFd => formatter.write_str("caller must not supply --block-fd; the launcher owns it"),
            Self::CallerOwnsBindFd => formatter.write_str("bind-fd options must be generated from the pinned mount plan"),
            Self::CallerOwnsMounts => formatter.write_str("host source mounts must be generated from the pinned mount plan"),
            Self::CallerOwnsArgs => formatter.write_str("caller must not supply --args; the launcher owns the bootstrap input descriptors"),
            Self::MountInfoProbe(source) => write!(formatter, "checking source mount topology: {source}"),
            Self::BarrierProbe(source) => write!(formatter, "checking Bubblewrap barrier state: {source}"),
            Self::BarrierTimeout => formatter.write_str("Bubblewrap did not reach its post-setup block-fd read before timeout"),
            Self::BootstrapPipe(source) => write!(formatter, "creating Bubblewrap bootstrap pipe: {source}"),
            Self::BootstrapInfo(source) => write!(formatter, "reading Bubblewrap bootstrap info: {source}"),
            Self::BubblewrapInfoTooLarge => formatter.write_str("Bubblewrap bootstrap info exceeded its size limit"),
            Self::InvalidBubblewrapInfo => formatter.write_str("Bubblewrap bootstrap info did not contain a valid child PID"),
            Self::NestedSourceMounts { source, mount_points } => write!(
                formatter,
                "source {} contains nested mount points: {}",
                source.display(),
                mount_points.iter().map(|path| path.display().to_string()).collect::<Vec<_>>().join(", ")
            ),
            Self::MountDestinationMissing(destination) => write!(
                formatter,
                "Bubblewrap did not mount the planned destination {}",
                destination.display()
            ),
            Self::MountDestinationAmbiguous(destination) => write!(
                formatter,
                "Bubblewrap mounted the planned destination {} more than once",
                destination.display()
            ),
            Self::MountAccessMismatch { destination, expected, actual } => write!(
                formatter,
                "Bubblewrap mount {} has options {}, expected {:?} access",
                destination.display(),
                actual,
                expected
            ),
            Self::NestedSandboxMounts { destination, mount_points } => write!(
                formatter,
                "sandbox destination {} contains unexpected nested mounts: {}",
                destination.display(),
                mount_points.iter().map(|path| path.display().to_string()).collect::<Vec<_>>().join(", ")
            ),
            Self::MountTargetUnavailable { destination, source } => write!(
                formatter,
                "verifying sandbox mount destination {}: {source}",
                destination.display()
            ),
            Self::MountIdentityMismatch { source, destination } => write!(
                formatter,
                "sandbox destination {} does not refer to pinned source {}",
                destination.display(),
                source.display()
            ),
            Self::TeardownUnavailable(source) => write!(formatter, "safe cgroup teardown is unavailable: {source}"),
            Self::CgroupLimits(source) => write!(formatter, "applying sandbox cgroup limits: {source}"),
            Self::InheritedDescriptorReserved(descriptor) => write!(formatter, "inherited descriptor {descriptor} overlaps standard I/O"),
            Self::InheritedDescriptorNotDirectory(descriptor) => write!(formatter, "inherited descriptor {descriptor} does not refer to a directory"),
            Self::InvalidInheritedDescriptor { descriptor, source } => write!(formatter, "checking inherited descriptor {descriptor}: {source}"),
            Self::InheritedDescriptorNotCloseOnExec(descriptor) => write!(formatter, "inherited descriptor {descriptor} must be close-on-exec in the parent"),
            Self::Spawn(source) => write!(formatter, "spawning blocked Bubblewrap: {source}"),
            Self::Placement(source) => write!(formatter, "placing Bubblewrap monitor in cgroup: {source}"),
            Self::SandboxProcessPlacement(source) => write!(formatter, "placing Bubblewrap sandbox process in cgroup: {source}"),
            Self::Release(source) => write!(formatter, "releasing Bubblewrap exec barrier: {source}"),
        }
    }
}

impl std::error::Error for CgroupBlockedLaunchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ExecutableOpen { source, .. }
            | Self::VersionProbe(source)
            | Self::WatchdogSpawn(source)
            | Self::WatchdogStatus(source)
            | Self::WatchdogDisarm(source)
            | Self::InvalidInheritedDescriptor { source, .. } => Some(source),
            Self::BubblewrapVersion(source) => Some(source),
            Self::MountInfoProbe(source) | Self::BarrierProbe(source) => Some(source),
            Self::MountTargetUnavailable { source, .. } => Some(source),
            Self::BootstrapPipe(source)
            | Self::BootstrapInfo(source)
            | Self::Spawn(source)
            | Self::Release(source) => Some(source),
            Self::Placement(source) | Self::SandboxProcessPlacement(source) => Some(source),
            Self::TeardownUnavailable(source) => Some(source),
            Self::CgroupLimits(source) => Some(source),
            _ => None,
        }
    }
}

/// Move the trusted broker process into a management child cgroup.
///
/// This can empty a delegated parent before domain controllers are enabled,
/// but activation must still refuse if any other process remains in that parent.
pub(crate) fn move_current_process_to_cgroup(
    cgroup_directory: &File,
) -> Result<(), CgroupProcessPlacementError> {
    let process_id = unsafe { libc::getpid() } as u32;
    move_process_to_cgroup(cgroup_directory, process_id)
}

/// Move the current Primo process out of its delegated parent before enabling
/// domain controllers there.
///
/// The caller must have created `management` as a direct child of `parent`
/// and exclusively control the parent for the whole operation. Before moving,
/// the parent must contain exactly this process and management must be empty.
/// After moving, the parent is read back and must be empty. If that final
/// invariant fails, this helper attempts to move Primo back before returning.
pub(crate) fn move_current_process_to_management_cgroup(
    parent: &File,
    management: &File,
) -> Result<(), CgroupManagementPlacementError> {
    let process_id = unsafe { libc::getpid() } as u32;
    if process_id == 0 {
        return Err(CgroupManagementPlacementError::Placement(
            CgroupProcessPlacementError::InvalidProcessId,
        ));
    }

    let readiness = probe_cgroup_controller_readiness(parent)
        .map_err(CgroupManagementPlacementError::Readback)?;
    let parent_members = read_process_members(parent)
        .map_err(CgroupManagementPlacementError::Readback)?;
    validate_cgroup_management_parent(&readiness, &parent_members, process_id)
        .map_err(CgroupManagementPlacementError::Preflight)?;

    let management_members = read_process_members(management)
        .map_err(CgroupManagementPlacementError::Readback)?;
    if !management_members.is_empty() {
        return Err(CgroupManagementPlacementError::ManagementNotEmpty {
            process_ids: management_members.into_iter().collect(),
        });
    }

    move_process_to_cgroup(management, process_id)
        .map_err(CgroupManagementPlacementError::Placement)?;

    match read_process_members(parent) {
        Ok(remaining) if remaining.is_empty() => Ok(()),
        result => {
            let cause = match result {
                Ok(process_ids) => CgroupManagementPlacementError::ParentNotEmptyAfterMove {
                    process_ids: process_ids.into_iter().collect(),
                },
                Err(error) => CgroupManagementPlacementError::Readback(error),
            };
            match move_process_to_cgroup(parent, process_id) {
                Ok(()) => Err(cause),
                Err(rollback) => Err(CgroupManagementPlacementError::Rollback {
                    cause: Box::new(cause),
                    rollback,
                }),
            }
        }
    }
}

/// Validate the delegated parent before creating a management child.
///
/// The first lifecycle manager requires an exclusive, controller-free parent:
/// the supervisor is its sole process, no controller is already enabled for
/// children, and both controllers needed by the execution child are available.
/// This is a point-in-time check, so the caller must retain exclusive control
/// of the parent for the entire lifecycle.
pub(crate) fn validate_cgroup_management_parent(
    readiness: &CgroupControllerReadiness,
    process_ids: &BTreeSet<u32>,
    current_process_id: u32,
) -> Result<(), CgroupManagementParentPreflightError> {
    if readiness.cgroup_type != "domain" {
        return Err(CgroupManagementParentPreflightError::NotDomain);
    }
    if !source_contains_only_current_process(process_ids, current_process_id) {
        return Err(CgroupManagementParentPreflightError::ParentNotExclusive {
            process_ids: process_ids.iter().copied().collect(),
        });
    }
    if !readiness.enabled_for_children.is_empty() {
        return Err(CgroupManagementParentPreflightError::ControllersAlreadyEnabled {
            controllers: readiness.enabled_for_children.iter().cloned().collect(),
        });
    }
    let missing: Vec<&'static str> = REQUIRED_CONTROLLERS
        .iter()
        .copied()
        .filter(|controller| !readiness.available_controllers.contains(*controller))
        .collect();
    if !missing.is_empty() {
        return Err(CgroupManagementParentPreflightError::MissingControllers { controllers: missing });
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CgroupManagementParentPreflightError {
    NotDomain,
    ParentNotExclusive { process_ids: Vec<u32> },
    ControllersAlreadyEnabled { controllers: Vec<String> },
    MissingControllers { controllers: Vec<&'static str> },
}

impl std::fmt::Display for CgroupManagementParentPreflightError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotDomain => formatter.write_str("delegated cgroup parent must be a domain cgroup"),
            Self::ParentNotExclusive { process_ids } => write!(formatter, "delegated cgroup parent must contain only the current supervisor; found {process_ids:?}"),
            Self::ControllersAlreadyEnabled { controllers } => write!(formatter, "delegated cgroup parent already has child controllers enabled: {controllers:?}"),
            Self::MissingControllers { controllers } => write!(formatter, "delegated cgroup parent lacks required controllers: {controllers:?}"),
        }
    }
}

impl std::error::Error for CgroupManagementParentPreflightError {}

/// Owns one execution leaf below the delegated parent.
///
/// The supervisor remains in the sibling management cgroup. The delegated
/// parent distributes memory/pids to both children, while this leaf receives
/// the concrete limits and contains only sandbox processes.
pub(crate) struct CgroupExecutionGuard {
    parent: File,
    execution: File,
    name: CgroupChildName,
    limits: CgroupLimitPlan,
    limits_applied: bool,
    removed: bool,
}

impl CgroupExecutionGuard {
    /// Create an empty execution child only after controller activation is verified.
    pub(crate) fn create(
        parent: &File,
        name: CgroupChildName,
        limits: CgroupLimitPlan,
    ) -> Result<Self, CgroupExecutionGuardError> {
        let readiness = probe_cgroup_controller_readiness(parent)
            .map_err(CgroupExecutionGuardError::Readiness)?;
        if !execution_parent_is_ready(&readiness) {
            return Err(CgroupExecutionGuardError::ParentNotReady {
                cgroup_type: readiness.cgroup_type,
                process_count: readiness.process_count,
                enabled_controllers: readiness.enabled_for_children.into_iter().collect(),
            });
        }
        let parent = parent.try_clone().map_err(CgroupExecutionGuardError::CloneParent)?;
        let execution = create_cgroup_child(&parent, &name)
            .map_err(CgroupExecutionGuardError::Create)?;
        Ok(Self {
            parent,
            execution,
            name,
            limits,
            limits_applied: false,
            removed: false,
        })
    }

    /// Apply both resource limits and mark the leaf launch-ready only after read-back.
    /// A failed partial write leaves the guard intact; retrying writes the same values.
    pub(crate) fn apply_limits(&mut self) -> Result<(), CgroupExecutionGuardError> {
        if self.removed {
            return Err(CgroupExecutionGuardError::AlreadyRemoved);
        }
        self.limits_applied = false;
        self.limits
            .apply_and_verify(&self.execution)
            .map_err(CgroupExecutionGuardError::Limits)?;
        self.limits_applied = true;
        Ok(())
    }

    pub(crate) fn is_launch_ready(&self) -> bool {
        self.limits_applied && !self.removed
    }

    /// Borrow the execution directory only after both limits were read back.
    pub(crate) fn launch_directory(&self) -> Result<&File, CgroupExecutionGuardError> {
        if !self.is_launch_ready() {
            return Err(CgroupExecutionGuardError::LimitsNotVerified);
        }
        Ok(&self.execution)
    }

    /// Kill every process in the leaf, wait for populated=0, then remove it.
    /// Any failure preserves the guard so the caller can retry cleanup.
    pub(crate) fn kill_and_remove(
        &mut self,
        timeout: Duration,
    ) -> Result<(), CgroupExecutionGuardError> {
        if self.removed {
            return Ok(());
        }
        verify_cgroup_child_handle_identity(&self.parent, &self.name, &self.execution)
            .map_err(CgroupExecutionGuardError::Remove)?;
        kill_cgroup_processes_and_wait(&self.execution, timeout)
            .map_err(CgroupExecutionGuardError::Kill)?;
        remove_empty_cgroup_child(&self.parent, &self.name)
            .map_err(CgroupExecutionGuardError::Remove)?;
        self.removed = true;
        self.limits_applied = false;
        Ok(())
    }
}

fn execution_parent_is_ready(readiness: &CgroupControllerReadiness) -> bool {
    readiness.cgroup_type == "domain"
        && readiness.process_count == 0
        && readiness.required_controllers_already_enabled()
}

#[derive(Debug)]
pub(crate) enum CgroupExecutionGuardError {
    Readiness(CgroupControllerReadinessError),
    ParentNotReady {
        cgroup_type: String,
        process_count: usize,
        enabled_controllers: Vec<String>,
    },
    CloneParent(io::Error),
    Create(CgroupChildCreateError),
    Limits(CgroupLimitApplyError),
    Kill(CgroupKillError),
    Remove(CgroupChildRemoveError),
    AlreadyRemoved,
    LimitsNotVerified,
}

impl std::fmt::Display for CgroupExecutionGuardError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Readiness(source) => write!(formatter, "checking execution parent readiness: {source}"),
            Self::ParentNotReady {
                cgroup_type,
                process_count,
                enabled_controllers,
            } => write!(
                formatter,
                "execution parent is not ready (type={cgroup_type:?}, processes={process_count}, enabled controllers={enabled_controllers:?})"
            ),
            Self::CloneParent(source) => write!(formatter, "retaining execution parent handle: {source}"),
            Self::Create(source) => write!(formatter, "creating execution cgroup: {source}"),
            Self::Limits(source) => write!(formatter, "applying execution cgroup limits: {source}"),
            Self::Kill(source) => write!(formatter, "killing and waiting for execution cgroup: {source}"),
            Self::Remove(source) => write!(formatter, "removing execution cgroup: {source}"),
            Self::AlreadyRemoved => formatter.write_str("execution cgroup has already been removed"),
            Self::LimitsNotVerified => formatter.write_str(
                "execution cgroup limits have not been verified; launch is forbidden",
            ),
        }
    }
}

impl std::error::Error for CgroupExecutionGuardError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Readiness(source) => Some(source),
            Self::CloneParent(source) => Some(source),
            Self::Create(source) => Some(source),
            Self::Limits(source) => Some(source),
            Self::Kill(source) => Some(source),
            Self::Remove(source) => Some(source),
            Self::ParentNotReady { .. } | Self::AlreadyRemoved | Self::LimitsNotVerified => None,
        }
    }
}

/// Coordinates the ordered ownership of management, controller and execution resources.
///
/// This object performs no implicit cleanup in Drop. On any failure, its fields
/// retain the handles and leases needed for an explicit cleanup retry.
pub(crate) struct CgroupSandboxLifecycle {
    management: CgroupManagementGuard,
    controllers: Option<CgroupControllerLease>,
    controllers_ready: bool,
    execution: Option<CgroupExecutionGuard>,
    execution_limits: Option<ResourceLimits>,
    execution_started: bool,
}

impl CgroupSandboxLifecycle {
    pub(crate) fn create(
        parent: &File,
        management_name: CgroupChildName,
    ) -> Result<Self, CgroupSandboxLifecycleError> {
        let management = CgroupManagementGuard::create(parent, management_name)
            .map_err(CgroupSandboxLifecycleError::Management)?;
        Ok(Self {
            management,
            controllers: None,
            controllers_ready: false,
            execution: None,
            execution_limits: None,
            execution_started: false,
        })
    }

    pub(crate) fn move_supervisor_to_management(
        &mut self,
    ) -> Result<(), CgroupSandboxLifecycleError> {
        self.management
            .move_supervisor_to_management()
            .map_err(CgroupSandboxLifecycleError::Management)
    }

    /// Activate and retain only the controllers this lifecycle operation owns.
    pub(crate) fn activate_controllers(&mut self) -> Result<(), CgroupSandboxLifecycleError> {
        if self.controllers.is_some() {
            return Err(CgroupSandboxLifecycleError::InvalidState(
                "controller lease is already present",
            ));
        }
        let location = self
            .management
            .reconcile()
            .map_err(CgroupSandboxLifecycleError::Management)?;
        if location != SupervisorCgroupLocation::Management {
            return Err(CgroupSandboxLifecycleError::InvalidState(
                "supervisor must be in the management cgroup before controller activation",
            ));
        }
        match enable_required_cgroup_controllers(self.management.parent_directory()) {
            Ok(lease) if lease.owns_required_controllers() => {
                self.controllers = Some(lease);
                self.controllers_ready = true;
                Ok(())
            }
            Ok(lease) => {
                self.controllers = Some(lease);
                Err(CgroupSandboxLifecycleError::ControllersNotOwned)
            }
            Err(error) => {
                self.controllers = error.residual_lease();
                Err(CgroupSandboxLifecycleError::Controllers(error))
            }
        }
    }

    /// Create and limit the execution sibling. A partial setup remains owned here.
    pub(crate) fn create_execution(
        &mut self,
        execution_name: CgroupChildName,
        limits: ResourceLimits,
    ) -> Result<(), CgroupSandboxLifecycleError> {
        if !self.controllers_ready {
            return Err(CgroupSandboxLifecycleError::InvalidState(
                "full ownership of both controller activations must be verified before creating the execution cgroup",
            ));
        }
        if self.execution.is_some() {
            return Err(CgroupSandboxLifecycleError::InvalidState(
                "execution cgroup already exists",
            ));
        }
        let execution = CgroupExecutionGuard::create(
            self.management.parent_directory(),
            execution_name,
            CgroupLimitPlan::from_resource_limits(limits),
        )
        .map_err(CgroupSandboxLifecycleError::Execution)?;
        self.execution = Some(execution);
        self.execution_limits = Some(limits);
        self.apply_execution_limits()
    }

    /// Retry an interrupted or partially failed limit write on the retained child.
    pub(crate) fn apply_execution_limits(
        &mut self,
    ) -> Result<(), CgroupSandboxLifecycleError> {
        let execution = self.execution.as_mut().ok_or(
            CgroupSandboxLifecycleError::InvalidState(
                "execution cgroup has not been created",
            ),
        )?;
        execution
            .apply_limits()
            .map_err(CgroupSandboxLifecycleError::Execution)
    }

    pub(crate) fn execution_directory(
        &self,
    ) -> Result<&File, CgroupSandboxLifecycleError> {
        self.execution
            .as_ref()
            .ok_or(CgroupSandboxLifecycleError::InvalidState(
                "execution cgroup has not been created",
            ))?
            .launch_directory()
            .map_err(CgroupSandboxLifecycleError::Execution)
    }

    /// Launch and supervise exactly one Bubblewrap tree in the retained execution cgroup.
    ///
    /// The blocked child never escapes this method, so callers cannot accidentally
    /// launch a second tree into the same resource domain or pair a child with a
    /// different cgroup handle. Once launch has been attempted, this lifecycle
    /// must be cleaned up before another execution can be prepared.
    pub(crate) fn execute_bubblewrap(
        &mut self,
        executable: &Path,
        mount_plan: &MountPlan,
        arguments: &[std::ffi::OsString],
        network_policy: NetworkPolicy,
        cancellation: &crate::execution::CancellationToken,
    ) -> Result<crate::execution::ExecutionOutput, CgroupSandboxLifecycleError> {
        if self.execution_started {
            return Err(CgroupSandboxLifecycleError::InvalidState(
                "Bubblewrap launch has already been attempted in this execution cgroup",
            ));
        }
        let cgroup_directory = self.execution_directory()?;
        let limits = self.execution_limits.ok_or(
            CgroupSandboxLifecycleError::InvalidState(
                "execution resource limits are unavailable",
            ),
        )?;
        self.execution_started = true;
        let blocked = spawn_blocked_bubblewrap(
            executable,
            mount_plan,
            arguments,
            network_policy,
            limits,
            cgroup_directory,
        )
        .map_err(CgroupSandboxLifecycleError::Launch)?;
        supervise_blocked_bubblewrap(blocked, cgroup_directory, limits, cancellation)
            .map_err(CgroupSandboxLifecycleError::Supervision)
    }

    /// Clean up in dependency order; every failed stage remains owned for retry.
    pub(crate) fn cleanup(
        &mut self,
        execution_kill_timeout: Duration,
    ) -> Result<(), CgroupSandboxLifecycleError> {
        if let Some(execution) = self.execution.as_mut() {
            execution
                .kill_and_remove(execution_kill_timeout)
                .map_err(CgroupSandboxLifecycleError::Execution)?;
        }
        self.execution = None;
        self.execution_limits = None;
        self.execution_started = false;

        if let Some(controllers) = self.controllers.as_mut() {
            controllers
                .release(self.management.parent_directory())
                .map_err(CgroupSandboxLifecycleError::Controllers)?;
        }
        self.controllers = None;
        self.controllers_ready = false;

        self.management
            .restore_supervisor_and_remove()
            .map_err(CgroupSandboxLifecycleError::Management)
    }
}

#[derive(Debug)]
pub(crate) enum CgroupSandboxLifecycleError {
    Management(CgroupManagementGuardError),
    Controllers(CgroupControllerActivationError),
    Execution(CgroupExecutionGuardError),
    Launch(CgroupBlockedLaunchError),
    Supervision(crate::execution::ExecutionError),
    ControllersNotOwned,
    InvalidState(&'static str),
}

impl std::fmt::Display for CgroupSandboxLifecycleError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Management(source) => {
                write!(formatter, "managing supervisor cgroup lifecycle: {source}")
            }
            Self::Controllers(source) => {
                write!(formatter, "managing delegated cgroup controller lease: {source}")
            }
            Self::Execution(source) => {
                write!(formatter, "managing execution cgroup lifecycle: {source}")
            }
            Self::Launch(source) => write!(formatter, "launching Bubblewrap: {source}"),
            Self::Supervision(source) => write!(formatter, "supervising Bubblewrap: {source}"),
            Self::ControllersNotOwned => formatter.write_str(
                "required controllers were already enabled; this lifecycle cannot claim or safely release them",
            ),
            Self::InvalidState(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for CgroupSandboxLifecycleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Management(source) => Some(source),
            Self::Controllers(source) => Some(source),
            Self::Execution(source) => Some(source),
            Self::Launch(source) => Some(source),
            Self::Supervision(source) => Some(source),
            Self::ControllersNotOwned | Self::InvalidState(_) => None,
        }
    }
}

/// Where the current supervisor is known to reside during management setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SupervisorCgroupLocation {
    Parent,
    Management,
    Unknown,
    Removed,
}

/// Owns the retained handles and name for one management child cgroup.
///
/// This guard deliberately has no I/O in Drop. Callers must invoke the
/// fallible cleanup method and retain the guard when cleanup needs retrying.
pub(crate) struct CgroupManagementGuard {
    parent: File,
    management: File,
    name: CgroupChildName,
    process_id: u32,
    location: SupervisorCgroupLocation,
}

impl CgroupManagementGuard {
    /// Create an empty management child after validating the exclusive parent.
    pub(crate) fn create(
        parent: &File,
        name: CgroupChildName,
    ) -> Result<Self, CgroupManagementGuardError> {
        let process_id = unsafe { libc::getpid() } as u32;
        if process_id == 0 {
            return Err(CgroupManagementGuardError::Placement(
                CgroupProcessPlacementError::InvalidProcessId,
            ));
        }
        let readiness = probe_cgroup_controller_readiness(parent)
            .map_err(CgroupManagementGuardError::Readback)?;
        let members = read_process_members(parent)
            .map_err(CgroupManagementGuardError::Readback)?;
        validate_cgroup_management_parent(&readiness, &members, process_id)
            .map_err(CgroupManagementGuardError::Preflight)?;
        let parent = parent.try_clone().map_err(CgroupManagementGuardError::CloneParent)?;
        let management = create_cgroup_child(&parent, &name)
            .map_err(CgroupManagementGuardError::Create)?;
        Ok(Self {
            parent,
            management,
            name,
            process_id,
            location: SupervisorCgroupLocation::Parent,
        })
    }

    pub(crate) fn location(&self) -> SupervisorCgroupLocation {
        self.location
    }

    pub(crate) fn parent_directory(&self) -> &File {
        &self.parent
    }

    /// Move the supervisor only after rechecking parent and destination state.
    /// Any error leaves the location unknown until reconcile() reads both files.
    pub(crate) fn move_supervisor_to_management(
        &mut self,
    ) -> Result<(), CgroupManagementGuardError> {
        if self.location != SupervisorCgroupLocation::Parent {
            return Err(CgroupManagementGuardError::InvalidState(self.location));
        }
        match move_current_process_to_management_cgroup(&self.parent, &self.management) {
            Ok(()) => {
                self.location = SupervisorCgroupLocation::Management;
                Ok(())
            }
            Err(error) => {
                self.location = SupervisorCgroupLocation::Unknown;
                Err(CgroupManagementGuardError::Relocation(error))
            }
        }
    }

    /// Reconcile cached state against kernel-visible membership in both cgroups.
    pub(crate) fn reconcile(&mut self) -> Result<SupervisorCgroupLocation, CgroupManagementGuardError> {
        self.location = SupervisorCgroupLocation::Unknown;
        let parent = read_process_members(&self.parent)
            .map_err(CgroupManagementGuardError::Readback)?;
        let management = read_process_members(&self.management)
            .map_err(CgroupManagementGuardError::Readback)?;
        self.location = classify_supervisor_cgroup_location(
            &parent,
            &management,
            self.process_id,
        ).ok_or_else(|| CgroupManagementGuardError::AmbiguousMembership {
            process_id: self.process_id,
            parent: parent.into_iter().collect(),
            management: management.into_iter().collect(),
        })?;
        Ok(self.location)
    }

    /// Restore the supervisor and remove the empty management child.
    ///
    /// The parent must have no controllers enabled for children. If removal
    /// fails after the supervisor is restored, the guard remains usable and a
    /// later call retries removal without moving the supervisor a second time.
    pub(crate) fn restore_supervisor_and_remove(
        &mut self,
    ) -> Result<(), CgroupManagementGuardError> {
        if self.location == SupervisorCgroupLocation::Removed {
            return Ok(());
        }
        self.reconcile()?;
        let readiness = probe_cgroup_controller_readiness(&self.parent)
            .map_err(CgroupManagementGuardError::Readback)?;
        if !readiness.enabled_for_children.is_empty() {
            return Err(CgroupManagementGuardError::ControllersStillEnabled(
                readiness.enabled_for_children.into_iter().collect(),
            ));
        }
        if self.location == SupervisorCgroupLocation::Management {
            let parent_members = read_process_members(&self.parent)
                .map_err(CgroupManagementGuardError::Readback)?;
            if !parent_members.is_empty() {
                return Err(CgroupManagementGuardError::ParentNotEmpty(
                    parent_members.into_iter().collect(),
                ));
            }
            move_process_to_cgroup(&self.parent, self.process_id)
                .map_err(CgroupManagementGuardError::Placement)?;
            self.location = SupervisorCgroupLocation::Unknown;
            self.reconcile()?;
            if self.location != SupervisorCgroupLocation::Parent {
                return Err(CgroupManagementGuardError::InvalidState(self.location));
            }
        }
        verify_cgroup_child_handle_identity(&self.parent, &self.name, &self.management)
            .map_err(CgroupManagementGuardError::Remove)?;
        remove_empty_cgroup_child(&self.parent, &self.name)
            .map_err(CgroupManagementGuardError::Remove)?;
        self.location = SupervisorCgroupLocation::Removed;
        Ok(())
    }
}

fn classify_supervisor_cgroup_location(
    parent: &BTreeSet<u32>,
    management: &BTreeSet<u32>,
    process_id: u32,
) -> Option<SupervisorCgroupLocation> {
    match (parent.contains(&process_id), management.contains(&process_id)) {
        (true, false) => Some(SupervisorCgroupLocation::Parent),
        (false, true) => Some(SupervisorCgroupLocation::Management),
        _ => None,
    }
}

#[derive(Debug)]
pub(crate) enum CgroupManagementGuardError {
    Preflight(CgroupManagementParentPreflightError),
    CloneParent(io::Error),
    Create(CgroupChildCreateError),
    Readback(CgroupControllerReadinessError),
    Relocation(CgroupManagementPlacementError),
    Placement(CgroupProcessPlacementError),
    ControllersStillEnabled(Vec<String>),
    ParentNotEmpty(Vec<u32>),
    AmbiguousMembership { process_id: u32, parent: Vec<u32>, management: Vec<u32> },
    InvalidState(SupervisorCgroupLocation),
    Remove(CgroupChildRemoveError),
}

impl std::fmt::Display for CgroupManagementGuardError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Preflight(source) => write!(formatter, "management cgroup preflight failed: {source}"),
            Self::CloneParent(source) => write!(formatter, "retaining delegated cgroup parent handle: {source}"),
            Self::Create(source) => write!(formatter, "creating management cgroup: {source}"),
            Self::Readback(source) => write!(formatter, "reading management cgroup membership: {source}"),
            Self::Relocation(source) => write!(formatter, "moving supervisor into management cgroup: {source}"),
            Self::Placement(source) => write!(formatter, "restoring supervisor to delegated parent: {source}"),
            Self::ControllersStillEnabled(controllers) => write!(formatter, "cannot restore supervisor while parent controllers remain enabled: {controllers:?}"),
            Self::ParentNotEmpty(processes) => write!(formatter, "cannot restore supervisor into non-empty parent: {processes:?}"),
            Self::AmbiguousMembership { process_id, parent, management } => write!(formatter, "cannot determine location of supervisor {process_id}; parent={parent:?}, management={management:?}"),
            Self::InvalidState(location) => write!(formatter, "management cgroup operation is invalid in supervisor state {location:?}"),
            Self::Remove(source) => write!(formatter, "removing management cgroup: {source}"),
        }
    }
}

impl std::error::Error for CgroupManagementGuardError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Preflight(source) => Some(source),
            Self::CloneParent(source) => Some(source),
            Self::Create(source) => Some(source),
            Self::Readback(source) => Some(source),
            Self::Relocation(source) => Some(source),
            Self::Placement(source) => Some(source),
            Self::Remove(source) => Some(source),
            _ => None,
        }
    }
}

fn source_contains_only_current_process(
    process_ids: &BTreeSet<u32>,
    current_process_id: u32,
) -> bool {
    process_ids.len() == 1 && process_ids.contains(&current_process_id)
}

fn read_process_members(
    cgroup_directory: &File,
) -> Result<BTreeSet<u32>, CgroupControllerReadinessError> {
    let contents = read_control_text(cgroup_directory, "cgroup.procs")?;
    parse_cgroup_process_ids(&contents)
}

#[derive(Debug)]
pub(crate) enum CgroupManagementPlacementError {
    ManagementNotEmpty { process_ids: Vec<u32> },
    ParentNotEmptyAfterMove { process_ids: Vec<u32> },
    Preflight(CgroupManagementParentPreflightError),
    Placement(CgroupProcessPlacementError),
    Readback(CgroupControllerReadinessError),
    Rollback {
        cause: Box<CgroupManagementPlacementError>,
        rollback: CgroupProcessPlacementError,
    },
}

impl std::fmt::Display for CgroupManagementPlacementError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ManagementNotEmpty { process_ids } => write!(
                formatter,
                "new management cgroup must be empty before relocation; found {process_ids:?}",
            ),
            Self::ParentNotEmptyAfterMove { process_ids } => write!(
                formatter,
                "delegated cgroup parent still contains processes after relocation: {process_ids:?}",
            ),
            Self::Preflight(source) => write!(formatter, "validating delegated cgroup parent before supervisor relocation: {source}"),
            Self::Placement(source) => write!(formatter, "moving supervisor into management cgroup: {source}"),
            Self::Readback(source) => write!(formatter, "checking cgroup membership during supervisor relocation: {source}"),
            Self::Rollback { cause, rollback } => write!(
                formatter,
                "{cause}; moving supervisor back to the original parent also failed: {rollback}",
            ),
        }
    }
}

impl std::error::Error for CgroupManagementPlacementError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Preflight(source) => Some(source),
            Self::Placement(source) => Some(source),
            Self::Readback(source) => Some(source),
            Self::Rollback { cause, .. } => Some(cause.as_ref()),
            _ => None,
        }
    }
}

/// Move one process into its configured cgroup and verify membership.
///
/// If this is an untrusted launcher, the caller must keep its exec barrier
/// closed until this function succeeds. For Bubblewrap, use --block-fd 0 with
/// stdin kept open until placement and read-back have succeeded. This helper
/// cannot itself prove that the target process is blocked.
pub(crate) fn move_process_to_cgroup(
    cgroup_directory: &File,
    process_id: u32,
) -> Result<(), CgroupProcessPlacementError> {
    if process_id == 0 {
        return Err(CgroupProcessPlacementError::InvalidProcessId);
    }

    let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes the structure on success.
    if unsafe { libc::fstatfs(cgroup_directory.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
        return Err(CgroupProcessPlacementError::Io {
            path: PathBuf::from("."),
            source: io::Error::last_os_error(),
        });
    }
    // SAFETY: fstatfs succeeded and initialized the structure.
    let filesystem = unsafe { filesystem.assume_init() };
    const CGROUP2_SUPER_MAGIC: libc::c_long = 0x6367_7270;
    if filesystem.f_type as libc::c_long != CGROUP2_SUPER_MAGIC {
        return Err(CgroupProcessPlacementError::NotCgroup2);
    }

    let path = PathBuf::from("cgroup.procs");
    let control = std::ffi::CString::new("cgroup.procs")
        .expect("static control name contains no NUL");
    let command = format!("{process_id}\n");
    // SAFETY: directory is borrowed and the fixed control name is NUL-terminated.
    // O_NOFOLLOW prevents a symlink from redirecting the membership write.
    let descriptor = unsafe {
        libc::openat(
            cgroup_directory.as_raw_fd(),
            control.as_ptr(),
            libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if descriptor < 0 {
        return Err(CgroupProcessPlacementError::Io {
            path,
            source: io::Error::last_os_error(),
        });
    }
    // SAFETY: openat returned a new descriptor, transferred exactly once.
    let file = unsafe { File::from_raw_fd(descriptor) };
    loop {
        // cgroup.procs accepts one PID command per write.
        // SAFETY: command remains alive and readable for the duration of write.
        let written = unsafe {
            libc::write(file.as_raw_fd(), command.as_ptr().cast(), command.len())
        };
        if written < 0 {
            let source = io::Error::last_os_error();
            if source.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(CgroupProcessPlacementError::Io { path, source });
        }
        if written as usize != command.len() {
            return Err(CgroupProcessPlacementError::Io {
                path,
                source: io::Error::new(
                    io::ErrorKind::WriteZero,
                    "cgroup.procs accepted only a partial PID command",
                ),
            });
        }
        break;
    }

    verify_process_in_cgroup(cgroup_directory, process_id)
}

fn verify_process_in_cgroup(
    cgroup_directory: &File,
    process_id: u32,
) -> Result<(), CgroupProcessPlacementError> {
    if process_id == 0 {
        return Err(CgroupProcessPlacementError::InvalidProcessId);
    }
    let members = read_control_text(cgroup_directory, "cgroup.procs")
        .map_err(CgroupProcessPlacementError::Readback)?;
    let process_ids = parse_cgroup_process_ids(&members)
        .map_err(CgroupProcessPlacementError::Readback)?;
    if !process_ids.contains(&process_id) {
        return Err(CgroupProcessPlacementError::NotPresent(process_id));
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) enum CgroupProcessPlacementError {
    NotCgroup2,
    InvalidProcessId,
    Io { path: PathBuf, source: io::Error },
    Readback(CgroupControllerReadinessError),
    NotPresent(u32),
}

impl std::fmt::Display for CgroupProcessPlacementError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotCgroup2 => formatter.write_str("process placement target is not cgroup v2"),
            Self::InvalidProcessId => formatter.write_str("process ID must be non-zero"),
            Self::Io { path, source } => {
                write!(formatter, "placing process via {}: {source}", path.display())
            }
            Self::Readback(source) => write!(formatter, "verifying cgroup process placement: {source}"),
            Self::NotPresent(pid) => write!(formatter, "process {pid} is absent from the target cgroup.procs"),
        }
    }
}

impl std::error::Error for CgroupProcessPlacementError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Readback(source) => Some(source),
            _ => None,
        }
    }
}

fn parse_cgroup_controller_readiness(
    cgroup_type: &str,
    process_list: &str,
    available: &str,
    enabled: &str,
) -> Result<CgroupControllerReadiness, CgroupControllerReadinessError> {
    let cgroup_type = cgroup_type.trim();
    if !matches!(cgroup_type, "domain" | "domain threaded" | "threaded") {
        return Err(CgroupControllerReadinessError::InvalidCgroupType(cgroup_type.to_owned()));
    }
    let process_count = parse_cgroup_process_ids(process_list)?.len();

    Ok(CgroupControllerReadiness {
        cgroup_type: cgroup_type.to_owned(),
        process_count,
        available_controllers: available.split_whitespace().map(str::to_owned).collect(),
        enabled_for_children: enabled.split_whitespace().map(str::to_owned).collect(),
    })
}

fn parse_cgroup_process_ids(
    process_list: &str,
) -> Result<BTreeSet<u32>, CgroupControllerReadinessError> {
    let mut process_ids = BTreeSet::new();
    for line in process_list.lines().map(str::trim).filter(|line| !line.is_empty()) {
        match line.parse::<u32>() {
            Ok(pid) if pid > 0 => {
                process_ids.insert(pid);
            }
            _ => return Err(CgroupControllerReadinessError::InvalidProcessId(line.to_owned())),
        }
    }
    Ok(process_ids)
}

fn read_control_text(
    directory: &File,
    name: &'static str,
) -> Result<String, CgroupControllerReadinessError> {
    let path = PathBuf::from(name);
    let name = std::ffi::CString::new(name).expect("static control names contain no NUL");
    // SAFETY: directory is borrowed and the fixed control name is NUL-terminated.
    // O_NOFOLLOW prevents a symlink from redirecting the control-file lookup.
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    if descriptor < 0 {
        return Err(CgroupControllerReadinessError::Io {
            path,
            source: io::Error::last_os_error(),
        });
    }
    // SAFETY: openat returned a new descriptor, transferred exactly once.
    let file = unsafe { File::from_raw_fd(descriptor) };
    let mut contents = String::new();
    file.take(MAX_CGROUP_CONTROL_BYTES + 1)
        .read_to_string(&mut contents)
        .map_err(|source| CgroupControllerReadinessError::Io {
            path: path.clone(),
            source,
        })?;
    if contents.len() as u64 > MAX_CGROUP_CONTROL_BYTES {
        return Err(CgroupControllerReadinessError::TooLarge {
            path,
            limit: MAX_CGROUP_CONTROL_BYTES,
        });
    }
    Ok(contents)
}

#[derive(Debug)]
pub(crate) enum CgroupControllerReadinessError {
    NotCgroup2,
    Io { path: PathBuf, source: io::Error },
    InvalidCgroupType(String),
    InvalidProcessId(String),
    TooLarge { path: PathBuf, limit: u64 },
}
impl std::fmt::Display for CgroupControllerReadinessError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotCgroup2 => formatter.write_str("controller parent is not on cgroup v2"),
            Self::Io { path, source } => write!(
                formatter, "reading cgroup readiness control {}: {source}", path.display()
            ),
            Self::InvalidCgroupType(value) => {
                write!(formatter, "unsupported cgroup.type value {value:?}")
            }
            Self::InvalidProcessId(value) => {
                write!(formatter, "invalid PID in cgroup.procs: {value:?}")
            }
            Self::TooLarge { path, limit } => write!(
                formatter,
                "cgroup control {} exceeds the {limit}-byte read limit",
                path.display()
            ),
        }
    }
}

impl std::error::Error for CgroupControllerReadinessError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Read-only observation of whether current credentials can open selected
/// cgroup control files for writing. This does not prove mkdirat or quota writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CgroupWriteAccess {
    subtree_control: bool,
    process_membership: bool,
}

impl CgroupWriteAccess {
    pub(crate) fn subtree_control(&self) -> bool { self.subtree_control }
    pub(crate) fn process_membership(&self) -> bool { self.process_membership }
}

/// Opening controls with O_WRONLY has no effect until bytes are written.
pub(crate) fn probe_cgroup_write_access(
    cgroup_directory: &File,
) -> Result<CgroupWriteAccess, CgroupWriteAccessProbeError> {
    Ok(CgroupWriteAccess {
        subtree_control: can_open_control_for_writing(cgroup_directory, "cgroup.subtree_control")?,
        process_membership: can_open_control_for_writing(cgroup_directory, "cgroup.procs")?,
    })
}

fn can_open_control_for_writing(
    directory: &File,
    name: &'static str,
) -> Result<bool, CgroupWriteAccessProbeError> {
    let path = PathBuf::from(name);
    let name = std::ffi::CString::new(name).expect("static control names contain no NUL");
    // SAFETY: the directory descriptor is borrowed and name is NUL-terminated.
    // O_NOFOLLOW prevents a substituted symlink from redirecting the probe.
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(), name.as_ptr(),
            libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    if descriptor < 0 {
        let source = io::Error::last_os_error();
        if source.kind() == io::ErrorKind::PermissionDenied { return Ok(false); }
        return Err(CgroupWriteAccessProbeError::Io { path, source });
    }
    // SAFETY: openat returned a new descriptor, transferred to File exactly once.
    drop(unsafe { File::from_raw_fd(descriptor) });
    Ok(true)
}

#[derive(Debug)]
pub(crate) enum CgroupWriteAccessProbeError {
    Io { path: PathBuf, source: io::Error },
}

impl std::fmt::Display for CgroupWriteAccessProbeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, source } => write!(formatter, "checking write-open access to {}: {source}", path.display()),
        }
    }
}

impl std::error::Error for CgroupWriteAccessProbeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self { Self::Io { source, .. } => Some(source) }
    }
}

/// The subset of policy limits that cgroup v2 can enforce directly with
/// the controllers required by the current resource-limit plan.
///
/// Wall time belongs to the process supervisor, output to bounded pipe
/// readers, and aggregate disk usage to a size-limited writable filesystem.
/// ResourceLimits has no CPU quota, so this plan deliberately invents none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CgroupLimitPlan {
    settings: [CgroupLimitSetting; 2],
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CgroupLimitSetting {
    file: &'static str,
    expected: u64,
}

impl CgroupLimitPlan {
    pub(crate) fn from_resource_limits(limits: crate::security::ResourceLimits) -> Self {
        Self {
            settings: [
                CgroupLimitSetting { file: "memory.max", expected: limits.max_memory_bytes },
                CgroupLimitSetting { file: "pids.max", expected: u64::from(limits.max_processes) },
            ],
        }
    }

    /// Apply exact memory/PID limits, then verify the kernel read-back.
    ///
    /// The directory must be a newly created, empty child cgroup whose parent
    /// delegation and controller availability were established by the caller.
    /// This does not activate controllers, move processes, or launch children.
    pub(crate) fn apply_and_verify(
        &self,
        cgroup_directory: &File,
    ) -> Result<(), CgroupLimitApplyError> {
        let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: fstatfs initializes the structure on success.
        if unsafe { libc::fstatfs(cgroup_directory.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
            return Err(CgroupLimitApplyError::Io {
                path: PathBuf::from("."),
                source: io::Error::last_os_error(),
            });
        }
        // SAFETY: fstatfs succeeded and initialized the structure.
        let filesystem = unsafe { filesystem.assume_init() };
        const CGROUP2_SUPER_MAGIC: libc::c_long = 0x6367_7270;
        if filesystem.f_type as libc::c_long != CGROUP2_SUPER_MAGIC {
            return Err(CgroupLimitApplyError::NotCgroup2);
        }

        for setting in &self.settings {
            write_cgroup_control(cgroup_directory, setting.file, setting.expected)?;
        }
        self.verify_readback(cgroup_directory)
            .map_err(CgroupLimitApplyError::Verification)
    }

    /// Verify values through an already-open cgroup directory handle.
    ///
    /// Control-file lookup is anchored to that handle and rejects symlinks.
    /// The caller must securely acquire and retain the directory handle.
    /// This method is read-only and never activates a limit itself.
    pub(crate) fn verify_readback(
        &self,
        cgroup_directory: &File,
    ) -> Result<(), CgroupLimitVerificationError> {
        for setting in &self.settings {
            let contents = read_cgroup_control(cgroup_directory, setting.file)?;
            let actual = contents.trim().parse::<u64>().map_err(|_| {
                CgroupLimitVerificationError::InvalidValue {
                    path: PathBuf::from(setting.file),
                    value: contents.trim().to_owned(),
                }
            })?;
            if actual != setting.expected {
                return Err(CgroupLimitVerificationError::Mismatch {
                    path: PathBuf::from(setting.file),
                    expected: setting.expected,
                    actual,
                });
            }
        }
        Ok(())
    }
}

/// Write one complete command to a fixed cgroup control file.
fn write_cgroup_control(
    directory: &File,
    name: &'static str,
    value: u64,
) -> Result<(), CgroupLimitApplyError> {
    let path = PathBuf::from(name);
    let name = std::ffi::CString::new(name).expect("static control names contain no NUL");
    let command = format!("{value}\n");
    // SAFETY: the directory descriptor is borrowed and the fixed control name
    // is NUL-terminated. O_NOFOLLOW prevents a symlink redirection.
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if descriptor < 0 {
        return Err(CgroupLimitApplyError::Io {
            path,
            source: io::Error::last_os_error(),
        });
    }
    // SAFETY: openat returned a new descriptor, transferred exactly once.
    let file = unsafe { File::from_raw_fd(descriptor) };
    loop {
        // Use one write syscall for the cgroup command. Retrying is permitted
        // only for EINTR; splitting a command across writes is not assumed safe.
        let written = unsafe {
            libc::write(
                file.as_raw_fd(),
                command.as_ptr().cast(),
                command.len(),
            )
        };
        if written < 0 {
            let source = io::Error::last_os_error();
            if source.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(CgroupLimitApplyError::Io { path, source });
        }
        if written as usize != command.len() {
            return Err(CgroupLimitApplyError::Io {
                path,
                source: io::Error::new(
                    io::ErrorKind::WriteZero,
                    "cgroup control accepted only a partial command",
                ),
            });
        }
        return Ok(());
    }
}

/// Read a fixed cgroup control relative to a retained directory descriptor.
fn read_cgroup_control(
    directory: &File,
    name: &'static str,
) -> Result<String, CgroupLimitVerificationError> {
    let path = PathBuf::from(name);
    let name = std::ffi::CString::new(name).expect("static control names contain no NUL");
    // SAFETY: the directory descriptor is borrowed for this call and the C string
    // is NUL-terminated. A successful descriptor is immediately owned by File.
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if descriptor < 0 {
        return Err(CgroupLimitVerificationError::Io {
            path,
            source: io::Error::last_os_error(),
        });
    }

    // SAFETY: openat returned a new descriptor, and ownership is transferred once.
    let file = unsafe { File::from_raw_fd(descriptor) };
    let mut contents = String::new();
    file.take(MAX_CGROUP_CONTROL_BYTES + 1)
        .read_to_string(&mut contents)
        .map_err(|source| CgroupLimitVerificationError::Io {
            path: path.clone(),
            source,
        })?;
    if contents.len() as u64 > MAX_CGROUP_CONTROL_BYTES {
        return Err(CgroupLimitVerificationError::TooLarge {
            path,
            limit: MAX_CGROUP_CONTROL_BYTES,
        });
    }
    Ok(contents)
}

#[derive(Debug)]
pub(crate) enum CgroupLimitApplyError {
    NotCgroup2,
    Io { path: PathBuf, source: io::Error },
    Verification(CgroupLimitVerificationError),
}

impl std::fmt::Display for CgroupLimitApplyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotCgroup2 => formatter.write_str("limit target is not on cgroup v2"),
            Self::Io { path, source } => {
                write!(formatter, "writing cgroup control {}: {source}", path.display())
            }
            Self::Verification(source) => write!(formatter, "verifying cgroup limits: {source}"),
        }
    }
}
impl std::error::Error for CgroupLimitApplyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Verification(source) => Some(source),
            Self::NotCgroup2 => None,
        }
    }
}

#[derive(Debug)]
pub(crate) enum CgroupLimitVerificationError {
    Io { path: PathBuf, source: io::Error },
    TooLarge { path: PathBuf, limit: u64 },
    InvalidValue { path: PathBuf, value: String },
    Mismatch { path: PathBuf, expected: u64, actual: u64 },
}
impl std::fmt::Display for CgroupLimitVerificationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, source } => write!(formatter, "reading {}: {source}", path.display()),
            Self::TooLarge { path, limit } => write!(
                formatter,
                "cgroup control {} exceeds the {limit}-byte read limit",
                path.display()
            ),
            Self::InvalidValue { path, value } => write!(
                formatter, "cgroup control {} returned non-numeric value {:?}", path.display(), value
            ),
            Self::Mismatch { path, expected, actual } => write!(
                formatter, "cgroup control {} is {actual}, expected {expected}", path.display()
            ),
        }
    }
}

impl std::error::Error for CgroupLimitVerificationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

fn read_to_string(path: &Path) -> Result<String, CgroupProbeError> {
    let file = File::open(path).map_err(|source| CgroupProbeError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut contents = String::new();
    file.take(MAX_PROC_METADATA_BYTES + 1)
        .read_to_string(&mut contents)
        .map_err(|source| CgroupProbeError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if contents.len() as u64 > MAX_PROC_METADATA_BYTES {
        return Err(CgroupProbeError::TooLarge {
            path: path.to_path_buf(),
            limit: MAX_PROC_METADATA_BYTES,
        });
    }
    Ok(contents)
}

fn read_words(path: &Path) -> Result<BTreeSet<String>, CgroupProbeError> {
    Ok(read_to_string(path)?
        .split_whitespace()
        .map(str::to_owned)
        .collect())
}

/// Accept only absolute paths whose components cannot escape their root.
fn is_normalized_absolute_path(path: &Path) -> bool {
    let mut components = path.components();
    if !matches!(components.next(), Some(Component::RootDir)) {
        return false;
    }

    components.all(|component| matches!(component, Component::Normal(_)))
}

fn find_unified_cgroup(contents: &str) -> Option<PathBuf> {
    contents.lines().find_map(|line| {
        let mut fields = line.splitn(3, ':');
        match (fields.next(), fields.next(), fields.next()) {
            (Some("0"), Some(""), Some(path)) if path.starts_with('/') => {
                Some(PathBuf::from(path))
            }
            _ => None,
        }
    })
}

#[derive(Debug)]
struct MountInfoEntry {
    mount_point: PathBuf,
    mount_options: String,
}

fn parse_mountinfo_entries(contents: &str) -> Result<Vec<MountInfoEntry>, CgroupProbeError> {
    if contents.is_empty() {
        return Err(CgroupProbeError::InvalidMountInfo);
    }

    let mut entries = Vec::new();
    for line in contents.lines() {
        let (before_separator, _) = line
            .split_once(" - ")
            .ok_or(CgroupProbeError::InvalidMountInfo)?;
        let fields: Vec<_> = before_separator.split_whitespace().collect();
        if fields.len() < 6 {
            return Err(CgroupProbeError::InvalidMountInfo);
        }

        let mount_point = PathBuf::from(unescape_mount_field(fields[4]));
        if !is_normalized_absolute_path(&mount_point) || fields[5].is_empty() {
            return Err(CgroupProbeError::InvalidMountInfo);
        }
        entries.push(MountInfoEntry {
            mount_point,
            mount_options: fields[5].to_owned(),
        });
    }

    if entries.is_empty() {
        return Err(CgroupProbeError::InvalidMountInfo);
    }
    Ok(entries)
}

fn find_nested_mount_points(
    contents: &str,
    source: &Path,
) -> Result<Vec<PathBuf>, CgroupProbeError> {
    if !is_normalized_absolute_path(source) {
        return Err(CgroupProbeError::InvalidMountInfo);
    }

    Ok(parse_mountinfo_entries(contents)?
        .into_iter()
        .map(|entry| entry.mount_point)
        .filter(|mount_point| mount_point != source && mount_point.starts_with(source))
        .collect())
}

fn path_for_directory_handle(directory: &File) -> Result<PathBuf, CgroupProbeError> {
    let proc_path = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
    let resolved = fs::read_link(&proc_path).map_err(|source| CgroupProbeError::Io {
        path: proc_path.clone(),
        source,
    })?;
    if !is_normalized_absolute_path(&resolved) {
        return Err(CgroupProbeError::InvalidMountInfo);
    }
    let path_metadata = fs::metadata(&resolved).map_err(|source| CgroupProbeError::Io {
        path: resolved.clone(),
        source,
    })?;
    let handle_metadata = directory
        .metadata()
        .map_err(|source| CgroupProbeError::Io {
            path: proc_path,
            source,
        })?;
    if path_metadata.dev() != handle_metadata.dev()
        || path_metadata.ino() != handle_metadata.ino()
    {
        return Err(CgroupProbeError::InvalidMountInfo);
    }
    Ok(resolved)
}

fn mount_options_match_access(options: &str, access: MountAccess) -> bool {
    let is_read_only = options.split(',').any(|option| option == "ro");
    let is_read_write = options.split(',').any(|option| option == "rw");
    match access {
        MountAccess::ReadOnly => is_read_only && !is_read_write,
        MountAccess::ReadWrite => is_read_write && !is_read_only,
    }
}

fn open_trusted_bubblewrap(executable: &Path) -> Result<File, CgroupBlockedLaunchError> {
    if !executable.is_absolute() {
        return Err(CgroupBlockedLaunchError::ExecutableMustBeAbsolute);
    }
    let canonical = fs::canonicalize(executable).map_err(|source| {
        CgroupBlockedLaunchError::ExecutableOpen {
            path: executable.to_path_buf(),
            source,
        }
    })?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&canonical)
        .map_err(|source| CgroupBlockedLaunchError::ExecutableOpen {
            path: canonical.clone(),
            source,
        })?;
    let descriptor = file.as_raw_fd();
    if descriptor <= libc::STDERR_FILENO {
        return Err(CgroupBlockedLaunchError::ExecutableDescriptorReserved(
            descriptor,
        ));
    }
    set_descriptor_close_on_exec(descriptor)?;

    let metadata = file.metadata().map_err(|source| {
        CgroupBlockedLaunchError::ExecutableOpen {
            path: canonical.clone(),
            source,
        }
    })?;
    let mode = metadata.mode();
    if !metadata.file_type().is_file()
        || metadata.uid() != 0
        || mode & 0o022 != 0
        || mode & 0o111 == 0
    {
        return Err(CgroupBlockedLaunchError::ExecutableNotTrusted(canonical));
    }

    Ok(file)
}

fn probe_bubblewrap_version(
    executable: &File,
) -> Result<BubblewrapVersion, CgroupBlockedLaunchError> {
    let executable_path =
        PathBuf::from(format!("/proc/self/fd/{}", executable.as_raw_fd()));
    let mut child = Command::new(executable_path)
        .arg("--version")
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(CgroupBlockedLaunchError::VersionProbe)?;
    let mut stdout = child.stdout.take().ok_or_else(|| {
        let _ = child.kill();
        let _ = child.wait();
        CgroupBlockedLaunchError::VersionProbe(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "Bubblewrap version probe did not create stdout",
        ))
    })?;
    if let Err(source) = set_pipe_nonblocking(stdout.as_raw_fd()) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(CgroupBlockedLaunchError::VersionProbe(source));
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut output = Vec::new();
    let mut buffer = [0_u8; 128];
    loop {
        match stdout.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                output.extend_from_slice(&buffer[..read]);
                if output.len() > MAX_BUBBLEWRAP_VERSION_BYTES {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(CgroupBlockedLaunchError::VersionOutputTooLarge);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(CgroupBlockedLaunchError::VersionTimeout);
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(source) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(CgroupBlockedLaunchError::VersionProbe(source));
            }
        }
    }

    let status = child
        .wait()
        .map_err(CgroupBlockedLaunchError::VersionProbe)?;
    if !status.success() {
        return Err(CgroupBlockedLaunchError::VersionCommandFailed(
            status.code(),
        ));
    }
    let output = String::from_utf8(output)
        .map_err(|_| CgroupBlockedLaunchError::InvalidBubblewrapVersionOutput)?;
    let version = BubblewrapVersion::parse(&output)
        .map_err(CgroupBlockedLaunchError::BubblewrapVersion)?;
    version
        .require_fd_mount_support()
        .map_err(CgroupBlockedLaunchError::BubblewrapVersion)?;
    Ok(version)
}

fn set_descriptor_close_on_exec(descriptor: RawFd) -> Result<(), CgroupBlockedLaunchError> {
    if descriptor <= libc::STDERR_FILENO {
        return Err(CgroupBlockedLaunchError::InheritedDescriptorReserved(
            descriptor,
        ));
    }
    // SAFETY: descriptor is borrowed from a live UnixStream.
    let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFD) };
    if flags < 0 {
        return Err(CgroupBlockedLaunchError::InvalidInheritedDescriptor {
            descriptor,
            source: io::Error::last_os_error(),
        });
    }
    if flags & libc::FD_CLOEXEC == 0
        // SAFETY: descriptor remains owned by the caller.
        && unsafe { libc::fcntl(descriptor, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0
    {
        return Err(CgroupBlockedLaunchError::InvalidInheritedDescriptor {
            descriptor,
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

fn read_bubblewrap_child_pid(
    info_reader: &mut std::os::unix::net::UnixStream,
    monitor_pid: u32,
) -> Result<u32, CgroupBlockedLaunchError> {
    info_reader
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(CgroupBlockedLaunchError::BootstrapPipe)?;

    let mut info = Vec::new();
    (&mut *info_reader)
        .take((MAX_BUBBLEWRAP_INFO_BYTES + 1) as u64)
        .read_to_end(&mut info)
        .map_err(CgroupBlockedLaunchError::BootstrapInfo)?;
    if info.len() > MAX_BUBBLEWRAP_INFO_BYTES {
        return Err(CgroupBlockedLaunchError::BubblewrapInfoTooLarge);
    }

    let value: serde_json::Value = serde_json::from_slice(&info)
        .map_err(|_| CgroupBlockedLaunchError::InvalidBubblewrapInfo)?;
    let child_pid = value
        .get("child-pid")
        .and_then(serde_json::Value::as_u64)
        .and_then(|pid| u32::try_from(pid).ok())
        .filter(|pid| *pid != 0 && *pid != monitor_pid)
        .ok_or(CgroupBlockedLaunchError::InvalidBubblewrapInfo)?;
    Ok(child_pid)
}

fn parse_proc_syscall_number(value: &str) -> Option<u64> {
    let value = value.strip_prefix("0x").unwrap_or(value);
    value
        .parse::<u64>()
        .ok()
        .or_else(|| u64::from_str_radix(value, 16).ok())
}

fn is_blocked_on_bubblewrap_barrier(contents: &str) -> bool {
    let mut fields = contents.split_whitespace();
    let Some(syscall) = fields.next().and_then(parse_proc_syscall_number) else {
        return false;
    };
    let Some(descriptor) = fields.next().and_then(parse_proc_syscall_number) else {
        return false;
    };
    syscall == libc::SYS_read as u64 && descriptor == 0
}

fn wait_for_bubblewrap_barrier(child_pid: u32) -> Result<(), CgroupBlockedLaunchError> {
    const BARRIER_TIMEOUT: Duration = Duration::from_secs(15);
    let path = PathBuf::from(format!("/proc/{child_pid}/syscall"));
    let deadline = std::time::Instant::now() + BARRIER_TIMEOUT;

    loop {
        let contents =
            read_to_string(&path).map_err(CgroupBlockedLaunchError::BarrierProbe)?;
        if is_blocked_on_bubblewrap_barrier(&contents) {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(CgroupBlockedLaunchError::BarrierTimeout);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn verify_mountinfo_layout(
    entries: &[MountInfoEntry],
    mount_plan: &MountPlan,
) -> Result<(), CgroupBlockedLaunchError> {
    for mount in mount_plan.mounts() {
        let destination = mount.destination();
        let target_entries = entries
            .iter()
            .filter(|entry| &entry.mount_point == destination)
            .collect::<Vec<_>>();
        if target_entries.is_empty() {
            return Err(CgroupBlockedLaunchError::MountDestinationMissing(
                destination.to_path_buf(),
            ));
        }
        if target_entries.len() != 1 {
            return Err(CgroupBlockedLaunchError::MountDestinationAmbiguous(
                destination.to_path_buf(),
            ));
        }
        let target_entry = target_entries[0];

        let nested = entries
            .iter()
            .map(|entry| &entry.mount_point)
            .filter(|point| *point != destination && point.starts_with(destination))
            .cloned()
            .collect::<Vec<_>>();
        if !nested.is_empty() {
            return Err(CgroupBlockedLaunchError::NestedSandboxMounts {
                destination: destination.to_path_buf(),
                mount_points: nested,
            });
        }

        if !mount_options_match_access(&target_entry.mount_options, mount.access()) {
            return Err(CgroupBlockedLaunchError::MountAccessMismatch {
                destination: destination.to_path_buf(),
                expected: mount.access(),
                actual: target_entry.mount_options.clone(),
            });
        }
    }

    Ok(())
}

fn open_child_mount_target(
    child_pid: u32,
    destination: &Path,
) -> Result<File, CgroupBlockedLaunchError> {
    let relative_destination = destination
        .strip_prefix("/")
        .map_err(|_| CgroupBlockedLaunchError::MountDestinationMissing(
            destination.to_path_buf(),
        ))?;
    let root_path = PathBuf::from(format!("/proc/{child_pid}/root"));
    let mut current = File::open(&root_path).map_err(|source| {
        CgroupBlockedLaunchError::MountTargetUnavailable {
            destination: destination.to_path_buf(),
            source,
        }
    })?;
    for component in relative_destination.components() {
        let std::path::Component::Normal(name) = component else {
            return Err(CgroupBlockedLaunchError::MountDestinationMissing(
                destination.to_path_buf(),
            ));
        };
        current = Workspace::open_unix_child(&current, name, true).map_err(|source| {
            CgroupBlockedLaunchError::MountTargetUnavailable {
                destination: destination.to_path_buf(),
                source,
            }
        })?;
    }
    Ok(current)
}

fn verify_child_mount_plan(
    child_pid: u32,
    mount_plan: &MountPlan,
) -> Result<(), CgroupBlockedLaunchError> {
    if mount_plan.mounts().is_empty() {
        return Ok(());
    }

    let mountinfo_path = PathBuf::from(format!("/proc/{child_pid}/mountinfo"));
    let mountinfo = read_to_string(&mountinfo_path)
        .map_err(CgroupBlockedLaunchError::MountInfoProbe)?;
    let entries =
        parse_mountinfo_entries(&mountinfo).map_err(CgroupBlockedLaunchError::MountInfoProbe)?;
    verify_mountinfo_layout(&entries, mount_plan)?;

    for mount in mount_plan.mounts() {
        let destination = mount.destination();
        let target_handle = open_child_mount_target(child_pid, destination)?;
        let target_metadata = target_handle
            .metadata()
            .map_err(|source| CgroupBlockedLaunchError::MountTargetUnavailable {
                destination: destination.to_path_buf(),
                source,
            })?;
        let source_metadata = mount
            .source_handle()
            .metadata()
            .map_err(|source| CgroupBlockedLaunchError::MountTargetUnavailable {
                destination: destination.to_path_buf(),
                source,
            })?;
        if !target_metadata.is_dir()
            || target_metadata.dev() != source_metadata.dev()
            || target_metadata.ino() != source_metadata.ino()
        {
            return Err(CgroupBlockedLaunchError::MountIdentityMismatch {
                source: mount.source().to_path_buf(),
                destination: destination.to_path_buf(),
            });
        }
    }

    Ok(())
}

fn ensure_mount_sources_have_no_submounts(
    mount_plan: &MountPlan,
) -> Result<(), CgroupBlockedLaunchError> {
    let mountinfo = read_to_string(Path::new("/proc/self/mountinfo"))
        .map_err(CgroupBlockedLaunchError::MountInfoProbe)?;
    for mount in mount_plan.mounts() {
        let pinned_path = path_for_directory_handle(mount.source_handle())
            .map_err(CgroupBlockedLaunchError::MountInfoProbe)?;
        let nested = find_nested_mount_points(&mountinfo, &pinned_path)
            .map_err(CgroupBlockedLaunchError::MountInfoProbe)?;
        if !nested.is_empty() {
            return Err(CgroupBlockedLaunchError::NestedSourceMounts {
                source: pinned_path,
                mount_points: nested,
            });
        }
    }
    Ok(())
}

fn find_cgroup2_mount(contents: &str) -> Result<Option<(PathBuf, PathBuf)>, CgroupProbeError> {
    for line in contents.lines() {
        let Some((before_separator, after_separator)) = line.split_once(" - ") else {
            continue;
        };
        let left: Vec<_> = before_separator.split_whitespace().collect();
        let right: Vec<_> = after_separator.split_whitespace().collect();
        if right.first() != Some(&"cgroup2") {
            continue;
        }
        if left.len() < 5 || right.len() < 3 {
            return Err(CgroupProbeError::InvalidMountInfo);
        }
        return Ok(Some((
            PathBuf::from(unescape_mount_field(left[3])),
            PathBuf::from(unescape_mount_field(left[4])),
        )));
    }
    Ok(None)
}

/// Decode the four octal escapes defined for path fields in procfs mountinfo.
fn unescape_mount_field(value: &str) -> String {
    value
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn pinned_directory_proc_path_tracks_renames_not_replacement_paths() {
        let parent = tempdir().unwrap();
        let source = parent.path().join("source");
        let renamed = parent.path().join("pinned-source");
        fs::create_dir(&source).unwrap();
        let handle = Workspace::open_unix_directory_absolute(&source).unwrap();

        fs::rename(&source, &renamed).unwrap();
        fs::create_dir(&source).unwrap();

        assert_eq!(path_for_directory_handle(&handle).unwrap(), renamed);
    }

    #[test]
    fn mountinfo_layout_verifier_rejects_missing_nested_and_wrong_access_mounts() {
        let source = tempfile::tempdir().unwrap();
        let mut plan = MountPlan::default();
        plan.add(
            source.path(),
            Path::new("/workspace"),
            MountAccess::ReadOnly,
        )
        .unwrap();

        let valid = parse_mountinfo_entries(concat!(
            "20 1 0:1 / / rw - ext4 /dev/root rw\n",
            "21 20 0:2 / /workspace ro,relatime - ext4 /dev/workspace rw\n",
        ))
        .unwrap();
        assert!(verify_mountinfo_layout(&valid, &plan).is_ok());

        let missing = parse_mountinfo_entries(
            "20 1 0:1 / / rw - ext4 /dev/root rw\n",
        )
        .unwrap();
        assert!(matches!(
            verify_mountinfo_layout(&missing, &plan),
            Err(CgroupBlockedLaunchError::MountDestinationMissing(_))
        ));

        let nested = parse_mountinfo_entries(concat!(
            "20 1 0:1 / / rw - ext4 /dev/root rw\n",
            "21 20 0:2 / /workspace ro,relatime - ext4 /dev/workspace rw\n",
            "22 21 0:3 / /workspace/cache rw - tmpfs tmpfs rw\n",
        ))
        .unwrap();
        assert!(matches!(
            verify_mountinfo_layout(&nested, &plan),
            Err(CgroupBlockedLaunchError::NestedSandboxMounts { .. })
        ));

        let wrong_access = parse_mountinfo_entries(concat!(
            "20 1 0:1 / / rw - ext4 /dev/root rw\n",
            "21 20 0:2 / /workspace rw,relatime - ext4 /dev/workspace rw\n",
        ))
        .unwrap();
        assert!(matches!(
            verify_mountinfo_layout(&wrong_access, &plan),
            Err(CgroupBlockedLaunchError::MountAccessMismatch { .. })
        ));
    }

    #[test]
    fn cgroup_placement_pre_exec_runs_before_the_executable() {
        let directory = tempdir().unwrap();
        let control_path = directory.path().join("cgroup.procs");
        fs::write(&control_path, "").unwrap();
        let cgroup = File::open(directory.path()).unwrap();

        let mut command = Command::new("/bin/sh");
        command.arg("-c").arg("exit 0");
        let writer = configure_child_cgroup_placement(&mut command, &cgroup).unwrap();
        let mut child = command.spawn().unwrap();
        let child_pid = child.id();
        drop(writer);
        assert!(child.wait().unwrap().success());

        assert_eq!(
            fs::read_to_string(control_path).unwrap(),
            format!("{child_pid}\n")
        );
    }

    #[test]
    fn pre_exec_cgroup_writer_emits_the_current_process_id() {
        use std::{io::Read, os::fd::AsRawFd};

        let (mut reader, writer) = std::os::unix::net::UnixStream::pair().unwrap();
        write_current_pid_to_cgroup_procs(writer.as_raw_fd()).unwrap();
        drop(writer);

        let mut contents = String::new();
        reader.read_to_string(&mut contents).unwrap();
        // SAFETY: getpid has no preconditions.
        let current_pid = unsafe { libc::getpid() };
        assert_eq!(contents, format!("{current_pid}\n"));
    }

    #[test]
    fn bubblewrap_info_pipe_yields_the_distinct_sandbox_child_pid() {
        let (mut reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
        writer
            .write_all(br#"{"child-pid": 4242, "userns": 1}"#)
            .unwrap();
        drop(writer);

        assert_eq!(read_bubblewrap_child_pid(&mut reader, 4241).unwrap(), 4242);
    }

    #[test]
    fn bubblewrap_info_pipe_rejects_invalid_or_monitor_pid_values() {
        let (mut reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
        writer.write_all(br#"{"child-pid": 4241}"#).unwrap();
        drop(writer);
        assert!(matches!(
            read_bubblewrap_child_pid(&mut reader, 4241),
            Err(CgroupBlockedLaunchError::InvalidBubblewrapInfo)
        ));

        let (mut reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
        writer.write_all(b"not-json").unwrap();
        drop(writer);
        assert!(matches!(
            read_bubblewrap_child_pid(&mut reader, 4241),
            Err(CgroupBlockedLaunchError::InvalidBubblewrapInfo)
        ));
    }

    #[test]
    fn additional_bootstrap_descriptors_are_inherited_only_by_the_child() {
        use std::os::fd::AsRawFd;

        let (reader, writer) = std::os::unix::net::UnixStream::pair().unwrap();
        let descriptor = reader.as_raw_fd();
        set_descriptor_close_on_exec(descriptor).unwrap();
        set_descriptor_close_on_exec(writer.as_raw_fd()).unwrap();
        drop(writer);

        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("test -e /proc/self/fd/$1")
            .arg("sh")
            .arg(descriptor.to_string());
        configure_inherited_descriptors(&mut command, &[], &[descriptor]).unwrap();
        assert!(command.status().unwrap().success());

        // SAFETY: reader still owns the descriptor.
        let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFD) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
    }

    #[test]
    fn barrier_probe_recognizes_only_read_from_fd_zero() {
        let read_syscall = libc::SYS_read as u64;
        assert!(is_blocked_on_bubblewrap_barrier(&format!(
            "{read_syscall} 0x0 0x1 0x2"
        )));
        assert!(is_blocked_on_bubblewrap_barrier(&format!(
            "0x{read_syscall:x} 0 0x1 0x2"
        )));
        assert!(!is_blocked_on_bubblewrap_barrier(&format!(
            "{read_syscall} 0x3 0x1 0x2"
        )));
        assert!(!is_blocked_on_bubblewrap_barrier("running"));
    }

    #[test]
    fn mountinfo_access_options_must_match_the_mount_plan() {
        assert!(mount_options_match_access("ro,relatime", MountAccess::ReadOnly));
        assert!(!mount_options_match_access("rw,relatime", MountAccess::ReadOnly));
        assert!(mount_options_match_access("rw,nosuid", MountAccess::ReadWrite));
        assert!(!mount_options_match_access("ro,nosuid", MountAccess::ReadWrite));
        assert!(!mount_options_match_access("ro,rw", MountAccess::ReadOnly));
    }

    #[test]
    fn mountinfo_parser_finds_nested_mounts_and_decodes_escaped_paths() {
        let mountinfo = concat!(
            "20 1 0:1 / / rw - ext4 /dev/root rw\n",
            "21 20 0:2 / /workspace rw - ext4 /dev/workspace rw\n",
            "22 21 0:3 / /workspace/cache\\040data rw - tmpfs tmpfs rw\n",
            "23 20 0:4 / /workspace-old rw - ext4 /dev/other rw\n",
        );

        assert_eq!(
            find_nested_mount_points(mountinfo, Path::new("/workspace")).unwrap(),
            vec![PathBuf::from("/workspace/cache data")]
        );
    }

    #[test]
    fn mountinfo_parser_ignores_source_and_ancestor_mounts() {
        let mountinfo = concat!(
            "20 1 0:1 / / rw - ext4 /dev/root rw\n",
            "21 20 0:2 / /workspace rw - ext4 /dev/workspace rw\n",
        );

        assert!(find_nested_mount_points(mountinfo, Path::new("/workspace"))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn mountinfo_parser_rejects_empty_or_malformed_input() {
        assert_eq!(
            find_nested_mount_points("", Path::new("/workspace")),
            Err(CgroupProbeError::InvalidMountInfo)
        );
        assert_eq!(
            find_nested_mount_points("not mountinfo", Path::new("/workspace")),
            Err(CgroupProbeError::InvalidMountInfo)
        );
    }

    #[test]
    fn bubblewrap_fd_mounts_require_version_0_12_or_newer() {
        let minimum = BubblewrapVersion::parse("bubblewrap 0.12.0").unwrap();
        assert_eq!(minimum.require_fd_mount_support(), Ok(()));

        let newer = BubblewrapVersion::parse("bubblewrap v0.13.1").unwrap();
        assert_eq!(newer.require_fd_mount_support(), Ok(()));

        let older = BubblewrapVersion::parse("bubblewrap 0.11.99").unwrap();
        assert_eq!(
            older.require_fd_mount_support(),
            Err(BubblewrapVersionError::UnsupportedVersion {
                found: older,
                minimum: BubblewrapVersion::MINIMUM_FD_MOUNT_VERSION,
            })
        );
    }

    #[test]
    fn bubblewrap_version_parser_rejects_missing_malformed_and_prerelease_versions() {
        assert_eq!(
            BubblewrapVersion::parse("Bubblewrap version unavailable"),
            Err(BubblewrapVersionError::MissingVersion)
        );
        assert_eq!(
            BubblewrapVersion::parse("bubblewrap 0.12"),
            Err(BubblewrapVersionError::InvalidVersion)
        );
        assert_eq!(
            BubblewrapVersion::parse("bubblewrap 0.12.0-rc1"),
            Err(BubblewrapVersionError::InvalidVersion)
        );
        assert_eq!(
            BubblewrapVersion::parse("bubblewrap 0.12.0+package.2")
                .unwrap()
                .require_fd_mount_support(),
            Ok(())
        );
    }

    fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let temp = tempdir().unwrap();
        let proc_root = temp.path().join("proc");
        let cgroup_mount = temp.path().join("cgroup");
        fs::create_dir_all(proc_root.join("self")).unwrap();
        fs::create_dir_all(&cgroup_mount).unwrap();
        fs::write(
            proc_root.join("self/mountinfo"),
            format!(
                "29 23 0:26 / {} rw,nosuid - cgroup2 cgroup rw\n",
                cgroup_mount.display()
            ),
        )
        .unwrap();
        fs::write(proc_root.join("self/cgroup"), "0::/\n").unwrap();
        fs::write(cgroup_mount.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        fs::write(cgroup_mount.join("cgroup.subtree_control"), "cpu memory pids\n")
            .unwrap();
        (temp, proc_root, cgroup_mount)
    }

    #[test]
    fn probe_rejects_oversized_proc_metadata() {
        let (_temp, proc_root, _mount) = fixture();
        fs::write(
            proc_root.join("self/mountinfo"),
            vec![b' '; (MAX_PROC_METADATA_BYTES + 1) as usize],
        )
        .unwrap();

        assert!(matches!(
            probe_cgroup_v2(&proc_root),
            Err(CgroupProbeError::TooLarge {
                limit: MAX_PROC_METADATA_BYTES,
                ..
            })
        ));
    }

    #[test]
    fn discovers_unified_mount_and_controller_state_without_mutation() {
        let (_temp, proc_root, mount) = fixture();
        let before = fs::read_dir(&mount).unwrap().count();
        let probe = probe_cgroup_v2(&proc_root).unwrap();

        assert_eq!(probe.mount_point(), mount);
        assert_eq!(probe.current_cgroup(), mount);
        assert!(probe.required_controllers_enabled_for_children());
        assert_eq!(fs::read_dir(&mount).unwrap().count(), before);
    }

    #[test]
    fn maps_process_subgroup_relative_to_mount_root() {
        let (_temp, proc_root, mount) = fixture();
        fs::create_dir_all(mount.join("user.slice/session-1")).unwrap();
        fs::write(proc_root.join("self/cgroup"), "0::/user.slice/session-1\n").unwrap();

        let probe = probe_cgroup_v2(&proc_root).unwrap();
        assert_eq!(
            probe.current_cgroup(),
            mount.join("user.slice/session-1")
        );
    }

    #[test]
    fn requires_only_controllers_used_by_the_resource_limit_plan() {
        let (_temp, proc_root, mount) = fixture();
        fs::write(mount.join("cgroup.controllers"), "memory pids cpu\n").unwrap();
        fs::write(mount.join("cgroup.subtree_control"), "memory pids\n").unwrap();

        let probe = probe_cgroup_v2(&proc_root).unwrap();
        assert!(probe.required_controllers_enabled_for_children());
        assert!(!probe.enabled_for_children().contains("cpu"));
    }

    #[test]
    fn distinguishes_available_from_enabled_controllers() {
        let (_temp, proc_root, mount) = fixture();
        fs::write(mount.join("cgroup.subtree_control"), "cpu pids\n").unwrap();

        let probe = probe_cgroup_v2(&proc_root).unwrap();
        assert!(probe.available_controllers().contains("memory"));
        assert!(!probe.required_controllers_enabled_for_children());
    }

    #[test]
    fn rejects_parent_components_in_the_process_cgroup_path() {
        let (_temp, proc_root, _mount) = fixture();
        fs::write(proc_root.join("self/cgroup"), "0::/../outside\n").unwrap();

        assert!(matches!(
            probe_cgroup_v2(&proc_root),
            Err(CgroupProbeError::InvalidCgroupPath)
        ));
    }

    #[test]
    fn rejects_parent_components_in_the_cgroup_mount_point() {
        let (_temp, proc_root, _mount) = fixture();
        fs::write(
            proc_root.join("self/mountinfo"),
            "29 23 0:26 / /sys/fs/cgroup/../escape rw - cgroup2 cgroup rw\n",
        )
        .unwrap();

        assert!(matches!(
            probe_cgroup_v2(&proc_root),
            Err(CgroupProbeError::InvalidMountInfo)
        ));
    }

    #[test]
    fn rejects_a_process_path_outside_the_mounted_cgroup_root() {
        let (_temp, proc_root, _mount) = fixture();
        fs::write(proc_root.join("self/cgroup"), "0::/outside\n").unwrap();
        // The fixture mount root is '/', so this is still within the mount.
        // Replace it with a narrower mount root to exercise the rejection.
        let mount = fs::read_to_string(proc_root.join("self/mountinfo")).unwrap();
        let mount_point = mount.split_whitespace().nth(4).unwrap();
        fs::write(
            proc_root.join("self/mountinfo"),
            format!("29 23 0:26 /inside {mount_point} rw - cgroup2 cgroup rw\n"),
        )
        .unwrap();

        assert!(matches!(
            probe_cgroup_v2(&proc_root),
            Err(CgroupProbeError::CgroupPathOutsideMount)
        ));
    }

    #[test]
    fn decodes_mountinfo_escaped_spaces() {
        assert_eq!(
            unescape_mount_field("/sys/fs/cgroup/my\\040group"),
            "/sys/fs/cgroup/my group"
        );
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn refuses_non_cgroup_filesystems_and_symlink_components() {
        use std::os::unix::fs::symlink;
        let root = tempdir().unwrap();
        let mount = root.path().join("sys/fs/cgroup");
        let child = mount.join("user.slice/session-1");
        fs::create_dir_all(&child).unwrap();
        let root_handle = File::open(root.path()).unwrap();
        assert!(matches!(
            open_cgroup_directory(&root_handle, &mount, &child),
            Err(CgroupDirectoryOpenError::NotCgroup2)
        ));

        let outside = tempdir().unwrap();
        let link = root.path().join("redirect");
        symlink(outside.path(), &link).unwrap();
        let escaped_mount = link.join("cgroup");
        let escaped_cgroup = escaped_mount.join("child");
        assert!(matches!(
            open_cgroup_directory(&root_handle, &escaped_mount, &escaped_cgroup),
            Err(CgroupDirectoryOpenError::Io(_))
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn refuses_cgroup_directory_outside_mount_before_opening() {
        let root = tempdir().unwrap();
        let root_handle = File::open(root.path()).unwrap();
        assert!(matches!(
            open_cgroup_directory(
                &root_handle,
                Path::new("/sys/fs/cgroup"),
                Path::new("/sys/fs/other"),
            ),
            Err(CgroupDirectoryOpenError::OutsideMount)
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cgroup_child_name_accepts_only_one_safe_component() {
        for invalid in ["", ".", "..", "nested/name", "/absolute", "name\0", "white space"] {
            assert!(CgroupChildName::new(invalid).is_err(), "{invalid:?}");
        }
        assert!(CgroupChildName::new("primo-123_child.v1").is_ok());
        assert!(CgroupChildName::new(&"a".repeat(256)).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_child_creation_rollback_removes_empty_child() {
        let parent = tempdir().unwrap();
        let parent_handle = File::open(parent.path()).unwrap();
        let child_path = parent.path().join("sandbox-test");
        fs::create_dir(&child_path).unwrap();
        let name = CgroupChildName::new("sandbox-test").unwrap();

        let error = rollback_created_cgroup_child(
            &parent_handle,
            &name,
            io::Error::new(io::ErrorKind::InvalidData, "simulated validation failure"),
        );

        assert!(matches!(error, CgroupChildCreateError::Io(_)));
        assert!(!child_path.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_child_creation_rollback_reports_non_empty_child() {
        let parent = tempdir().unwrap();
        let parent_handle = File::open(parent.path()).unwrap();
        let child_path = parent.path().join("sandbox-test");
        fs::create_dir(&child_path).unwrap();
        fs::write(child_path.join("unexpected"), "keep").unwrap();
        let name = CgroupChildName::new("sandbox-test").unwrap();

        let error = rollback_created_cgroup_child(
            &parent_handle,
            &name,
            io::Error::new(io::ErrorKind::InvalidData, "simulated validation failure"),
        );

        let CgroupChildCreateError::Io(error) = error else {
            panic!("rollback must preserve the primary I/O error");
        };
        let message = error.to_string();
        assert!(message.contains("simulated validation failure"));
        assert!(message.contains("rollback"));
        assert!(child_path.join("unexpected").is_file());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn child_creation_refuses_non_cgroup_parent_before_mutation() {
        let parent = tempdir().unwrap();
        let parent_handle = File::open(parent.path()).unwrap();
        let name = CgroupChildName::new("sandbox-test").unwrap();

        assert!(matches!(
            create_cgroup_child(&parent_handle, &name),
            Err(CgroupChildCreateError::NotCgroup2)
        ));
        assert!(!parent.path().join("sandbox-test").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn child_removal_refuses_non_cgroup_parent_without_mutation() {
        let parent = tempdir().unwrap();
        let child_path = parent.path().join("sandbox-test");
        fs::create_dir(&child_path).unwrap();
        let parent_handle = File::open(parent.path()).unwrap();
        let name = CgroupChildName::new("sandbox-test").unwrap();

        assert!(matches!(
            remove_empty_cgroup_child(&parent_handle, &name),
            Err(CgroupChildRemoveError::NotCgroup2)
        ));
        assert!(child_path.is_dir());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn child_creation_does_not_replace_an_existing_entry() {
        let parent = tempdir().unwrap();
        let parent_handle = File::open(parent.path()).unwrap();
        let name = CgroupChildName::new("existing").unwrap();
        fs::create_dir(parent.path().join("existing")).unwrap();

        assert!(matches!(
            create_cgroup_child(&parent_handle, &name),
            Err(CgroupChildCreateError::Io(_))
        ));
        assert!(parent.path().join("existing").is_dir());
    }

    #[test]
    fn write_access_probe_checks_open_permission_without_mutating_controls() {
        let directory = tempdir().unwrap();
        let subtree = directory.path().join("cgroup.subtree_control");
        let processes = directory.path().join("cgroup.procs");
        fs::write(&subtree, "+memory\n").unwrap();
        fs::write(&processes, "").unwrap();
        let before_subtree = fs::read(&subtree).unwrap();
        let before_processes = fs::read(&processes).unwrap();

        let access = probe_cgroup_write_access(&File::open(directory.path()).unwrap()).unwrap();
        assert!(access.subtree_control());
        assert!(access.process_membership());
        assert_eq!(fs::read(&subtree).unwrap(), before_subtree);
        assert_eq!(fs::read(&processes).unwrap(), before_processes);
    }

    #[test]
    fn applying_limits_refuses_non_cgroup_filesystem_before_writing() {
        let limits = crate::security::ResourceLimits {
            max_memory_bytes: 4096,
            max_processes: 9,
            ..crate::security::ResourceLimits::default()
        };
        let plan = CgroupLimitPlan::from_resource_limits(limits);
        let directory = tempdir().unwrap();
        fs::write(directory.path().join("memory.max"), "keep").unwrap();
        fs::write(directory.path().join("pids.max"), "safe").unwrap();

        assert!(matches!(
            plan.apply_and_verify(&File::open(directory.path()).unwrap()),
            Err(CgroupLimitApplyError::NotCgroup2)
        ));
        assert_eq!(fs::read(directory.path().join("memory.max")).unwrap(), b"keep");
        assert_eq!(fs::read(directory.path().join("pids.max")).unwrap(), b"safe");
    }

    #[test]
    fn cgroup_limit_plan_uses_policy_memory_and_process_limits() {
        let limits = crate::security::ResourceLimits {
            wall_time_seconds: 31,
            max_output_bytes: 4096,
            max_processes: 7,
            max_memory_bytes: 123_456,
            max_disk_bytes: 987_654,
        };
        let plan = CgroupLimitPlan::from_resource_limits(limits);
        let directory = tempdir().unwrap();
        fs::write(directory.path().join("memory.max"), "123456\n").unwrap();
        fs::write(directory.path().join("pids.max"), "7\n").unwrap();
        plan.verify_readback(&File::open(directory.path()).unwrap()).unwrap();
    }

    #[test]
    fn cgroup_limit_readback_is_bounded() {
        let plan = CgroupLimitPlan::from_resource_limits(
            crate::security::ResourceLimits::default(),
        );
        let directory = tempdir().unwrap();
        fs::write(
            directory.path().join("memory.max"),
            vec![b'1'; (MAX_CGROUP_CONTROL_BYTES + 1) as usize],
        )
        .unwrap();
        fs::write(directory.path().join("pids.max"), "64\n").unwrap();

        assert!(matches!(
            plan.verify_readback(&File::open(directory.path()).unwrap()),
            Err(CgroupLimitVerificationError::TooLarge {
                limit: MAX_CGROUP_CONTROL_BYTES,
                ..
            })
        ));
    }

    #[test]
    fn cgroup_limit_plan_rejects_a_kernel_readback_mismatch() {
        let limits = crate::security::ResourceLimits {
            max_memory_bytes: 1024,
            max_processes: 8,
            ..crate::security::ResourceLimits::default()
        };
        let plan = CgroupLimitPlan::from_resource_limits(limits);
        let directory = tempdir().unwrap();
        fs::write(directory.path().join("memory.max"), "2048\n").unwrap();
        fs::write(directory.path().join("pids.max"), "8\n").unwrap();
        assert!(matches!(
            plan.verify_readback(&File::open(directory.path()).unwrap()),
            Err(CgroupLimitVerificationError::Mismatch {
                expected: 1024, actual: 2048, ..
            })
        ));
    }

    #[test]
    fn cgroup_limit_plan_refuses_unlimited_or_invalid_readback() {
        let plan = CgroupLimitPlan::from_resource_limits(
            crate::security::ResourceLimits::default(),
        );
        let directory = tempdir().unwrap();
        fs::write(directory.path().join("memory.max"), "max\n").unwrap();
        fs::write(directory.path().join("pids.max"), "64\n").unwrap();
        assert!(matches!(
            plan.verify_readback(&File::open(directory.path()).unwrap()),
            Err(CgroupLimitVerificationError::InvalidValue { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn cgroup_limit_readback_rejects_symlinked_control_files() {
        use std::os::unix::fs::symlink;

        let plan = CgroupLimitPlan::from_resource_limits(
            crate::security::ResourceLimits::default(),
        );
        let directory = tempdir().unwrap();
        let outside = tempdir().unwrap();
        fs::write(outside.path().join("memory.max"), "2147483648\n").unwrap();
        symlink(outside.path().join("memory.max"), directory.path().join("memory.max")).unwrap();
        fs::write(directory.path().join("pids.max"), "64\n").unwrap();

        let directory_handle = File::open(directory.path()).unwrap();
        assert!(matches!(
            plan.verify_readback(&directory_handle),
            Err(CgroupLimitVerificationError::Io { .. })
        ));
    }


    #[test]
    fn controller_readiness_requires_empty_domain_and_available_controllers() {
        let ready = parse_cgroup_controller_readiness(
            "domain\n", "", "memory pids cpu\n", "cpu\n"
        ).unwrap();
        assert_eq!(ready.process_count(), 0);
        assert!(ready.may_enable_required_controllers());
        assert!(!ready.required_controllers_already_enabled());

        let populated = parse_cgroup_controller_readiness(
            "domain\n", "123\n", "memory pids\n", ""
        ).unwrap();
        assert_eq!(populated.process_count(), 1);
        assert!(!populated.may_enable_required_controllers());

        let missing = parse_cgroup_controller_readiness(
            "domain\n", "", "memory\n", ""
        ).unwrap();
        assert!(!missing.may_enable_required_controllers());
    }

    #[test]
    fn controller_readiness_rejects_threaded_and_malformed_states() {
        let threaded = parse_cgroup_controller_readiness(
            "threaded\n", "", "memory pids\n", "memory pids\n"
        ).unwrap();
        assert!(!threaded.may_enable_required_controllers());
        assert!(!threaded.required_controllers_already_enabled());

        assert!(matches!(
            parse_cgroup_controller_readiness("unknown\n", "", "memory pids", ""),
            Err(CgroupControllerReadinessError::InvalidCgroupType(_))
        ));
        assert!(matches!(
            parse_cgroup_controller_readiness("domain\n", "not-a-pid\n", "memory pids", ""),
            Err(CgroupControllerReadinessError::InvalidProcessId(_))
        ));
    }

    #[test]
    fn controller_lease_tracks_only_controllers_enabled_by_this_call() {
        let readiness = parse_cgroup_controller_readiness(
            "domain\n",
            "",
            "memory pids\n",
            "memory\n",
        )
        .unwrap();

        assert_eq!(required_controllers_to_activate(&readiness), vec!["pids"]);
    }

    #[test]
    fn failed_activation_rollback_retains_a_retryable_residual_lease() {
        let error = CgroupControllerActivationError::Rollback {
            cause: Box::new(CgroupControllerActivationError::Verification),
            failures: vec![CgroupControllerActivationError::RollbackVerification(
                "memory".to_owned(),
            )],
            remaining: vec!["memory"],
        };

        let lease = error.residual_lease().unwrap();
        assert_eq!(lease.activated, vec!["memory"]);
    }

    #[test]
    fn controller_lease_releases_only_owned_controllers_in_reverse_order() {
        let enabled = BTreeSet::from([
            "cpu".to_owned(),
            "memory".to_owned(),
            "pids".to_owned(),
        ]);

        assert_eq!(
            controllers_to_release(&["memory", "pids"], &enabled),
            vec!["pids", "memory"],
        );
    }

    #[test]
    fn controller_activation_refuses_non_cgroup_filesystem_without_writing() {
        let directory = tempdir().unwrap();
        fs::write(directory.path().join("cgroup.type"), "domain\n").unwrap();
        fs::write(directory.path().join("cgroup.procs"), "").unwrap();
        fs::write(directory.path().join("cgroup.controllers"), "memory pids\n").unwrap();
        fs::write(directory.path().join("cgroup.subtree_control"), "").unwrap();

        let result = enable_required_cgroup_controllers(&File::open(directory.path()).unwrap());
        assert!(matches!(
            result,
            Err(CgroupControllerActivationError::Readiness(
                CgroupControllerReadinessError::NotCgroup2
            ))
        ));
        assert_eq!(
            fs::read_to_string(directory.path().join("cgroup.subtree_control")).unwrap(),
            ""
        );
    }

    #[test]
    fn cgroup_control_read_is_bounded() {
        let directory = tempdir().unwrap();
        fs::write(
            directory.path().join("cgroup.procs"),
            vec![b'1'; (MAX_CGROUP_CONTROL_BYTES + 1) as usize],
        )
        .unwrap();

        assert!(matches!(
            read_control_text(&File::open(directory.path()).unwrap(), "cgroup.procs"),
            Err(CgroupControllerReadinessError::TooLarge {
                limit: MAX_CGROUP_CONTROL_BYTES,
                ..
            })
        ));
    }

    #[test]
    fn cgroup_process_list_parser_returns_pids_and_rejects_invalid_entries() {
        let pids = parse_cgroup_process_ids("123\n456\n").unwrap();
        assert_eq!(pids.len(), 2);
        assert!(pids.contains(&123));
        assert!(pids.contains(&456));
        assert!(matches!(
            parse_cgroup_process_ids("123\n0\n"),
            Err(CgroupControllerReadinessError::InvalidProcessId(_))
        ));
    }

    #[test]
    fn management_relocation_requires_parent_to_contain_only_current_process() {
        assert!(source_contains_only_current_process(&BTreeSet::from([42]), 42));
        assert!(!source_contains_only_current_process(&BTreeSet::new(), 42));
        assert!(!source_contains_only_current_process(&BTreeSet::from([41, 42]), 42));
        assert!(!source_contains_only_current_process(&BTreeSet::from([41]), 42));
    }

    #[test]
    fn process_placement_rejects_zero_pid_before_touching_cgroupfs() {
        let directory = tempdir().unwrap();
        assert!(matches!(
            move_process_to_cgroup(&File::open(directory.path()).unwrap(), 0),
            Err(CgroupProcessPlacementError::InvalidProcessId)
        ));
    }

    #[test]
    fn cgroup_populated_parser_requires_one_valid_state() {
        assert!(!parse_cgroup_populated("populated 0\nfrozen 0\n").unwrap());
        assert!(parse_cgroup_populated("populated 1\nfrozen 0\n").unwrap());
        assert!(matches!(
            parse_cgroup_populated("frozen 0\n"),
            Err(CgroupKillError::InvalidEvents(_))
        ));
        assert!(matches!(
            parse_cgroup_populated("populated 0\npopulated 1\n"),
            Err(CgroupKillError::InvalidEvents(_))
        ));
        assert!(matches!(
            parse_cgroup_populated("populated maybe\n"),
            Err(CgroupKillError::InvalidEvents(_))
        ));
    }

    #[test]
    fn cgroup_kill_refuses_non_cgroup_filesystem_before_writing() {
        let directory = tempdir().unwrap();
        fs::write(directory.path().join("cgroup.kill"), "sentinel").unwrap();
        assert!(matches!(
            kill_cgroup_processes_and_wait(&File::open(directory.path()).unwrap(), Duration::from_millis(10)),
            Err(CgroupKillError::NotCgroup2)
        ));
        assert_eq!(
            fs::read_to_string(directory.path().join("cgroup.kill")).unwrap(),
            "sentinel"
        );
    }

    #[test]
    fn selected_directory_handles_are_inherited_only_by_the_child() {
        use std::os::fd::AsRawFd;

        let directory = tempdir().unwrap();
        let handle = File::open(directory.path()).unwrap();
        let descriptor = handle.as_raw_fd();

        // SAFETY: handle owns a live descriptor for this check.
        let parent_flags = unsafe { libc::fcntl(descriptor, libc::F_GETFD) };
        assert!(parent_flags >= 0);
        assert_ne!(parent_flags & libc::FD_CLOEXEC, 0);

        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg(format!("test -d /proc/self/fd/{descriptor}"))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        configure_inherited_directories(&mut command, &[&handle]).unwrap();

        let status = command.status().unwrap();
        assert!(status.success(), "selected directory FD was not inherited");

        // The parent descriptor must remain protected after the child exec.
        // SAFETY: handle still owns the same live descriptor.
        let parent_flags_after = unsafe { libc::fcntl(descriptor, libc::F_GETFD) };
        assert!(parent_flags_after >= 0);
        assert_ne!(parent_flags_after & libc::FD_CLOEXEC, 0);
    }

    #[test]
    fn inherited_directory_validation_rejects_non_directories() {
        let directory = tempdir().unwrap();
        let file_path = directory.path().join("not-a-directory");
        fs::write(&file_path, "content").unwrap();
        let file = File::open(file_path).unwrap();

        assert!(matches!(
            validate_inherited_directories(&[&file]),
            Err(CgroupBlockedLaunchError::InheritedDescriptorNotDirectory(_))
        ));
    }

    #[test]
    fn inherited_directory_validation_requires_parent_cloexec() {
        use std::os::fd::AsRawFd;

        let directory = tempdir().unwrap();
        let handle = File::open(directory.path()).unwrap();
        let descriptor = handle.as_raw_fd();

        // SAFETY: handle owns this descriptor and the test restores its flags.
        let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFD) };
        assert!(flags >= 0);
        // SAFETY: handle owns the descriptor; only FD_CLOEXEC is changed.
        let clear_result =
            unsafe { libc::fcntl(descriptor, libc::F_SETFD, flags & !libc::FD_CLOEXEC) };
        assert_eq!(clear_result, 0);

        assert!(matches!(
            validate_inherited_directories(&[&handle]),
            Err(CgroupBlockedLaunchError::InheritedDescriptorNotCloseOnExec(_))
        ));

        // SAFETY: handle still owns the descriptor; restore the original flags.
        let restore_result = unsafe { libc::fcntl(descriptor, libc::F_SETFD, flags) };
        assert_eq!(restore_result, 0);
    }

    #[test]
    fn launcher_requires_namespaces_and_owns_bubblewrap_bootstrap_options() {
        let directory = tempdir().unwrap();
        let cgroup = File::open(directory.path()).unwrap();

        let missing_userns = [
            std::ffi::OsString::from("--"),
            std::ffi::OsString::from("/bin/true"),
        ];
        assert!(matches!(
            spawn_blocked_bubblewrap(
                Path::new("/bin/true"),
                &MountPlan::default(),
                &missing_userns,
                NetworkPolicy::Deny,
                ResourceLimits::default(),
                &cgroup,
            ),
            Err(CgroupBlockedLaunchError::MissingUserNamespace)
        ));

        let missing_pidns = [
            std::ffi::OsString::from("--unshare-user"),
            std::ffi::OsString::from("--"),
            std::ffi::OsString::from("/bin/true"),
        ];
        assert!(matches!(
            spawn_blocked_bubblewrap(
                Path::new("/bin/true"),
                &MountPlan::default(),
                &missing_pidns,
                NetworkPolicy::Deny,
                ResourceLimits::default(),
                &cgroup,
            ),
            Err(CgroupBlockedLaunchError::MissingPidNamespace)
        ));

        let caller_proc = [
            std::ffi::OsString::from("--unshare-user"),
            std::ffi::OsString::from("--unshare-pid"),
            std::ffi::OsString::from("--proc"),
            std::ffi::OsString::from("/proc"),
            std::ffi::OsString::from("--"),
            std::ffi::OsString::from("/bin/true"),
        ];
        assert!(matches!(
            spawn_blocked_bubblewrap(
                Path::new("/bin/true"),
                &MountPlan::default(),
                &caller_proc,
                NetworkPolicy::Deny,
                ResourceLimits::default(),
                &cgroup,
            ),
            Err(CgroupBlockedLaunchError::CallerOwnsProcMount)
        ));

        let caller_info_fd = [
            std::ffi::OsString::from("--unshare-user"),
            std::ffi::OsString::from("--unshare-pid"),
            std::ffi::OsString::from("--info-fd=9"),
            std::ffi::OsString::from("--"),
            std::ffi::OsString::from("/bin/true"),
        ];
        assert!(matches!(
            spawn_blocked_bubblewrap(
                Path::new("/bin/true"),
                &MountPlan::default(),
                &caller_info_fd,
                NetworkPolicy::Deny,
                ResourceLimits::default(),
                &cgroup,
            ),
            Err(CgroupBlockedLaunchError::CallerOwnsInfoFd)
        ));

        let caller_userns_fd = [
            std::ffi::OsString::from("--unshare-user"),
            std::ffi::OsString::from("--unshare-pid"),
            std::ffi::OsString::from("--userns-block-fd"),
            std::ffi::OsString::from("9"),
            std::ffi::OsString::from("--"),
            std::ffi::OsString::from("/bin/true"),
        ];
        assert!(matches!(
            spawn_blocked_bubblewrap(
                Path::new("/bin/true"),
                &MountPlan::default(),
                &caller_userns_fd,
                NetworkPolicy::Deny,
                ResourceLimits::default(),
                &cgroup,
            ),
            Err(CgroupBlockedLaunchError::CallerOwnsUsernsBlockFd)
        ));
    }

    #[test]
    fn network_policy_maps_to_one_explicit_namespace_option() {
        assert_eq!(
            network_namespace_option(NetworkPolicy::Deny),
            Some("--unshare-net")
        );
        assert_eq!(network_namespace_option(NetworkPolicy::Allow), None);
    }

    #[test]
    fn launcher_rejects_zero_resource_limits_before_cgroup_access() {
        let limits = ResourceLimits {
            max_memory_bytes: 0,
            ..ResourceLimits::default()
        };
        let arguments = [
            std::ffi::OsString::from("--unshare-user"),
            std::ffi::OsString::from("--unshare-pid"),
            std::ffi::OsString::from("--"),
            std::ffi::OsString::from("/bin/true"),
        ];

        assert!(matches!(
            spawn_blocked_bubblewrap(
                Path::new("/bin/true"),
                &MountPlan::default(),
                &arguments,
                NetworkPolicy::Deny,
                limits,
                &File::open("/").unwrap(),
            ),
            Err(CgroupBlockedLaunchError::InvalidResourceLimits)
        ));
    }

    #[test]
    fn launcher_owns_network_namespace_options() {
        let directory = tempdir().unwrap();
        let cgroup = File::open(directory.path()).unwrap();

        for option in ["--unshare-net", "--share-net", "--unshare-all"] {
            let arguments = [
                std::ffi::OsString::from("--unshare-user"),
                std::ffi::OsString::from("--unshare-pid"),
                std::ffi::OsString::from(option),
                std::ffi::OsString::from("--"),
                std::ffi::OsString::from("/bin/true"),
            ];
            assert!(matches!(
                spawn_blocked_bubblewrap(
                    Path::new("/bin/true"),
                    &MountPlan::default(),
                    &arguments,
                    NetworkPolicy::Deny,
                    ResourceLimits::default(),
                    &cgroup,
                ),
                Err(CgroupBlockedLaunchError::CallerOwnsNetworkNamespace)
            ));
        }
    }

    #[test]
    fn blocked_launcher_keeps_ownership_of_the_barrier_fd_option() {
        let directory = tempdir().unwrap();
        let cgroup = File::open(directory.path()).unwrap();
        let arguments = [
            std::ffi::OsString::from("--unshare-user"),
            std::ffi::OsString::from("--unshare-pid"),
            std::ffi::OsString::from("--block-fd"),
            std::ffi::OsString::from("7"),
            std::ffi::OsString::from("--"),
            std::ffi::OsString::from("/bin/true"),
        ];

        assert!(matches!(
            spawn_blocked_bubblewrap(
                Path::new("/bin/true"),
                &MountPlan::default(),
                &arguments,
                NetworkPolicy::Deny,
                ResourceLimits::default(),
                &cgroup,
            ),
            Err(CgroupBlockedLaunchError::CallerOwnsBlockFd)
        ));
    }

    #[test]
    fn blocked_launcher_rejects_caller_supplied_bind_fd_options() {
        let directory = tempdir().unwrap();
        let cgroup = File::open(directory.path()).unwrap();
        let executable = Path::new("/bin/true");

        for arguments in [
            vec![
                std::ffi::OsString::from("--unshare-user"),
            std::ffi::OsString::from("--unshare-pid"),
                std::ffi::OsString::from("--bind-fd"),
                std::ffi::OsString::from("9"),
                std::ffi::OsString::from("/workspace"),
                std::ffi::OsString::from("--"),
                std::ffi::OsString::from("/bin/true"),
            ],
            vec![
                std::ffi::OsString::from("--unshare-user"),
            std::ffi::OsString::from("--unshare-pid"),
                std::ffi::OsString::from("--ro-bind-fd=9"),
                std::ffi::OsString::from("--"),
                std::ffi::OsString::from("/bin/true"),
            ],
        ] {
            assert!(matches!(
                spawn_blocked_bubblewrap(
                    executable,
                    &MountPlan::default(),
                    &arguments,
                    NetworkPolicy::Deny,
                    ResourceLimits::default(),
                    &cgroup,
                ),
                Err(CgroupBlockedLaunchError::CallerOwnsBindFd)
            ));
        }
    }

    #[test]
    fn blocked_launcher_rejects_path_based_mounts_outside_the_plan() {
        let directory = tempdir().unwrap();
        let cgroup = File::open(directory.path()).unwrap();
        let executable = Path::new("/bin/true");

        for option in ["--bind", "--ro-bind", "--dev-bind", "--ro-dev-bind", "--file"] {
            let arguments = vec![
                std::ffi::OsString::from("--unshare-user"),
            std::ffi::OsString::from("--unshare-pid"),
                std::ffi::OsString::from(option),
                std::ffi::OsString::from("--"),
                std::ffi::OsString::from("/bin/true"),
            ];
            assert!(matches!(
                spawn_blocked_bubblewrap(
                    executable,
                    &MountPlan::default(),
                    &arguments,
                    NetworkPolicy::Deny,
                    ResourceLimits::default(),
                    &cgroup,
                ),
                Err(CgroupBlockedLaunchError::CallerOwnsMounts)
            ));
        }
    }

    #[test]
    fn blocked_launcher_does_not_parse_payload_arguments_as_mount_options() {
        let directory = tempdir().unwrap();
        let cgroup = File::open(directory.path()).unwrap();
        let arguments = [
            std::ffi::OsString::from("--unshare-user"),
            std::ffi::OsString::from("--unshare-pid"),
            std::ffi::OsString::from("--"),
            std::ffi::OsString::from("/bin/true"),
            std::ffi::OsString::from("--bind"),
            std::ffi::OsString::from("/tmp"),
            std::ffi::OsString::from("/tmp"),
        ];

        assert!(matches!(
            spawn_blocked_bubblewrap(
                Path::new("/bin/true"),
                &MountPlan::default(),
                &arguments,
                NetworkPolicy::Deny,
                ResourceLimits::default(),
                &cgroup,
            ),
            Err(CgroupBlockedLaunchError::TeardownUnavailable(_))
        ));
    }

    #[test]
    fn blocked_launcher_rejects_non_cgroup2_before_starting_any_executable() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempdir().unwrap();
        let executable = directory.path().join("fake-bwrap");
        let marker = directory.path().join("payload-ran");
        fs::write(
            &executable,
            format!(
                "#!/bin/sh\nIFS= read -r _\nprintf ran > '{}'\n",
                marker.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();

        let result = spawn_blocked_bubblewrap(
            &executable,
            &MountPlan::default(),
            &[
                std::ffi::OsString::from("--unshare-user"),
                std::ffi::OsString::from("--unshare-pid"),
                std::ffi::OsString::from("--"),
                std::ffi::OsString::from("true"),
            ],
            NetworkPolicy::Deny,
            ResourceLimits::default(),
            &File::open(directory.path()).unwrap(),
        );
        assert!(matches!(
            result,
            Err(CgroupBlockedLaunchError::TeardownUnavailable(
                CgroupKillError::NotCgroup2
            ))
        ));
        assert!(!marker.exists(), "fake Bubblewrap must not run before cgroup validation");
    }

    #[test]
    fn dropping_blocked_bubblewrap_reaps_the_direct_child() {
        let child = Command::new("/bin/sleep")
            .arg("0.05")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let child_pid = child.id();

        let mut watchdog_process = Command::new("/bin/true").spawn().unwrap();
        assert!(watchdog_process.wait().unwrap().success());
        let blocked = BlockedBubblewrap {
            child,
            watchdog: CgroupWatchdog {
                process: watchdog_process,
                disarm_writer: None,
            },
        };

        drop(blocked);
        assert!(
            !PathBuf::from(format!("/proc/{child_pid}")).exists(),
            "dropping the blocked launch must reap its direct child"
        );
    }

    #[test]
    fn invalid_supervisor_limits_still_terminate_the_launched_child() {
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let child_pid = child.id();
        let cgroup = tempfile::tempdir().unwrap();
        let cancellation = crate::execution::CancellationToken::new();

        let mut watchdog_process = Command::new("/bin/true").spawn().unwrap();
        assert!(watchdog_process.wait().unwrap().success());
        let blocked = BlockedBubblewrap {
            child,
            watchdog: CgroupWatchdog {
                process: watchdog_process,
                disarm_writer: None,
            },
        };

        let invalid_limits = ResourceLimits {
            wall_time_seconds: 0,
            ..ResourceLimits::default()
        };
        assert!(supervise_blocked_bubblewrap(
            blocked,
            &File::open(cgroup.path()).unwrap(),
            invalid_limits,
            &cancellation,
        )
        .is_err());
        assert!(!PathBuf::from(format!("/proc/{child_pid}")).exists());
    }

    #[test]
    fn controller_lease_requires_ownership_of_both_required_controllers() {
        assert!(CgroupControllerLease {
            activated: vec!["memory", "pids"],
        }
        .owns_required_controllers());
        assert!(!CgroupControllerLease {
            activated: vec!["memory"],
        }
        .owns_required_controllers());
        assert!(!CgroupControllerLease {
            activated: Vec::new(),
        }
        .owns_required_controllers());
    }

    #[test]
    fn execution_parent_requires_empty_domain_with_both_controllers_enabled() {
        let readiness = |cgroup_type: &str, process_count: usize, enabled: &[&str]| CgroupControllerReadiness {
            cgroup_type: cgroup_type.to_owned(),
            process_count,
            available_controllers: ["memory".to_owned(), "pids".to_owned()].into(),
            enabled_for_children: enabled.iter().map(|value| (*value).to_owned()).collect(),
        };
        assert!(execution_parent_is_ready(&readiness("domain", 0, &["memory", "pids"])));
        assert!(!execution_parent_is_ready(&readiness("domain", 1, &["memory", "pids"])));
        assert!(!execution_parent_is_ready(&readiness("threaded", 0, &["memory", "pids"])));
        assert!(!execution_parent_is_ready(&readiness("domain", 0, &["memory"])));
    }

    #[test]
    fn supervisor_location_reconciliation_requires_exactly_one_membership() {
        let pid = 42;
        let parent = [pid].into();
        let management = BTreeSet::new();
        assert_eq!(classify_supervisor_cgroup_location(&parent, &management, pid), Some(SupervisorCgroupLocation::Parent));
        assert_eq!(classify_supervisor_cgroup_location(&management, &parent, pid), Some(SupervisorCgroupLocation::Management));
        assert_eq!(classify_supervisor_cgroup_location(&management, &management, pid), None);
        assert_eq!(classify_supervisor_cgroup_location(&parent, &parent, pid), None);
    }

    #[test]
    fn management_parent_preflight_requires_exclusive_controller_free_parent() {
        let readiness = |enabled: &[&str]| CgroupControllerReadiness {
            cgroup_type: "domain".to_owned(),
            process_count: 1,
            available_controllers: ["memory".to_owned(), "pids".to_owned()].into(),
            enabled_for_children: enabled.iter().map(|value| (*value).to_owned()).collect(),
        };
        let current = 42;
        let only_current = [current].into();
        assert!(validate_cgroup_management_parent(&readiness(&[]), &only_current, current).is_ok());
        assert!(matches!(
            validate_cgroup_management_parent(&readiness(&["memory"]), &only_current, current),
            Err(CgroupManagementParentPreflightError::ControllersAlreadyEnabled { .. })
        ));
        assert!(matches!(
            validate_cgroup_management_parent(&readiness(&[]), &[current, 43].into(), current),
            Err(CgroupManagementParentPreflightError::ParentNotExclusive { .. })
        ));
        let mut missing = readiness(&[]);
        missing.available_controllers.remove("pids");
        assert!(matches!(
            validate_cgroup_management_parent(&missing, &only_current, current),
            Err(CgroupManagementParentPreflightError::MissingControllers { .. })
        ));
        let mut threaded = readiness(&[]);
        threaded.cgroup_type = "threaded".to_owned();
        assert!(matches!(
            validate_cgroup_management_parent(&threaded, &only_current, current),
            Err(CgroupManagementParentPreflightError::NotDomain)
        ));
    }

    #[test]
    fn interruptible_output_reader_retains_only_the_limit() {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (captured, truncated) =
            read_bounded_interruptible(std::io::Cursor::new(b"abcdefgh"), 3, stop).unwrap();
        assert_eq!(captured, b"abc");
        assert!(truncated);
    }

    #[test]
    fn interruptible_output_reader_does_not_truncate_exact_limit() {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (captured, truncated) =
            read_bounded_interruptible(std::io::Cursor::new(b"abc"), 3, stop).unwrap();
        assert_eq!(captured, b"abc");
        assert!(!truncated);
