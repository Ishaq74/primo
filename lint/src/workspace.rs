//! Root-anchored access to source files.
//!
//! Paths returned by discovery are names, not capabilities. Every source read
//! is therefore resolved again relative to an already-open workspace root.
//! On Unix, each path component is opened with O_NOFOLLOW using openat, so a
//! symlink swap cannot redirect a read outside the root after traversal starts.
//!
//! The non-Unix implementation keeps the API usable but is deliberately not
//! advertised as race-resistant: Windows reparse-point handling needs a native
//! handle implementation before this module can support a confined profile.

#[cfg(unix)]
use std::ffi::OsStr;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::ffi::OsString;

use std::{
    fs::{self, File},
    io::{self, Read},
    path::{Component, Path, PathBuf},
};

use crate::limits::MAX_SOURCE_FILE_BYTES;

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum UnixEntryKind {
    Directory,
    RegularFile,
    Symlink,
    Other,
}

#[derive(Debug)]
pub(crate) struct Workspace {
    root: PathBuf,
    input_root: PathBuf,
    #[cfg(unix)]
    root_handle: File,
}

impl Workspace {
    /// Opens and pins the analysis root.
    ///
    /// The caller must pass the directory selected as the analysis boundary.
    /// Canonicalization resolves the user's initial spelling; the opened
    /// directory handle, rather than the path, anchors subsequent Unix reads.
    pub(crate) fn open(root: &Path) -> io::Result<Self> {
        let input_root = if root.is_absolute() {
            root.to_path_buf()
        } else {
            std::env::current_dir()?.join(root)
        };
        let supplied_metadata = fs::symlink_metadata(root)?;
        if !supplied_metadata.is_dir() || supplied_metadata.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "workspace root must be a real directory, not a symlink",
            ));
        }
        let root = fs::canonicalize(root)?;
        let metadata = fs::symlink_metadata(&root)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "workspace root must be a real directory",
            ));
        }

        #[cfg(unix)]
        let root_handle = {
            use std::os::unix::fs::MetadataExt;

            let handle = Self::open_unix_directory(&root)?;
            let opened_metadata = handle.metadata()?;
            if opened_metadata.dev() != supplied_metadata.dev()
                || opened_metadata.ino() != supplied_metadata.ino()
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "workspace root changed while it was being opened",
                ));
            }
            handle
        };

        Ok(Self {
            root,
            input_root,
            #[cfg(unix)]
            root_handle,
        })
    }

    #[cfg(unix)]
    fn open_unix_directory(path: &Path) -> io::Result<File> {
        use std::{
            ffi::CString,
            os::{
                fd::{AsRawFd, FromRawFd, OwnedFd},
                unix::ffi::OsStrExt,
                unix::fs::OpenOptionsExt,
            },
        };

        let mut directory = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open("/")?;

        for component in path.components() {
            let Component::Normal(name) = component else {
                continue;
            };
            let name = CString::new(name.as_bytes()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "workspace path contains a NUL byte",
                )
            })?;
            // SAFETY: directory is a live directory descriptor and name is one
            // NUL-terminated path component. O_NOFOLLOW prevents a symlink
            // from replacing that component during resolution.
            let descriptor = unsafe {
                libc::openat(
                    directory.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                )
            };
            if descriptor < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: openat returned a new descriptor owned by this scope.
            let opened = unsafe { OwnedFd::from_raw_fd(descriptor) };
            directory = File::from(opened);
        }

        Ok(directory)
    }

    pub(crate) fn root_path(&self) -> &Path {
        &self.input_root
    }

    /// Returns the canonical path of the directory pinned by this workspace.
    #[cfg(target_os = "linux")]
    pub(crate) fn canonical_root_path(&self) -> &Path {
        &self.root
    }

    /// Open an absolute directory path component-by-component without following
    /// symlinks. This is for pinning external mount sources; workspace-relative
    /// sources should use `open_unix_directory_relative` instead.
    #[cfg(target_os = "linux")]
    pub(crate) fn open_unix_directory_absolute(path: &Path) -> io::Result<File> {
        if !path.is_absolute()
            || path.components().any(|component| {
                !matches!(component, Component::RootDir | Component::Normal(_))
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "directory path must be absolute and contain only normal components",
            ));
        }
        Self::open_unix_directory(path)
    }

    /// Open a directory relative to the retained workspace root.
    ///
    /// The returned descriptor refers to the opened directory object, not to
    /// the path spelling used to reach it. Renaming or replacing that path
    /// later does not retarget this handle. The caller must retain the handle
    /// for as long as it relies on that identity; this method does not make the
    /// descriptor inheritable across exec or pass it to a sandbox process.
    #[cfg(unix)]
    pub(crate) fn open_unix_directory_relative(&self, relative: &Path) -> io::Result<File> {
        let mut directory = self.duplicate_root_handle()?;
        for component in relative.components() {
            let Component::Normal(name) = component else {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "invalid workspace path component",
                ));
            };
            directory = Self::open_unix_child(&directory, name, true)?;
        }
        Ok(directory)
    }

    #[cfg(unix)]
    pub(crate) fn open_unix_path(&self, relative: &Path) -> io::Result<File> {
        if relative.as_os_str().is_empty() {
            return self.duplicate_root_handle();
        }
        let parent = relative.parent().unwrap_or_else(|| Path::new(""));
        let name = relative.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "workspace path must identify an entry",
            )
        })?;
        let directory = self.open_unix_directory_relative(parent)?;
        Self::open_unix_child(&directory, name, false)
    }

    #[cfg(unix)]
    pub(crate) fn classify_unix_child(directory: &File, name: &OsStr) -> io::Result<UnixEntryKind> {
        use std::{
            ffi::CString,
            mem::MaybeUninit,
            os::{fd::AsRawFd, unix::ffi::OsStrExt},
        };

        let name = CString::new(name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
        let mut metadata = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: directory is a live directory descriptor, name is one
        // NUL-terminated component, and metadata points to writable storage.
        let result = unsafe {
            libc::fstatat(
                directory.as_raw_fd(),
                name.as_ptr(),
                metadata.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fstatat initialized metadata because it returned success.
        let metadata = unsafe { metadata.assume_init() };
        let file_type = metadata.st_mode & libc::S_IFMT;
        Ok(if file_type == libc::S_IFDIR {
            UnixEntryKind::Directory
        } else if file_type == libc::S_IFREG {
            UnixEntryKind::RegularFile
        } else if file_type == libc::S_IFLNK {
            UnixEntryKind::Symlink
        } else {
            UnixEntryKind::Other
        })
    }

    #[cfg(unix)]
    pub(crate) fn open_unix_child(
        directory: &File,
        name: &OsStr,
        directory_only: bool,
    ) -> io::Result<File> {
        use std::{
            ffi::CString,
            os::{
                fd::{AsRawFd, FromRawFd, OwnedFd},
                unix::ffi::OsStrExt,
            },
        };

        let name = CString::new(name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
        let mut flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
        if directory_only {
            flags |= libc::O_DIRECTORY;
        } else {
            // A repository can contain FIFOs. Opening one for blocking reads
            // before fstat would let it hang the analyzer.
            flags |= libc::O_NONBLOCK | libc::O_NOCTTY;
        }

        // SAFETY: directory is a live directory descriptor and name is one
        // NUL-terminated component with no slash. O_NOFOLLOW prevents a
        // symlink from being substituted for the selected entry.
        let descriptor = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a new descriptor uniquely owned here.
        let opened = unsafe { OwnedFd::from_raw_fd(descriptor) };
        Ok(File::from(opened))
    }

    #[cfg(unix)]
    fn duplicate_root_handle(&self) -> io::Result<File> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        // SAFETY: fcntl duplicates the already-open root directory descriptor
        // and sets close-on-exec atomically.
        let descriptor =
            unsafe { libc::fcntl(self.root_handle.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: descriptor is a successful, uniquely-owned dup result.
        let owned = unsafe { OwnedFd::from_raw_fd(descriptor) };
        Ok(File::from(owned))
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn read_unix_directory_names(
        &self,
        directory: &File,
        max_entries: usize,
    ) -> io::Result<Vec<OsString>> {
        use std::{
            ffi::CStr,
            os::{fd::AsRawFd, unix::ffi::OsStringExt},
        };

        // fdopendir takes ownership, so open "." relative to the live
        // directory handle to obtain a fresh file description and offset.
        // SAFETY: directory is a live directory descriptor and dot is a
        // NUL-terminated single path component.
        let dot = b".\0";
        let descriptor = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                dot.as_ptr().cast(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: descriptor is a valid, newly duplicated directory fd.
        // fdopendir takes ownership of it on success.
        let stream = unsafe { libc::fdopendir(descriptor) };
        if stream.is_null() {
            let error = io::Error::last_os_error();
            // SAFETY: fdopendir failed, so ownership of descriptor was not
            // transferred and it must be closed here.
            unsafe { libc::close(descriptor) };
            return Err(error);
        }

        #[cfg(target_os = "linux")]
        // SAFETY: __errno_location returns this thread's errno slot.
        let errno = unsafe { libc::__errno_location() };
        #[cfg(target_os = "macos")]
        // SAFETY: __error returns this thread's errno slot.
        let errno = unsafe { libc::__error() };

        let mut names = Vec::new();
        let mut read_error = None;
        let mut limit_exceeded = false;
        loop {
            // readdir uses errno to distinguish EOF from an I/O error.
            // SAFETY: errno is the thread-local slot returned above.
            unsafe { *errno = 0 };
            // SAFETY: stream is a live DIR pointer owned by this function.
            let entry = unsafe { libc::readdir(stream) };
            if entry.is_null() {
                // SAFETY: errno points to this thread's errno slot.
                let code = unsafe { *errno };
                if code != 0 {
                    read_error = Some(io::Error::from_raw_os_error(code));
                }
                break;
            }

            // SAFETY: readdir returns a valid dirent until the next readdir
            // call, and d_name is NUL-terminated by the platform API.
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            let bytes = name.to_bytes();
            if bytes != b"." && bytes != b".." {
                if names.len() >= max_entries {
                    limit_exceeded = true;
                    break;
                }
                names.push(OsString::from_vec(bytes.to_vec()));
            }
        }

        // SAFETY: stream is the live DIR pointer created by fdopendir.
        let close_result = unsafe { libc::closedir(stream) };
        if let Some(error) = read_error {
            return Err(error);
        }
        if limit_exceeded {
            return Err(io::Error::other(
                "project discovery exceeded the configured entry limit",
            ));
        }
        if close_result != 0 {
            return Err(io::Error::last_os_error());
        }

        names.sort();
        Ok(names)
    }

    /// Returns whether a regular file or directory exists at a workspace path.
    ///
    /// Symlinks and special files are deliberately treated as absent. Unix
    /// metadata is obtained relative to the pinned directory handle, never by
    /// resolving the candidate through the process working directory.
    pub(crate) fn exists(&self, path: &Path) -> io::Result<bool> {
        self.entry_kind(path).map(|kind| kind.is_some())
    }

    /// Returns whether a real, non-symlink directory exists at a workspace path.
    pub(crate) fn is_dir(&self, path: &Path) -> io::Result<bool> {
        #[cfg(unix)]
        {
            Ok(self.entry_kind(path)? == Some(UnixEntryKind::Directory))
        }
        #[cfg(not(unix))]
        {
            let relative = self.relative_path(path)?;
            let candidate = self.root.join(relative);
            match fs::symlink_metadata(candidate) {
                Ok(metadata) => Ok(!metadata.file_type().is_symlink() && metadata.is_dir()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(error) => Err(error),
            }
        }
    }

    /// Identifies a symbolic link in any path component without following it.
    pub(crate) fn is_symlink(&self, path: &Path) -> io::Result<bool> {
        let relative = self.relative_path(path)?;
        if relative.as_os_str().is_empty() {
            return Ok(false);
        }

        #[cfg(unix)]
        {
            let mut directory = self.duplicate_root_handle()?;
            let mut components = relative.components().peekable();
            while let Some(component) = components.next() {
                let Component::Normal(name) = component else {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "invalid workspace path component",
                    ));
                };
                let kind = match Self::classify_unix_child(&directory, name) {
                    Ok(kind) => kind,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
                    Err(error) => return Err(error),
                };
                if kind == UnixEntryKind::Symlink {
                    return Ok(true);
                }
                if components.peek().is_some() {
                    if kind != UnixEntryKind::Directory {
                        return Ok(false);
                    }
                    directory = match Self::open_unix_child(&directory, name, true) {
                        Ok(directory) => directory,
                        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
                            return Ok(true);
                        }
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {
                            return Ok(false);
                        }
                        Err(error) => return Err(error),
                    };
                }
            }
            Ok(false)
        }
        #[cfg(not(unix))]
        {
            let mut candidate = self.root.clone();
            for component in relative.components() {
                let Component::Normal(name) = component else {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "invalid workspace path component",
                    ));
                };
                candidate.push(name);
                match fs::symlink_metadata(&candidate) {
                    Ok(metadata) if metadata.file_type().is_symlink() => return Ok(true),
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
                    Err(error) => return Err(error),
                }
            }
            Ok(false)
        }
    }

    /// Checks lexical containment without following filesystem links.
    pub(crate) fn contains_path(&self, path: &Path) -> bool {
        self.relative_path(path).is_ok()
    }

    #[cfg(unix)]
    fn entry_kind(&self, path: &Path) -> io::Result<Option<UnixEntryKind>> {
        let relative = self.relative_path(path)?;
        if relative.as_os_str().is_empty() {
            return Ok(Some(UnixEntryKind::Directory));
        }
        let parent = relative.parent().unwrap_or_else(|| Path::new(""));
        let directory = match self.open_unix_directory_relative(parent) {
            Ok(directory) => directory,
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(libc::ELOOP) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let name = relative.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "workspace path must identify an entry",
            )
        })?;
        match Self::classify_unix_child(&directory, name) {
            Ok(kind) if kind != UnixEntryKind::Other && kind != UnixEntryKind::Symlink => {
                Ok(Some(kind))
            }
            Ok(_) => Ok(None),
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(libc::ELOOP) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    #[cfg(not(unix))]
    fn entry_kind(&self, path: &Path) -> io::Result<Option<()>> {
        let relative = self.relative_path(path)?;
        let candidate = self.root.join(relative);
        match fs::symlink_metadata(candidate) {
            Ok(metadata)
                if !metadata.file_type().is_symlink()
                    && (metadata.is_file() || metadata.is_dir()) =>
            {
                Ok(Some(()))
            }
            Ok(_) => Ok(None),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Reads a regular source file through the pinned workspace root.
    ///
    /// The input may be absolute (as returned by current discovery) or
    /// workspace-relative. Parent components, prefixes and empty paths are
    /// rejected rather than normalized.
    pub(crate) fn read_to_string(&self, path: &Path) -> io::Result<String> {
        let relative = self.relative_path(path)?;
        #[cfg(unix)]
        let mut file = self.open_unix_file(&relative)?;
        #[cfg(not(unix))]
        let mut file = self.open_portable_file(&relative)?;

        let mut bytes = Vec::new();
        Read::take(&mut file, MAX_SOURCE_FILE_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_SOURCE_FILE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "source file exceeds the {} MiB analysis limit",
                    MAX_SOURCE_FILE_BYTES / (1024 * 1024)
                ),
            ));
        }
        String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    pub(crate) fn relative_path(&self, path: &Path) -> io::Result<PathBuf> {
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            let from_current_directory = std::env::current_dir()?.join(path);
            if from_current_directory
                .strip_prefix(&self.input_root)
                .is_ok()
                || from_current_directory.strip_prefix(&self.root).is_ok()
            {
                from_current_directory
            } else {
                self.input_root.join(path)
            }
        };
        let relative = absolute
            .strip_prefix(&self.input_root)
            .or_else(|_| absolute.strip_prefix(&self.root))
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "source path is outside the analysis workspace",
                )
            })?;

        let mut normalized = PathBuf::new();
        for component in relative.components() {
            match component {
                Component::Normal(name) => normalized.push(name),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "source path contains a forbidden path component",
                    ));
                }
            }
        }
        Ok(normalized)
    }

    #[cfg(unix)]
    fn open_unix_file(&self, relative: &Path) -> io::Result<File> {
        let file = self.open_unix_path(relative)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "workspace source must be a regular file",
            ));
        }
        Ok(file)
    }

    #[cfg(not(unix))]
    fn open_portable_file(&self, relative: &Path) -> io::Result<File> {
        let candidate = self.root.join(relative);
        let metadata = fs::symlink_metadata(&candidate)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "workspace source must be a regular non-symlink file",
            ));
        }
        let canonical = fs::canonicalize(&candidate)?;
        if !canonical.starts_with(&self.root) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "source path resolves outside the analysis workspace",
            ));
        }
        File::open(canonical)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn reads_files_relative_to_the_pinned_root() {
        let directory = tempfile::tempdir().unwrap();
        fs::create_dir(directory.path().join("src")).unwrap();
        fs::write(directory.path().join("src/lib.rs"), "pub fn ok() {}").unwrap();

        let workspace = Workspace::open(directory.path()).unwrap();
        let source = workspace.read_to_string(Path::new("src/lib.rs")).unwrap();

        assert_eq!(source, "pub fn ok() {}");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_symlink_as_the_workspace_root() {
        use std::os::unix::fs::symlink;

        let parent = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let alias = parent.path().join("workspace-link");
        symlink(outside.path(), &alias).unwrap();

        assert!(Workspace::open(&alias).is_err());
    }

    #[test]
    fn rejects_paths_outside_the_workspace() {
        let directory = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        let workspace = Workspace::open(directory.path()).unwrap();

        assert_eq!(
            workspace.read_to_string(outside.path()).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn rejects_parent_components() {
        let directory = tempfile::tempdir().unwrap();
        let workspace = Workspace::open(directory.path()).unwrap();

        assert_eq!(
            workspace
                .read_to_string(Path::new("../outside.rs"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[cfg(unix)]
    #[test]
    fn pinned_root_handle_survives_path_replacement() {
        use std::os::unix::fs::symlink;

        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("workspace");
        let renamed_root = parent.path().join("pinned-workspace");
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(outside.path().join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "inside").unwrap();
        fs::write(outside.path().join("src/lib.rs"), "outside").unwrap();

        let workspace = Workspace::open(&root).unwrap();
        fs::rename(&root, &renamed_root).unwrap();
        symlink(outside.path(), &root).unwrap();

        assert_eq!(
            workspace.read_to_string(Path::new("src/lib.rs")).unwrap(),
            "inside"
        );
    }

    #[cfg(unix)]
    #[test]
    fn pinned_directory_handle_survives_path_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source");
        let renamed_source = directory.path().join("pinned-source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("marker"), "original").unwrap();

        let workspace = Workspace::open(directory.path()).unwrap();
        let pinned = workspace
            .open_unix_directory_relative(Path::new("source"))
            .unwrap();

        fs::rename(&source, &renamed_source).unwrap();
        fs::create_dir(&source).unwrap();
        fs::write(source.join("marker"), "replacement").unwrap();

        let mut marker =
            Workspace::open_unix_child(&pinned, OsStr::new("marker"), false).unwrap();
        let mut contents = String::new();
        marker.read_to_string(&mut contents).unwrap();

        assert_eq!(contents, "original");
        assert_eq!(
            workspace.read_to_string(Path::new("source/marker")).unwrap(),
            "replacement"
        );
    }

    #[cfg(unix)]
    #[test]
    fn opened_directory_handles_are_close_on_exec() {
        use std::os::fd::AsRawFd;

        let directory = tempfile::tempdir().unwrap();
        fs::create_dir(directory.path().join("source")).unwrap();
        let workspace = Workspace::open(directory.path()).unwrap();

        // SAFETY: workspace owns its live root descriptor for this check.
        let root_flags = unsafe {
            libc::fcntl(workspace.root_handle.as_raw_fd(), libc::F_GETFD)
        };
        assert!(root_flags >= 0);
        assert_ne!(
            root_flags & libc::FD_CLOEXEC,
            0,
            "workspace root handle must not leak across exec"
        );

        let handle = workspace
            .open_unix_directory_relative(Path::new("source"))
            .unwrap();

        // SAFETY: handle owns a live descriptor for the duration of this call.
        let flags = unsafe { libc::fcntl(handle.as_raw_fd(), libc::F_GETFD) };
        assert!(
            flags >= 0,
            "F_GETFD failed: {}",
            io::Error::last_os_error()
        );
        assert_ne!(
            flags & libc::FD_CLOEXEC,
            0,
            "workspace directory handles must not leak across exec"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn absolute_directory_open_rejects_symlinked_ancestors_and_parent_components() {
        use std::{os::fd::AsRawFd, os::unix::fs::symlink};

        let parent = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let link = parent.path().join("linked-parent");
        symlink(target.path(), &link).unwrap();

        assert!(Workspace::open_unix_directory_absolute(&link).is_err());

        let handle = Workspace::open_unix_directory_absolute(target.path()).unwrap();
        // SAFETY: handle owns a live descriptor for this check.
        let flags = unsafe { libc::fcntl(handle.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
        assert_eq!(
            Workspace::open_unix_directory_absolute(&parent.path().join("../outside"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            Workspace::open_unix_directory_absolute(Path::new("relative"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_components() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        symlink(outside.path(), directory.path().join("escape.rs")).unwrap();
        let workspace = Workspace::open(directory.path()).unwrap();

        assert!(workspace.read_to_string(Path::new("escape.rs")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_directory_components() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret.rs"), "outside").unwrap();
        symlink(outside.path(), directory.path().join("escape")).unwrap();
        let workspace = Workspace::open(directory.path()).unwrap();

        assert!(workspace
            .read_to_string(Path::new("escape/secret.rs"))
            .is_err());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn directory_names_can_be_read_repeatedly_from_one_handle() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("first.rs"), "").unwrap();
        fs::write(directory.path().join("second.rs"), "").unwrap();
        let workspace = Workspace::open(directory.path()).unwrap();
        let handle = workspace
            .open_unix_directory_relative(Path::new(""))
            .unwrap();

        let first = workspace.read_unix_directory_names(&handle, 10).unwrap();
        let second = workspace.read_unix_directory_names(&handle, 10).unwrap();
        assert_eq!(first, second);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn directory_entry_collection_obeys_its_limit() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("first.rs"), "").unwrap();
        fs::write(directory.path().join("second.rs"), "").unwrap();
        let workspace = Workspace::open(directory.path()).unwrap();
        let handle = workspace
            .open_unix_directory_relative(Path::new(""))
            .unwrap();

        assert!(workspace.read_unix_directory_names(&handle, 1).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_fifo_sources_without_blocking() {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};

        let directory = tempfile::tempdir().unwrap();
        let fifo = directory.path().join("source.rs");
        let fifo_name = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: fifo_name is NUL-terminated and points to a path inside the
        // test's private temporary directory.
        let result = unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) };
        assert_eq!(result, 0, "mkfifo failed: {}", io::Error::last_os_error());

        let workspace = Workspace::open(directory.path()).unwrap();
        assert_eq!(
            workspace
                .read_to_string(Path::new("source.rs"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn bounds_source_file_reads() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("large.rs");
        let file = File::create(&path).unwrap();
        file.set_len(MAX_SOURCE_FILE_BYTES + 1).unwrap();
        let workspace = Workspace::open(directory.path()).unwrap();

        assert_eq!(
            workspace.read_to_string(&path).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[cfg(all(test, unix))]
mod hard_link_tests {
    use super::*;
    use std::fs;

    #[test]
    fn hard_link_inside_workspace_is_read_as_the_same_inode() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("outside.rs");
        let workspace_link = root.path().join("linked.rs");
        fs::write(&outside_file, "shared inode contents").unwrap();
        fs::hard_link(&outside_file, &workspace_link).unwrap();

        let workspace = Workspace::open(root.path()).unwrap();
        assert_eq!(
            workspace.read_to_string(Path::new("linked.rs")).unwrap(),
            "shared inode contents"
        );
    }
}

#[cfg(all(test, unix))]
mod entry_metadata_tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn entry_queries_do_not_follow_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("real-dir")).unwrap();
        fs::write(outside.path().join("secret.md"), "secret").unwrap();
        symlink(
            outside.path().join("secret.md"),
            root.path().join("linked.md"),
        )
        .unwrap();
        symlink(outside.path(), root.path().join("linked-dir")).unwrap();

        let workspace = Workspace::open(root.path()).unwrap();

        assert!(workspace.is_dir(&root.path().join("real-dir")).unwrap());
        assert!(!workspace.exists(&root.path().join("linked.md")).unwrap());
        assert!(workspace
            .is_symlink(&root.path().join("linked.md"))
            .unwrap());
        assert!(!workspace.is_dir(&root.path().join("linked-dir")).unwrap());
        assert!(workspace
            .is_symlink(&root.path().join("linked-dir/secret.md"))
            .unwrap());
    }
}
