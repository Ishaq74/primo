#[cfg(not(any(target_os = "linux", target_os = "macos")))]
use std::fs;
use std::{
    io,
    path::{Path, PathBuf},
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::workspace::UnixEntryKind;
use crate::workspace::Workspace;

const MAX_DISCOVERED_ENTRIES: usize = 100_000;

const DEFAULT_EXCLUDED_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "target",
    "node_modules",
    "vendor",
    "dist",
    "build",
    ".next",
];

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn discover_files(target: &Path, exclusions: &[PathBuf]) -> io::Result<Vec<PathBuf>> {
    let metadata = fs::symlink_metadata(target)?;
    if metadata.file_type().is_symlink() {
        return Ok(Vec::new());
    }

    // The same defaults apply when a generated directory is the explicit target,
    // not only when it is encountered below a project root.
    if metadata.is_dir()
        && target.file_name().is_some_and(|name| {
            DEFAULT_EXCLUDED_DIRS
                .iter()
                .any(|excluded| name == *excluded)
        })
    {
        return Ok(Vec::new());
    }

    if metadata.is_file() {
        return Ok(
            if is_supported(target) && !is_excluded(target, exclusions) {
                vec![target.to_path_buf()]
            } else {
                Vec::new()
            },
        );
    }

    let mut pending = vec![target.to_path_buf()];
    let mut files = Vec::new();
    let mut visited_entries = 0usize;

    while let Some(directory) = pending.pop() {
        let mut entries = Vec::new();
        for entry in fs::read_dir(&directory)? {
            visited_entries += 1;
            if visited_entries > MAX_DISCOVERED_ENTRIES {
                return Err(io::Error::other(format!(
                    "project discovery exceeded the {MAX_DISCOVERED_ENTRIES} entry limit"
                )));
            }
            entries.push(entry?);
        }
        entries.sort_by_key(|entry| entry.file_name());

        for entry in entries.into_iter().rev() {
            let path = entry.path();
            let file_type = entry.file_type()?;
            if file_type.is_symlink() || is_excluded(&path, exclusions) {
                continue;
            }
            if file_type.is_dir() {
                let name = entry.file_name();
                if DEFAULT_EXCLUDED_DIRS
                    .iter()
                    .any(|excluded| name == *excluded)
                {
                    continue;
                }
                pending.push(path);
            } else if file_type.is_file() && is_supported(&path) {
                files.push(path);
            }
        }
    }

    files.sort();
    Ok(files)
}

pub(crate) fn discover_files_in_workspace(
    workspace: &Workspace,
    target: &Path,
    exclusions: &[PathBuf],
) -> io::Result<Vec<PathBuf>> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        discover_files_anchored(workspace, target, exclusions)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = workspace;
        discover_files(target, exclusions)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn discover_files_anchored(
    workspace: &Workspace,
    target: &Path,
    exclusions: &[PathBuf],
) -> io::Result<Vec<PathBuf>> {
    let target_relative = workspace.relative_path(target)?;
    let target_kind = if target_relative.as_os_str().is_empty() {
        UnixEntryKind::Directory
    } else {
        let parent = target_relative.parent().unwrap_or_else(|| Path::new(""));
        let parent_handle = match workspace.open_unix_directory_relative(parent) {
            Ok(handle) => handle,
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(libc::ELOOP) =>
            {
                return Ok(Vec::new());
            }
            Err(error) => return Err(error),
        };
        let name = target_relative.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "target path must identify an entry",
            )
        })?;
        match Workspace::classify_unix_child(&parent_handle, name) {
            Ok(kind) => kind,
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(libc::ELOOP) =>
            {
                return Ok(Vec::new());
            }
            Err(error) => return Err(error),
        }
    };

    match target_kind {
        UnixEntryKind::RegularFile => {
            return Ok(
                if is_supported(target) && !is_excluded(target, exclusions) {
                    vec![target.to_path_buf()]
                } else {
                    Vec::new()
                },
            );
        }
        UnixEntryKind::Symlink | UnixEntryKind::Other => return Ok(Vec::new()),
        UnixEntryKind::Directory => {}
    }
    if target.file_name().is_some_and(|name| {
        DEFAULT_EXCLUDED_DIRS
            .iter()
            .any(|excluded| name == *excluded)
    }) {
        return Ok(Vec::new());
    }

    let mut pending = vec![target_relative.clone()];
    let mut files = Vec::new();
    let mut visited_entries = 0usize;

    while let Some(directory_relative) = pending.pop() {
        let directory = workspace.open_unix_directory_relative(&directory_relative)?;
        let remaining_entries = MAX_DISCOVERED_ENTRIES.saturating_sub(visited_entries);
        let names = workspace.read_unix_directory_names(&directory, remaining_entries)?;
        visited_entries += names.len();

        for name in names.into_iter().rev() {
            let child_relative = directory_relative.join(&name);
            let display_relative = child_relative
                .strip_prefix(&target_relative)
                .unwrap_or(&child_relative);
            let path = target.join(display_relative);
            if is_excluded(&path, exclusions) {
                continue;
            }

            match Workspace::classify_unix_child(&directory, &name) {
                Ok(UnixEntryKind::Directory) => {
                    if DEFAULT_EXCLUDED_DIRS
                        .iter()
                        .any(|excluded| name == *excluded)
                    {
                        continue;
                    }
                    match Workspace::open_unix_child(&directory, &name, true) {
                        Ok(_child_directory) => pending.push(child_relative),
                        Err(error)
                            if error.kind() == io::ErrorKind::NotFound
                                || error.raw_os_error() == Some(libc::ELOOP)
                                || error.kind() == io::ErrorKind::NotADirectory =>
                        {
                            continue;
                        }
                        Err(error) => return Err(error),
                    }
                }
                Ok(UnixEntryKind::RegularFile) if is_supported(&path) => files.push(path),
                Ok(UnixEntryKind::RegularFile | UnixEntryKind::Symlink | UnixEntryKind::Other) => {}
                Err(error)
                    if error.kind() == io::ErrorKind::NotFound
                        || error.raw_os_error() == Some(libc::ELOOP) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
    }

    files.sort();
    Ok(files)
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn anchored_discovery_does_not_follow_symlinked_directories() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("src")).unwrap();
        fs::write(root.path().join("src/lib.rs"), "pub fn safe() {}").unwrap();
        fs::write(outside.path().join("secret.rs"), "pub fn secret() {}").unwrap();
        symlink(outside.path(), root.path().join("escape")).unwrap();

        let workspace = Workspace::open(root.path()).unwrap();
        let files = discover_files_in_workspace(&workspace, root.path(), &[]).unwrap();

        assert_eq!(files, vec![root.path().join("src/lib.rs")]);
    }

    #[test]
    fn read_after_discovery_rejects_a_replaced_directory_component() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let source_directory = root.path().join("src");
        let moved_directory = root.path().join("src-original");
        fs::create_dir(&source_directory).unwrap();
        fs::write(source_directory.join("lib.rs"), "pub fn inside() {}").unwrap();
        fs::write(outside.path().join("lib.rs"), "pub fn outside() {}").unwrap();

        let workspace = Workspace::open(root.path()).unwrap();
        let discovered = discover_files_in_workspace(&workspace, root.path(), &[]).unwrap();
        assert_eq!(discovered, vec![source_directory.join("lib.rs")]);

        // Model a hostile path replacement after discovery but before the
        // analyzer opens the discovered name.
        fs::rename(&source_directory, &moved_directory).unwrap();
        symlink(outside.path(), &source_directory).unwrap();

        let error = workspace.read_to_string(&discovered[0]).unwrap_err();
        assert!(
            error.raw_os_error() == Some(libc::ELOOP)
                || error.kind() == io::ErrorKind::NotFound
                || error.kind() == io::ErrorKind::NotADirectory,
            "expected the replaced directory component to be refused, got: {error}"
        );
        assert_eq!(
            fs::read_to_string(moved_directory.join("lib.rs")).unwrap(),
            "pub fn inside() {}"
        );
        assert_eq!(
            fs::read_to_string(outside.path().join("lib.rs")).unwrap(),
            "pub fn outside() {}"
        );
    }

    #[test]
    fn anchored_discovery_ignores_fifo_entries_without_blocking() {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};

        let root = tempfile::tempdir().unwrap();
        let fifo = root.path().join("pipe.rs");
        let fifo_name = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: fifo_name is NUL-terminated and points inside the private
        // temporary directory owned by this test.
        let result = unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) };
        assert_eq!(result, 0, "mkfifo failed: {}", io::Error::last_os_error());

        let workspace = Workspace::open(root.path()).unwrap();
        let files = discover_files_in_workspace(&workspace, root.path(), &[]).unwrap();

        assert!(files.is_empty());
    }
}

fn is_supported(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| {
            extension.eq_ignore_ascii_case("rs")
                || extension.eq_ignore_ascii_case("md")
                || extension.eq_ignore_ascii_case("markdown")
        })
        .unwrap_or(false)
}

fn is_excluded(path: &Path, exclusions: &[PathBuf]) -> bool {
    exclusions.iter().any(|excluded| {
        if excluded.is_absolute() {
            path.starts_with(excluded)
        } else {
            path.ends_with(excluded)
                || path
                    .components()
                    .any(|component| component.as_os_str() == excluded.as_os_str())
        }
    })
}
