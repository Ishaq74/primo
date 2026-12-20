use std::{
    fs, io,
    path::{Path, PathBuf},
};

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
