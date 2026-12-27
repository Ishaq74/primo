//! Validated, deterministic mount inputs for the Linux sandbox.
//!
//! This module owns pinned source directory handles and constructs the matching
//! Bubblewrap bind-fd arguments. It does not launch Bubblewrap or enforce
//! namespaces, network, process and resource controls; those remain mandatory
//! before the backend may advertise any sandbox capability.

use std::{
    ffi::OsString,
    fs::{self, File},
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path, PathBuf},
};

use crate::workspace::Workspace;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MountAccess {
    ReadOnly,
    ReadWrite,
}

#[derive(Debug)]
pub(crate) struct BindMount {
    source: PathBuf,
    destination: PathBuf,
    access: MountAccess,
    source_handle: File,
}

impl BindMount {
    pub(crate) fn source(&self) -> &Path {
        &self.source
    }

    pub(crate) fn destination(&self) -> &Path {
        &self.destination
    }

    pub(crate) fn access(&self) -> MountAccess {
        self.access
    }

    pub(crate) fn source_handle(&self) -> &File {
        &self.source_handle
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MountPlanError {
    RelativeSource,
    RelativeDestination,
    InvalidSourcePath,
    InvalidDestination,
    SourceIsSymlink,
    SourceIsNotDirectory,
    SourceUnavailable(String),
    SourceConflict(PathBuf),
    DestinationConflict(PathBuf),
    PathOutsideMount(PathBuf),
}

#[derive(Debug, Default)]
pub(crate) struct MountPlan {
    mounts: Vec<BindMount>,
}

impl MountPlan {
    /// Add one directory bind after validating its source and sandbox target.
    ///
    /// Sources are canonicalized and opened without following symlinks. The
    /// plan retains the opened directory object, so later path replacement
    /// cannot retarget the source passed to Bubblewrap.
    pub(crate) fn add(
        &mut self,
        source: &Path,
        destination: &Path,
        access: MountAccess,
    ) -> Result<(), MountPlanError> {
        if !source.is_absolute() {
            return Err(MountPlanError::RelativeSource);
        }
        if !destination.is_absolute() {
            return Err(MountPlanError::RelativeDestination);
        }
        if !is_clean_destination(destination) {
            return Err(MountPlanError::InvalidDestination);
        }

        if source.components().any(|component| {
            matches!(
                component,
                Component::CurDir | Component::ParentDir | Component::Prefix(_)
            )
        }) {
            return Err(MountPlanError::InvalidSourcePath);
        }

        // Open first: the live descriptor pins the selected object while the
        // subsequent path checks verify that the spelling still names it.
        let source_handle = match Workspace::open_unix_directory_absolute(source) {
            Ok(handle) => handle,
            Err(error) => {
                return match validate_source_directory(source) {
                    Err(validation_error) => Err(validation_error),
                    Ok(_) => Err(MountPlanError::SourceUnavailable(error.to_string())),
                };
            }
        };
        let (source, expected_metadata) = validate_source_directory(source)?;
        ensure_handle_matches_path(&source_handle, &expected_metadata)?;

        self.add_validated(source, source_handle, destination, access)
    }

    /// Pin a workspace-relative directory and add it as a mount source.
    pub(crate) fn add_workspace_directory(
        &mut self,
        workspace: &Workspace,
        relative_source: &Path,
        destination: &Path,
        access: MountAccess,
    ) -> Result<(), MountPlanError> {
        let source = workspace.canonical_root_path().join(relative_source);
        let source_handle = workspace
            .open_unix_directory_relative(relative_source)
            .map_err(|error| MountPlanError::SourceUnavailable(error.to_string()))?;
        self.add_pinned(&source, source_handle, destination, access)
    }

    /// Add a source already pinned by Workspace. The path is checked against
    /// the opened object before the handle is retained by the plan.
    pub(crate) fn add_pinned(
        &mut self,
        source: &Path,
        source_handle: File,
        destination: &Path,
        access: MountAccess,
    ) -> Result<(), MountPlanError> {
        if !source.is_absolute() {
            return Err(MountPlanError::RelativeSource);
        }
        if !destination.is_absolute() {
            return Err(MountPlanError::RelativeDestination);
        }
        if !is_clean_destination(destination) {
            return Err(MountPlanError::InvalidDestination);
        }

        let (source, expected_metadata) = validate_source_directory(source)?;
        ensure_handle_matches_path(&source_handle, &expected_metadata)?;
        self.add_validated(source, source_handle, destination, access)
    }

    fn add_validated(
        &mut self,
        source: PathBuf,
        source_handle: File,
        destination: &Path,
        access: MountAccess,
    ) -> Result<(), MountPlanError> {
        let source_metadata = source_handle
            .metadata()
            .map_err(|error| MountPlanError::SourceUnavailable(error.to_string()))?;
        for existing in &self.mounts {
            let existing_metadata = existing
                .source_handle
                .metadata()
                .map_err(|error| MountPlanError::SourceUnavailable(error.to_string()))?;
            if (source_metadata.dev() == existing_metadata.dev()
                && source_metadata.ino() == existing_metadata.ino())
                || source == existing.source
                || source.starts_with(&existing.source)
                || existing.source.starts_with(&source)
            {
                return Err(MountPlanError::SourceConflict(existing.source.clone()));
            }

            if destination == existing.destination
                || destination.starts_with(&existing.destination)
                || existing.destination.starts_with(destination)
            {
                return Err(MountPlanError::DestinationConflict(
                    existing.destination.clone(),
                ));
            }
        }

        self.mounts.push(BindMount {
            source,
            destination: destination.to_path_buf(),
            access,
            source_handle,
        });
        self.mounts
            .sort_by(|left, right| left.destination.cmp(&right.destination));
        Ok(())
    }

    /// Build deterministic Bubblewrap bind-fd arguments and the matching
    /// descriptor allowlist. Both vectors follow the same destination order.
    pub(crate) fn bubblewrap_arguments(&self) -> (Vec<OsString>, Vec<&File>) {
        let mut arguments = Vec::with_capacity(self.mounts.len() * 3);
        let mut handles = Vec::with_capacity(self.mounts.len());

        for mount in &self.mounts {
            arguments.push(OsString::from(match mount.access {
                MountAccess::ReadOnly => "--ro-bind-fd",
                MountAccess::ReadWrite => "--bind-fd",
            }));
            arguments.push(OsString::from(mount.source_handle.as_raw_fd().to_string()));
            arguments.push(mount.destination.as_os_str().to_os_string());
            handles.push(&mount.source_handle);
        }

        (arguments, handles)
    }

    pub(crate) fn mounts(&self) -> &[BindMount] {
        &self.mounts
    }

    /// Translate an existing host path into the destination of its declared
    /// mount. Canonicalization prevents lexical prefixes and symlinks from
    /// smuggling a path from outside the mounted source tree.
    pub(crate) fn map_path(&self, host_path: &Path) -> Result<PathBuf, MountPlanError> {
        let canonical = fs::canonicalize(host_path)
            .map_err(|error| MountPlanError::SourceUnavailable(error.to_string()))?;
        let mount = self
            .mounts
            .iter()
            .find(|mount| canonical.starts_with(&mount.source))
            .ok_or_else(|| MountPlanError::PathOutsideMount(canonical.clone()))?;
        let relative = canonical
            .strip_prefix(&mount.source)
            .map_err(|_| MountPlanError::PathOutsideMount(canonical.clone()))?;
        Ok(mount.destination.join(relative))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.mounts.is_empty()
    }
}

fn validate_source_directory(
    source: &Path,
) -> Result<(PathBuf, fs::Metadata), MountPlanError> {
    let mut current = PathBuf::new();
    let mut final_metadata = None;
    let mut has_name = false;

    for component in source.components() {
        match component {
            Component::RootDir => current.push(Path::new("/")),
            Component::Normal(name) => {
                current.push(name);
                has_name = true;
            }
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(MountPlanError::InvalidSourcePath);
            }
        }

        let metadata = fs::symlink_metadata(&current)
            .map_err(|error| MountPlanError::SourceUnavailable(error.to_string()))?;
        if metadata.file_type().is_symlink() {
            return Err(MountPlanError::SourceIsSymlink);
        }
        if !metadata.is_dir() {
            return Err(MountPlanError::SourceIsNotDirectory);
        }
        final_metadata = Some(metadata);
    }

    if !has_name {
        return Err(MountPlanError::InvalidSourcePath);
    }

    let metadata = final_metadata.ok_or(MountPlanError::InvalidSourcePath)?;
    let canonical = fs::canonicalize(source)
        .map_err(|error| MountPlanError::SourceUnavailable(error.to_string()))?;
    let canonical_metadata = fs::metadata(&canonical)
        .map_err(|error| MountPlanError::SourceUnavailable(error.to_string()))?;
    ensure_handle_matches_path_metadata(&canonical_metadata, &metadata)?;
    Ok((canonical, metadata))
}

fn ensure_handle_matches_path(
    handle: &File,
    expected: &fs::Metadata,
) -> Result<(), MountPlanError> {
    let actual = handle
        .metadata()
        .map_err(|error| MountPlanError::SourceUnavailable(error.to_string()))?;
    ensure_handle_matches_path_metadata(&actual, expected)
}

fn ensure_handle_matches_path_metadata(
    actual: &fs::Metadata,
    expected: &fs::Metadata,
) -> Result<(), MountPlanError> {
    if actual.dev() != expected.dev() || actual.ino() != expected.ino() {
        return Err(MountPlanError::SourceUnavailable(
            "source directory changed while it was being pinned".to_owned(),
        ));
    }
    Ok(())
}

fn is_clean_destination(path: &Path) -> bool {
    let bytes = path.as_os_str().as_bytes();
    if bytes.windows(2).any(|window| window == b"//")
        || bytes.windows(3).any(|window| window == b"/./")
        || bytes.ends_with(b"/.")
        || bytes.ends_with(b"/..")
    {
        return false;
    }

    let mut components = path.components();
    if !matches!(components.next(), Some(Component::RootDir)) {
        return false;
    }

    let mut has_name = false;
    for component in components {
        match component {
            Component::Normal(_) => has_name = true,
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => {
                return false;
            }
        }
    }
    has_name
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        ffi::OsStr,
        fs,
        io::Read,
        os::{fd::AsRawFd, unix::fs::symlink},
    };

    #[test]
    fn stores_canonical_sources_in_stable_destination_order() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let mut plan = MountPlan::default();

        plan.add(
            second.path(),
            Path::new("/toolchain"),
            MountAccess::ReadOnly,
        )
        .unwrap();
        plan.add(first.path(), Path::new("/workspace"), MountAccess::ReadOnly)
            .unwrap();

        assert_eq!(plan.mounts().len(), 2);
        assert_eq!(plan.mounts()[0].destination(), Path::new("/toolchain"));
        assert_eq!(plan.mounts()[1].destination(), Path::new("/workspace"));
        assert_eq!(
            plan.mounts()[1].source(),
            fs::canonicalize(first.path()).unwrap()
        );
        assert_eq!(plan.mounts()[0].access(), MountAccess::ReadOnly);
    }

    #[test]
    fn pinned_source_survives_path_replacement_and_arguments_use_its_fd() {
        let parent = tempfile::tempdir().unwrap();
        let source = parent.path().join("source");
        let renamed_source = parent.path().join("pinned-source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("marker"), "original").unwrap();

        let writable_source = tempfile::tempdir().unwrap();
        let mut plan = MountPlan::default();
        plan.add(&source, Path::new("/workspace"), MountAccess::ReadOnly)
            .unwrap();
        plan.add(
            writable_source.path(),
            Path::new("/z-output"),
            MountAccess::ReadWrite,
        )
        .unwrap();

        fs::rename(&source, &renamed_source).unwrap();
        fs::create_dir(&source).unwrap();
        fs::write(source.join("marker"), "replacement").unwrap();

        let mut marker = Workspace::open_unix_child(
            plan.mounts()[0].source_handle(),
            OsStr::new("marker"),
            false,
        )
        .unwrap();
        let mut contents = String::new();
        marker.read_to_string(&mut contents).unwrap();
        assert_eq!(contents, "original");
        assert_eq!(
            fs::read_to_string(source.join("marker")).unwrap(),
            "replacement"
        );

        let (arguments, handles) = plan.bubblewrap_arguments();
        assert_eq!(handles.len(), 2);
        assert_eq!(arguments[0], OsString::from("--ro-bind-fd"));
        assert_eq!(
            arguments[1],
            OsString::from(handles[0].as_raw_fd().to_string())
        );
        assert_eq!(arguments[2], OsString::from("/workspace"));
        assert_eq!(arguments[3], OsString::from("--bind-fd"));
        assert_eq!(
            arguments[4],
            OsString::from(handles[1].as_raw_fd().to_string())
        );
        assert_eq!(arguments[5], OsString::from("/z-output"));
    }

    #[test]
    fn mount_plan_accepts_a_handle_from_the_existing_workspace() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("marker"), "workspace").unwrap();

        let workspace = Workspace::open(directory.path()).unwrap();
        let mut plan = MountPlan::default();
        plan.add_workspace_directory(
            &workspace,
            Path::new(""),
            Path::new("/workspace"),
            MountAccess::ReadOnly,
        )
        .unwrap();

        let mut marker = Workspace::open_unix_child(
            plan.mounts()[0].source_handle(),
            OsStr::new("marker"),
            false,
        )
        .unwrap();
        let mut contents = String::new();
        marker.read_to_string(&mut contents).unwrap();
        assert_eq!(contents, "workspace");
    }

    #[test]
    fn pinned_workspace_handle_must_still_match_its_source_path() {
        let parent = tempfile::tempdir().unwrap();
        let source = parent.path().join("workspace");
        let renamed_source = parent.path().join("pinned-workspace");
        fs::create_dir(&source).unwrap();

        let workspace = Workspace::open(&source).unwrap();
        let source_path = workspace.canonical_root_path().to_path_buf();
        let handle = workspace
            .open_unix_directory_relative(Path::new(""))
            .unwrap();

        fs::rename(&source, &renamed_source).unwrap();
        fs::create_dir(&source).unwrap();

        let mut plan = MountPlan::default();
        assert!(matches!(
            plan.add_pinned(
                &source_path,
                handle,
                Path::new("/workspace"),
                MountAccess::ReadOnly
            ),
            Err(MountPlanError::SourceUnavailable(_))
        ));
    }

    #[test]
    fn mount_plan_rejects_duplicate_directory_inode_handles() {
        let directory = tempfile::tempdir().unwrap();
        let handle = Workspace::open_unix_directory_absolute(directory.path()).unwrap();
        let duplicate = handle.try_clone().unwrap();
        let mut plan = MountPlan::default();

        plan.add_pinned(
            directory.path(),
            handle,
            Path::new("/first"),
            MountAccess::ReadOnly,
        )
        .unwrap();
        assert!(matches!(
            plan.add_pinned(
                directory.path(),
                duplicate,
                Path::new("/second"),
                MountAccess::ReadWrite,
            ),
            Err(MountPlanError::SourceConflict(_))
        ));
    }

    #[test]
    fn rejects_relative_source_and_destination_paths() {
        let directory = tempfile::tempdir().unwrap();
        let mut plan = MountPlan::default();

        assert_eq!(
            plan.add(
                Path::new("relative"),
                Path::new("/workspace"),
                MountAccess::ReadOnly,
            ),
            Err(MountPlanError::RelativeSource)
        );
        assert_eq!(
            plan.add(
                directory.path(),
                Path::new("workspace"),
                MountAccess::ReadOnly,
            ),
            Err(MountPlanError::RelativeDestination)
        );
    }

    #[test]
    fn rejects_root_as_a_mount_source() {
        let mut plan = MountPlan::default();

        assert_eq!(
            plan.add(Path::new("/"), Path::new("/host"), MountAccess::ReadOnly),
            Err(MountPlanError::InvalidSourcePath)
        );
    }

    #[test]
    fn rejects_symlink_and_non_directory_sources() {
        let parent = tempfile::tempdir().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let link = parent.path().join("link");
        symlink(directory.path(), &link).unwrap();
        let file = parent.path().join("file");
        fs::write(&file, "not a directory").unwrap();
        let mut plan = MountPlan::default();

        assert_eq!(
            plan.add(&link, Path::new("/workspace"), MountAccess::ReadOnly),
            Err(MountPlanError::SourceIsSymlink)
        );
        assert_eq!(
            plan.add(&file, Path::new("/workspace"), MountAccess::ReadOnly),
            Err(MountPlanError::SourceIsNotDirectory)
        );
    }

    #[test]
    fn rejects_symlinked_ancestor_components() {
        let parent = tempfile::tempdir().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let child = directory.path().join("child");
        fs::create_dir(&child).unwrap();
        let link = parent.path().join("linked-parent");
        symlink(directory.path(), &link).unwrap();
        let source = link.join("child");

        let mut plan = MountPlan::default();
        assert_eq!(
            plan.add(&source, Path::new("/workspace"), MountAccess::ReadOnly),
            Err(MountPlanError::SourceIsSymlink)
        );
    }

    #[test]
    fn rejects_destination_traversal_and_root_mounts() {
        let directory = tempfile::tempdir().unwrap();
        let mut plan = MountPlan::default();

        for destination in ["/", "/workspace/../host", "/workspace/./src"] {
            assert_eq!(
                plan.add(
                    directory.path(),
                    Path::new(destination),
                    MountAccess::ReadOnly,
                ),
                Err(MountPlanError::InvalidDestination)
            );
        }
    }

    #[test]
    fn rejects_duplicate_and_nested_destinations() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let mut plan = MountPlan::default();
        plan.add(first.path(), Path::new("/workspace"), MountAccess::ReadOnly)
            .unwrap();

        assert_eq!(
            plan.add(
                second.path(),
                Path::new("/workspace"),
                MountAccess::ReadWrite,
            ),
            Err(MountPlanError::DestinationConflict(PathBuf::from(
                "/workspace"
            )))
        );
        assert_eq!(
            plan.add(
                second.path(),
                Path::new("/workspace/target"),
                MountAccess::ReadWrite,
            ),
            Err(MountPlanError::DestinationConflict(PathBuf::from(
                "/workspace"
            )))
        );
        assert_eq!(
            plan.add(second.path(), Path::new("/"), MountAccess::ReadWrite,),
            Err(MountPlanError::InvalidDestination)
        );
    }

    #[test]
    fn rejects_overlapping_sources_even_when_destinations_are_separate() {
        let workspace = tempfile::tempdir().unwrap();
        let target = workspace.path().join("target");
        fs::create_dir(&target).unwrap();
        let mut plan = MountPlan::default();

        plan.add(
            workspace.path(),
            Path::new("/workspace"),
            MountAccess::ReadOnly,
        )
        .unwrap();

        assert_eq!(
            plan.add(&target, Path::new("/build-target"), MountAccess::ReadWrite),
            Err(MountPlanError::SourceConflict(
                fs::canonicalize(workspace.path()).unwrap()
            ))
        );
    }

    #[test]
    fn maps_only_canonical_paths_inside_declared_mounts() {
        let workspace = tempfile::tempdir().unwrap();
        let source = workspace.path().join("src");
        fs::create_dir(&source).unwrap();
        let manifest = source.join("lib.rs");
        fs::write(&manifest, "pub fn example() {}").unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("secret.txt");
        fs::write(&outside_file, "secret").unwrap();

        let mut plan = MountPlan::default();
        plan.add(
            workspace.path(),
            Path::new("/workspace"),
            MountAccess::ReadOnly,
        )
        .unwrap();

        assert_eq!(
            plan.map_path(&manifest).unwrap(),
            Path::new("/workspace/src/lib.rs")
        );
        assert_eq!(
            plan.map_path(&outside_file),
            Err(MountPlanError::PathOutsideMount(
                fs::canonicalize(&outside_file).unwrap()
            ))
        );
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_paths_that_resolve_outside_a_declared_mount() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.txt");
        fs::write(&secret, "secret").unwrap();
        let link = workspace.path().join("escape");
        symlink(&secret, &link).unwrap();

        let mut plan = MountPlan::default();
        plan.add(
            workspace.path(),
            Path::new("/workspace"),
            MountAccess::ReadOnly,
        )
        .unwrap();

        assert_eq!(
            plan.map_path(&link),
            Err(MountPlanError::PathOutsideMount(
                fs::canonicalize(&secret).unwrap()
            ))
        );
    }

    #[test]
    fn permits_separate_read_only_inputs_and_writable_output() {
        let workspace = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let mut plan = MountPlan::default();

        plan.add(
            workspace.path(),
            Path::new("/workspace"),
            MountAccess::ReadOnly,
        )
        .unwrap();
        plan.add(
            target.path(),
            Path::new("/build-target"),
            MountAccess::ReadWrite,
        )
        .unwrap();

        assert_eq!(plan.mounts().len(), 2);
        let workspace_mount = plan
            .mounts()
            .iter()
            .find(|mount| mount.destination() == Path::new("/workspace"))
            .unwrap();
        let target_mount = plan
            .mounts()
            .iter()
            .find(|mount| mount.destination() == Path::new("/build-target"))
            .unwrap();
        assert_eq!(workspace_mount.access(), MountAccess::ReadOnly);
        assert_eq!(target_mount.access(), MountAccess::ReadWrite);
        assert!(!plan.is_empty());
    }
}
