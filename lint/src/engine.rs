use crate::{
    custom::{self, CustomRule},
    discovery::discover_files_in_workspace,
    execution::{CancellationToken, ExecutionBroker},
    limits::MAX_DIAGNOSTICS_PER_ANALYZER,
    markdown,
    model::{
        source_fingerprint, AnalyzerResult, AnalyzerStatus, Diagnostic, FixSafety, LintError,
        LintReport, Severity, TextEdit,
    },
    rules::find_rule,
    rust,
    security::{BackendCapabilities, ExecutionPermission, ExternalOperation, SecurityPolicy},
    workspace::Workspace,
};
#[cfg(unix)]
use crate::{limits::MAX_FIX_BACKUP_BYTES, workspace::FileIdentity};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::{fs, io::Write};

#[cfg(not(unix))]
use std::{
    fs::{self, OpenOptions},
    io::Write,
    sync::atomic::{AtomicU64, Ordering},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    All,
    Rust,
    Markdown,
}

#[derive(Debug, Clone)]
pub struct LintRequest {
    pub target: PathBuf,
    pub selection: Selection,
    pub exclusions: Vec<PathBuf>,
    pub config: Option<PathBuf>,
    pub apply_fixes: bool,
    pub diff: bool,
    /// Trusted policy for external project execution.
    pub security_policy: SecurityPolicy,
    /// Explicit caller permission for external project execution.
    pub execution_permission: ExecutionPermission,
    /// Cancellation handle shared with an external caller when needed.
    pub cancellation: CancellationToken,
    /// Optional per-command Cargo timeout override (1–600 seconds).
    pub cargo_timeout_seconds: Option<u64>,
}

impl LintRequest {
    pub fn new(target: impl Into<PathBuf>) -> Self {
        Self {
            target: target.into(),
            selection: Selection::All,
            exclusions: Vec::new(),
            config: None,
            apply_fixes: false,
            diff: false,
            security_policy: SecurityPolicy::default(),
            execution_permission: ExecutionPermission::Denied,
            cancellation: CancellationToken::new(),
            cargo_timeout_seconds: None,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileConfig {
    exclude: Vec<PathBuf>,
    markdown: AnalyzerConfig,
    rust: AnalyzerConfig,
    rules: RuleConfig,
    #[serde(default)]
    custom_rules: Vec<CustomRule>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RuleConfig {
    disable: Vec<String>,
    severity: BTreeMap<String, Severity>,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct AnalyzerConfig {
    enabled: bool,
}

impl Default for AnalyzerConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

const MAX_FIX_PASSES: usize = 8;

/// Returns the containing directory used to anchor a single-file analysis.
///
/// A bare relative filename has an empty parent ("README.md" -> ""), which
/// must be interpreted as the current directory rather than an empty path.
fn analysis_root_for_file(target: &Path) -> PathBuf {
    target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

pub struct LintEngine;

impl Default for LintEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl LintEngine {
    pub fn new() -> Self {
        Self
    }

    pub fn run(&self, mut request: LintRequest) -> Result<LintReport, LintError> {
        if request.apply_fixes && request.diff {
            return Err(LintError::InvalidOptions(
                "--fix and --diff cannot be used together".to_owned(),
            ));
        }
        // Open the target's parent first, then classify the target relative
        // to that pinned directory handle. Path::exists/is_dir would follow
        // symlinks and introduce a path-based race before Workspace is active.
        let scan_root = if request.target.file_name().is_none() {
            request.target.clone()
        } else {
            analysis_root_for_file(&request.target)
        };
        let parent_workspace = Workspace::open(&scan_root).map_err(|error| {
            LintError::ReadFile {
                path: scan_root.clone(),
                message: format!("could not open analysis workspace: {error}"),
            }
        })?;
        let target_exists = parent_workspace
            .exists(&request.target)
            .map_err(|error| LintError::ReadFile {
                path: request.target.clone(),
                message: format!("could not inspect analysis target: {error}"),
            })?;
        if !target_exists {
            return Err(LintError::InvalidTarget(request.target));
        }
        let workspace = if parent_workspace
            .is_dir(&request.target)
            .map_err(|error| LintError::ReadFile {
                path: request.target.clone(),
                message: format!("could not inspect analysis target: {error}"),
            })?
        {
            Workspace::open(&request.target).map_err(|error| LintError::ReadFile {
                path: request.target.clone(),
                message: format!("could not open analysis workspace: {error}"),
            })?
        } else {
            parent_workspace
        };
        let config = load_config(&request, &workspace)?;
        let policy_timeout_ceiling = request.security_policy.resource_limits().wall_time_seconds;
        let cargo_timeout_seconds = request
            .cargo_timeout_seconds
            .unwrap_or(120)
            .min(policy_timeout_ceiling);
        if !(1..=600).contains(&cargo_timeout_seconds) {
            return Err(LintError::InvalidOptions(
                "Cargo timeout must be between 1 and 600 seconds".to_owned(),
            ));
        }
        if let Err(message) = custom::validate(&config.custom_rules) {
            return Err(LintError::InvalidConfiguration {
                path: request
                    .config
                    .clone()
                    .unwrap_or_else(|| request.target.clone()),
                message,
            });
        }
        request.exclusions.extend(config.exclude);
        let files =
            match discover_files_in_workspace(&workspace, &request.target, &request.exclusions) {
                Ok(files) => files,
                Err(error) => {
                    return Err(LintError::ReadFile {
                        path: request.target.clone(),
                        message: error.to_string(),
                    });
                }
            };

        let selected = files
            .into_iter()
            .filter(|path| match request.selection {
                Selection::All => true,
                Selection::Rust => is_rust(path),
                Selection::Markdown => is_markdown(path),
            })
            .collect::<Vec<_>>();

        if selected.is_empty() {
            return Err(LintError::NoSupportedFiles(request.target));
        }

        let mut analyzers = Vec::new();
        let markdown_files = selected
            .iter()
            .filter(|path| is_markdown(path))
            .collect::<Vec<_>>();
        let rust_files = selected
            .iter()
            .filter(|path| is_rust(path))
            .cloned()
            .collect::<Vec<_>>();

        if request.selection != Selection::Rust {
            if config.markdown.enabled {
                let mut diagnostics = Vec::new();
                let mut incomplete = Vec::new();
                'markdown_files: for path in &markdown_files {
                    match workspace.read_to_string(path) {
                        Ok(source) => {
                            let analysis = markdown::analyze(path, &source, &workspace);
                            for diagnostic in analysis.diagnostics {
                                if diagnostics.len() == MAX_DIAGNOSTICS_PER_ANALYZER {
                                    incomplete.push(format!(
                                        "Markdown analyzer reached the {MAX_DIAGNOSTICS_PER_ANALYZER} diagnostic limit"
                                    ));
                                    break 'markdown_files;
                                }
                                diagnostics.push(diagnostic);
                            }
                            incomplete.extend(analysis.incomplete);
                        }
                        Err(error) => incomplete.push(format!(
                            "could not read Markdown file {}: {error}",
                            path.display()
                        )),
                    }
                }
                analyzers.push(AnalyzerResult {
                    analyzer: "markdown".to_owned(),
                    status: if markdown_files.is_empty() {
                        AnalyzerStatus::NotApplicable
                    } else if incomplete.is_empty() {
                        AnalyzerStatus::Completed
                    } else {
                        AnalyzerStatus::Partial
                    },
                    message: if incomplete.is_empty() {
                        None
                    } else {
                        Some(incomplete.join("; "))
                    },
                    diagnostics,
                });
            } else {
                analyzers.push(AnalyzerResult {
                    analyzer: "markdown".to_owned(),
                    status: AnalyzerStatus::Skipped,
                    message: Some("disabled by configuration".to_owned()),
                    diagnostics: Vec::new(),
                });
            }
        }

        if request.selection != Selection::Markdown {
            if config.rust.enabled {
                let dependency_decision = request.security_policy.authorize(
                    ExternalOperation::DependencyAcquisition,
                    request.execution_permission,
                    &BackendCapabilities::none(),
                );
                let execution_decision = request.security_policy.authorize(
                    ExternalOperation::CargoVerification,
                    request.execution_permission,
                    &BackendCapabilities::none(),
                );
                let broker = ExecutionBroker::system(&request.target);
                analyzers.push(rust::analyze(
                    &rust_files,
                    &workspace,
                    &broker,
                    request.cancellation.clone(),
                    dependency_decision,
                    execution_decision,
                    cargo_timeout_seconds,
                ));
            } else {
                analyzers.push(AnalyzerResult {
                    analyzer: "rust".to_owned(),
                    status: AnalyzerStatus::Skipped,
                    message: Some("disabled by configuration".to_owned()),
                    diagnostics: Vec::new(),
                });
            }
        }

        if !config.custom_rules.is_empty() {
            analyzers.push(custom::analyze(&selected, &config.custom_rules, &workspace));
        }
        apply_rule_overrides(&mut analyzers, &config.rules);
        for analyzer in &mut analyzers {
            analyzer.diagnostics.sort_by(|left, right| {
                left.path
                    .cmp(&right.path)
                    .then_with(|| left.line.cmp(&right.line))
                    .then_with(|| left.column.cmp(&right.column))
                    .then_with(|| left.rule_id.cmp(&right.rule_id))
                    .then_with(|| left.message.cmp(&right.message))
            });
        }
        let mut report = LintReport::from_analyzers(analyzers, 0);
        if request.apply_fixes {
            let mut verification_request = request.clone();
            verification_request.apply_fixes = false;
            verification_request.diff = false;
            let mut total_applied = 0usize;

            // Some corrections reveal additional safe corrections (for example,
            // inserting a missing heading space can make a heading visible to
            // the Markdown parser). Re-analyze after every pass and stop when
            // no more safe edits are available.
            for _ in 0..MAX_FIX_PASSES {
                let applied = apply_safe_fixes(&report.diagnostics, &workspace)?;
                if applied == 0 {
                    report.fixes_applied = total_applied;
                    return Ok(report);
                }
                total_applied += applied;
                report = self.run(verification_request.clone())?;
            }
            report.fixes_applied = total_applied;
            return Ok(report);
        }

        Ok(report)
    }
}

fn load_config(request: &LintRequest, workspace: &Workspace) -> Result<FileConfig, LintError> {
    let selected = if let Some(path) = request.config.clone() {
        let content = read_config_path(&path, workspace).map_err(|error| {
            LintError::InvalidConfiguration {
                path: path.clone(),
                message: error.to_string(),
            }
        })?;
        Some((path, content))
    } else {
        // The workspace was already selected and pinned by LintEngine::run.
        // Reclassifying the original target here would reintroduce a path-based
        // is_dir check and could disagree with the workspace used for analysis.
        let root = workspace.root_path();
        let mut selected = None;
        for path in root
            .ancestors()
            .map(|ancestor| ancestor.join(".primo").join("lint.toml"))
        {
            match read_config_path(&path, workspace) {
                Ok(content) => {
                    selected = Some((path, content));
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(LintError::InvalidConfiguration {
                        path,
                        message: error.to_string(),
                    });
                }
            }
        }
        selected
    };

    let Some((path, content)) = selected else {
        return Ok(FileConfig::default());
    };
    let config: FileConfig =
        toml::from_str(&content).map_err(|error| LintError::InvalidConfiguration {
            path: path.clone(),
            message: error.to_string(),
        })?;
    validate_rule_config(&config.rules, &config.custom_rules, &path)?;
    Ok(config)
}

fn read_config_path(path: &Path, workspace: &Workspace) -> std::io::Result<String> {
    let absolute_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    if absolute_path.strip_prefix(workspace.root_path()).is_ok() {
        return workspace.read_to_string(&absolute_path);
    }

    let parent = absolute_path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = absolute_path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "configuration path must identify a file",
        )
    })?;
    let config_workspace = Workspace::open(parent)?;
    config_workspace.read_to_string(Path::new(file_name))
}

fn validate_rule_config(
    config: &RuleConfig,
    custom_rules: &[CustomRule],
    path: &Path,
) -> Result<(), LintError> {
    for rule in custom_rules {
        let overridden = config
            .severity
            .iter()
            .find(|(id, _)| id.eq_ignore_ascii_case(&rule.id))
            .map(|(_, severity)| *severity);
        if rule.kind == crate::model::FindingKind::Preference
            && (rule.severity == Severity::Error || overridden == Some(Severity::Error))
        {
            return Err(LintError::InvalidConfiguration {
                path: path.to_path_buf(),
                message: format!("preference rule {} cannot use error severity", rule.id),
            });
        }
    }
    for id in config.disable.iter().chain(config.severity.keys()) {
        let is_clippy = id.starts_with("clippy::");
        let is_rustc_code = id.starts_with('E')
            && id.len() == 5
            && id[1..].chars().all(|character| character.is_ascii_digit());
        if find_rule(id).is_none()
            && !custom_rules
                .iter()
                .any(|rule| rule.id.eq_ignore_ascii_case(id))
            && !is_clippy
            && !is_rustc_code
            && id != "RUSTC"
            && id != "RUSTFMT"
            && !id.starts_with("PRIMO_RUST_")
        {
            return Err(LintError::InvalidConfiguration {
                path: path.to_path_buf(),
                message: format!("unknown rule identifier: {id}"),
            });
        }
    }
    Ok(())
}

fn apply_rule_overrides(analyzers: &mut [AnalyzerResult], config: &RuleConfig) {
    for analyzer in analyzers {
        analyzer.diagnostics.retain(|diagnostic| {
            !config
                .disable
                .iter()
                .any(|id| id.eq_ignore_ascii_case(&diagnostic.rule_id))
        });
        for diagnostic in &mut analyzer.diagnostics {
            if let Some((_, severity)) = config
                .severity
                .iter()
                .find(|(id, _)| id.eq_ignore_ascii_case(&diagnostic.rule_id))
            {
                diagnostic.severity = *severity;
            }
        }
    }
}

fn is_rust(path: &Path) -> bool {
    path.extension()
        .and_then(|value| value.to_str())
        .is_some_and(|value| value.eq_ignore_ascii_case("rs"))
}

fn is_markdown(path: &Path) -> bool {
    path.extension()
        .and_then(|value| value.to_str())
        .is_some_and(|value| {
            value.eq_ignore_ascii_case("md") || value.eq_ignore_ascii_case("markdown")
        })
}

fn apply_safe_fixes(diagnostics: &[Diagnostic], workspace: &Workspace) -> Result<usize, LintError> {
    let mut edits_by_path: BTreeMap<PathBuf, (String, Vec<TextEdit>)> = BTreeMap::new();
    for diagnostic in diagnostics {
        if let Some(fix) = &diagnostic.fix {
            if fix.safety == FixSafety::SafeAutomatic {
                let entry = edits_by_path
                    .entry(fix.path.clone())
                    .or_insert_with(|| (fix.source_fingerprint.clone(), Vec::new()));
                if entry.0 != fix.source_fingerprint {
                    return Err(LintError::FixApplication(format!(
                        "inconsistent source snapshots for {}",
                        fix.path.display()
                    )));
                }
                entry.1.extend(fix.edits.clone());
            }
        }
    }

    let mut staged = Vec::new();
    for (path, (expected_fingerprint, mut edits)) in edits_by_path {
        let original = workspace.read_to_string(&path).map_err(|error| {
            LintError::FixApplication(format!(
                "cannot securely read {} before applying fixes: {error}",
                path.display()
            ))
        })?;
        if source_fingerprint(&original) != expected_fingerprint {
            return Err(LintError::FixApplication(format!(
                "source changed since analysis: {}",
                path.display()
            )));
        }
        edits.sort_by_key(|edit| (edit.start, edit.end));
        edits.dedup();

        let mut previous_end = 0;
        let mut previous_start = None;
        for edit in &edits {
            if edit.start > edit.end
                || edit.end > original.len()
                || !original.is_char_boundary(edit.start)
                || !original.is_char_boundary(edit.end)
                || edit.start < previous_end
                || previous_start == Some(edit.start)
            {
                return Err(LintError::FixApplication(format!(
                    "invalid or overlapping edit in {}",
                    path.display()
                )));
            }
            if original.get(edit.start..edit.end) != Some(edit.expected.as_str()) {
                return Err(LintError::FixApplication(format!(
                    "source changed since analysis: {}",
                    path.display()
                )));
            }
            previous_end = edit.end;
            previous_start = Some(edit.start);
        }

        let mut updated = original.clone();
        for edit in edits.iter().rev() {
            updated.replace_range(edit.start..edit.end, &edit.replacement);
        }
        staged.push((path, original, updated, edits.len()));
    }

    #[cfg(unix)]
    {
        commit_staged_fixes(staged, workspace)
    }
    #[cfg(not(unix))]
    {
        let _ = workspace;
        commit_staged_fixes(staged)
    }
}

#[cfg(unix)]
fn next_fix_backup_size(current: u64, next_bytes: usize) -> Option<u64> {
    let next_bytes = u64::try_from(next_bytes).ok()?;
    let total = current.checked_add(next_bytes)?;
    (total <= MAX_FIX_BACKUP_BYTES).then_some(total)
}

#[cfg(unix)]
fn encode_recovery_path(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = path.as_os_str().as_bytes();
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

#[cfg(unix)]
fn write_fix_recovery_manifest(
    backup_directory: &Path,
    backup_root: &Path,
    workspace: &Workspace,
    backup_paths: &[(PathBuf, PathBuf)],
) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let manifest_path = backup_directory.join("manifest.tsv");
    let mut manifest = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(manifest_path)?;
    writeln!(manifest, "PRIMO_FIX_RECOVERY\t1")?;
    writeln!(
        manifest,
        "workspace\t{}",
        encode_recovery_path(workspace.root_path())
    )?;

    for (source_path, backup_path) in backup_paths {
        let relative = workspace.relative_path(source_path)?;
        let backup_relative = backup_path.strip_prefix(backup_root).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "recovery copy is outside the recovery files directory",
            )
        })?;
        if relative != backup_relative {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "recovery copy path does not match its workspace source",
            ));
        }
        let size = fs::metadata(backup_path)?.len();
        writeln!(
            manifest,
            "file\t{}\t{}\t{size}",
            encode_recovery_path(&relative),
            encode_recovery_path(backup_relative)
        )?;
    }

    // Sync the manifest contents before the first workspace write. Directory
    // entry durability is not claimed across power loss on every filesystem.
    manifest.sync_all()?;
    Ok(())
}

#[cfg(all(test, unix))]
mod recovery_manifest_tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn manifest_maps_non_utf8_workspace_paths_to_recovery_files() {
        let workspace_root = tempfile::tempdir().unwrap();
        let recovery_root = tempfile::tempdir().unwrap();
        let backup_root = recovery_root.path().join("files");
        fs::create_dir(&backup_root).unwrap();

        let filename = std::ffi::OsString::from_vec(b"source-\xff.rs".to_vec());
        let source_path = workspace_root.path().join(filename);
        fs::write(&source_path, "original").unwrap();
        let workspace = Workspace::open(workspace_root.path()).unwrap();
        let relative = workspace.relative_path(&source_path).unwrap();
        let backup_path = backup_root.join(&relative);
        fs::write(&backup_path, "original").unwrap();

        write_fix_recovery_manifest(
            recovery_root.path(),
            &backup_root,
            &workspace,
            &[(source_path, backup_path)],
        )
        .unwrap();

        let manifest = fs::read_to_string(recovery_root.path().join("manifest.tsv")).unwrap();
        let encoded = encode_recovery_path(&relative);
        assert!(manifest.starts_with("PRIMO_FIX_RECOVERY\t1\n"));
        assert!(manifest.contains(&format!("file\t{encoded}\t{encoded}\t8")));
    }
}

#[cfg(unix)]
fn commit_staged_fixes(
    staged: Vec<(PathBuf, String, String, usize)>,
    workspace: &Workspace,
) -> Result<usize, LintError> {
    commit_staged_fixes_with_hook(staged, workspace, |_| {})
}

#[cfg(unix)]
fn commit_staged_fixes_with_hook<F>(
    staged: Vec<(PathBuf, String, String, usize)>,
    workspace: &Workspace,
    mut after_replace: F,
) -> Result<usize, LintError>
where
    F: FnMut(&Path),
{
    let count = staged.iter().map(|(_, _, _, edits)| *edits).sum();
    let backup_directory = tempfile::Builder::new()
        .prefix("primo-fix-backup-")
        .tempdir()
        .map_err(|error| {
            LintError::FixApplication(format!(
                "cannot create private fix backup directory: {error}"
            ))
        })?;
    let backup_root = backup_directory.path().join("files");
    let mut backup_paths = Vec::with_capacity(staged.len());
    let mut total_backup_bytes = 0_u64;

    // Prepare all snapshots and their recovery map before the first workspace
    // write. If preparation fails, explicitly close the partial directory so
    // a cleanup failure can be reported with its exact location.
    let prepare_result = (|| -> Result<(), LintError> {
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700).create(&backup_root).map_err(|error| {
                LintError::FixApplication(format!(
                    "cannot create private recovery files directory: {error}"
                ))
            })?;
        }

        for (path, original, _, _) in &staged {
            total_backup_bytes =
                next_fix_backup_size(total_backup_bytes, original.len()).ok_or_else(|| {
                    LintError::FixApplication(format!(
                        "recovery snapshots exceed the {} MiB transaction limit",
                        MAX_FIX_BACKUP_BYTES / (1024 * 1024)
                    ))
                })?;
            let relative = workspace.relative_path(path).map_err(|error| {
                LintError::FixApplication(format!(
                    "cannot prepare recovery copy for {}: {error}",
                    path.display()
                ))
            })?;
            if relative.as_os_str().is_empty() {
                return Err(LintError::FixApplication(
                    "cannot create a recovery copy for the workspace root".to_owned(),
                ));
            }
            let backup_path = backup_root.join(relative);
            let parent = backup_path.parent().ok_or_else(|| {
                LintError::FixApplication(format!(
                    "cannot determine recovery directory for {}",
                    path.display()
                ))
            })?;
            fs::create_dir_all(parent).map_err(|error| {
                LintError::FixApplication(format!(
                    "cannot create recovery directory for {}: {error}",
                    path.display()
                ))
            })?;
            let mut backup_file = {
                use std::os::unix::fs::OpenOptionsExt;

                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&backup_path)
                    .map_err(|error| {
                        LintError::FixApplication(format!(
                            "cannot save recovery copy for {}: {error}",
                            path.display()
                        ))
                    })?
            };
            backup_file
                .write_all(original.as_bytes())
                .map_err(|error| {
                    LintError::FixApplication(format!(
                        "cannot write recovery copy for {}: {error}",
                        path.display()
                    ))
                })?;
            backup_file.sync_all().map_err(|error| {
                LintError::FixApplication(format!(
                    "cannot sync recovery copy for {}: {error}",
                    path.display()
                ))
            })?;
            backup_paths.push((path.clone(), backup_path));
        }

        write_fix_recovery_manifest(
            backup_directory.path(),
            &backup_root,
            workspace,
            &backup_paths,
        )
        .map_err(|error| {
            LintError::FixApplication(format!("cannot write fix recovery manifest: {error}"))
        })?;
        Ok(())
    })();

    if let Err(error) = prepare_result {
        let recovery_path = backup_directory.path().to_path_buf();
        return Err(match backup_directory.close() {
            Ok(()) => error,
            Err(cleanup_error) => LintError::FixApplication(format!(
                "{error}; partial recovery directory at {} could not be removed: {cleanup_error}",
                recovery_path.display()
            )),
        });
    }

    let mut applied: Vec<(PathBuf, String, String, FileIdentity)> = Vec::new();

    for (index, (path, original, updated, _)) in staged.into_iter().enumerate() {
        match workspace.replace_file_if_unchanged(&path, &original, &updated, None) {
            Ok(identity) => {
                applied.push((path.clone(), original, updated, identity));
                after_replace(&path);
            }
            Err(error) => {
                let mut rollback_failures = Vec::new();
                for (applied_path, applied_original, applied_updated, identity) in
                    applied.iter().rev()
                {
                    if let Err(rollback_error) = workspace.replace_file_if_unchanged(
                        applied_path,
                        applied_updated,
                        applied_original,
                        Some(*identity),
                    ) {
                        let backup_path = backup_paths
                            .iter()
                            .find(|(candidate, _)| candidate == applied_path)
                            .map(|(_, backup)| backup);
                        rollback_failures.push(format!(
                            "cannot restore {}: {rollback_error}; recovery copy: {}",
                            applied_path.display(),
                            backup_path.map_or_else(
                                || "<unavailable>".to_owned(),
                                |path| path.display().to_string()
                            )
                        ));
                    }
                }

                let current_is_original = workspace
                    .read_to_string(&path)
                    .is_ok_and(|current| current == original);
                if !current_is_original {
                    rollback_failures.push(format!(
                        "the current file {} differs from its analyzed snapshot; recovery copy: {}",
                        path.display(),
                        backup_paths[index].1.display()
                    ));
                }

                let recovery_location = if rollback_failures.is_empty() {
                    let backup_path = backup_directory.path().to_path_buf();
                    match backup_directory.close() {
                        Ok(()) => String::new(),
                        Err(cleanup_error) => format!(
                            "; cannot remove recovery snapshots at {}: {cleanup_error}",
                            backup_path.display()
                        ),
                    }
                } else {
                    let retained = backup_directory.keep();
                    format!(
                        "; recovery snapshots retained at {} ({})",
                        retained.display(),
                        rollback_failures.join("; ")
                    )
                };
                return Err(LintError::FixApplication(format!(
                    "cannot apply fix to {}: {error}{recovery_location}",
                    path.display()
                )));
            }
        }
    }

    let backup_path = backup_directory.path().to_path_buf();
    backup_directory.close().map_err(|error| {
        LintError::FixApplication(format!(
            "all fixes were applied, but recovery snapshots could not be removed from {}: {error}",
            backup_path.display()
        ))
    })?;

    Ok(count)
}

#[cfg(not(unix))]
struct PreparedFix {
    path: PathBuf,
    temporary_path: PathBuf,
    backup_directory: PathBuf,
    backup_path: PathBuf,
    original_content: String,
    replacement_content: String,
    original_backed_up: bool,
    replacement_installed: bool,
}

#[cfg(not(unix))]
static FIX_PATH_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(not(unix))]
fn unique_sidecar_name(path: &Path, purpose: &str) -> PathBuf {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let id = FIX_PATH_COUNTER.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(
        ".{name}.primo-{purpose}-{}-{id}",
        std::process::id()
    ))
}

#[cfg(not(unix))]
fn create_temporary_file(
    path: &Path,
    content: &str,
    permissions: fs::Permissions,
) -> std::io::Result<PathBuf> {
    for _ in 0..100 {
        let candidate = unique_sidecar_name(path, "fix-tmp");
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        };
        let result = (|| {
            file.write_all(content.as_bytes())?;
            file.sync_all()?;
            fs::set_permissions(&candidate, permissions)?;
            Ok::<_, std::io::Error>(())
        })();
        if let Err(error) = result {
            return match fs::remove_file(&candidate) {
                Ok(()) => Err(error),
                Err(cleanup_error) => Err(std::io::Error::new(
                    error.kind(),
                    format!(
                        "{error}; incomplete temporary file {} could not be removed: {cleanup_error}",
                        candidate.display()
                    ),
                )),
            };
        }
        return Ok(candidate);
    }
    Err(std::io::Error::other(
        "could not allocate a unique temporary file",
    ))
}

#[cfg(not(unix))]
fn create_backup_directory(path: &Path) -> std::io::Result<PathBuf> {
    for _ in 0..100 {
        let candidate = unique_sidecar_name(path, "fix-backup");
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::other(
        "could not allocate a unique backup directory",
    ))
}

#[cfg(not(unix))]
fn cleanup_prepared_fixes(files: &[PreparedFix]) -> Vec<String> {
    let mut failures = Vec::new();
    for file in files {
        match fs::remove_file(&file.temporary_path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => failures.push(format!(
                "cannot remove temporary file {}: {error}",
                file.temporary_path.display()
            )),
        }
        match fs::read_dir(&file.backup_directory) {
            Ok(mut entries) => match entries.next() {
                None => {
                    if let Err(error) = fs::remove_dir(&file.backup_directory) {
                        failures.push(format!(
                            "cannot remove empty backup directory {}: {error}",
                            file.backup_directory.display()
                        ));
                    }
                }
                Some(Ok(_)) => {
                    // Preserve non-empty directories: they may hold the only
                    // remaining copy of an original file.
                }
                Some(Err(error)) => failures.push(format!(
                    "cannot inspect entries in backup directory {}: {error}",
                    file.backup_directory.display()
                )),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => failures.push(format!(
                "cannot inspect backup directory {}: {error}",
                file.backup_directory.display()
            )),
        }
    }
    failures
}

#[cfg(not(unix))]
fn format_cleanup_failures(failures: &[String]) -> String {
    if failures.is_empty() {
        String::new()
    } else {
        format!("; cleanup incomplete: {}", failures.join("; "))
    }
}

#[cfg(not(unix))]
fn rollback_prepared_fixes(files: &mut [PreparedFix]) -> Vec<String> {
    let mut failures = Vec::new();
    for file in files.iter_mut().rev() {
        if file.replacement_installed {
            let current_content = match fs::read_to_string(&file.path) {
                Ok(content) => content,
                Err(error) => {
                    failures.push(format!(
                        "cannot verify replacement {} before rollback: {error}; original remains at {}",
                        file.path.display(),
                        file.backup_path.display()
                    ));
                    continue;
                }
            };
            if current_content != file.replacement_content {
                failures.push(format!(
                    "refusing to overwrite a concurrent edit at {}; original remains at {}",
                    file.path.display(),
                    file.backup_path.display()
                ));
                continue;
            }
            if let Err(error) = fs::remove_file(&file.path) {
                failures.push(format!(
                    "cannot remove replacement {}: {error}; original remains at {}",
                    file.path.display(),
                    file.backup_path.display()
                ));
                continue;
            }
            file.replacement_installed = false;
        }
        if file.original_backed_up {
            match fs::hard_link(&file.backup_path, &file.path) {
                Ok(()) => match fs::remove_file(&file.backup_path) {
                    Ok(()) => file.original_backed_up = false,
                    Err(error) => failures.push(format!(
                        "restored {}, but cannot remove its recovery copy {}: {error}",
                        file.path.display(),
                        file.backup_path.display()
                    )),
                },
                Err(error) => failures.push(format!(
                    "cannot restore {} without replacing an existing destination: {error}; original remains at {}",
                    file.path.display(),
                    file.backup_path.display()
                )),
            }
        }
    }
    failures
}

#[cfg(not(unix))]
fn format_rollback_failures(failures: &[String]) -> String {
    if failures.is_empty() {
        String::new()
    } else {
        format!("; rollback incomplete: {}", failures.join("; "))
    }
}

#[cfg(not(unix))]
fn commit_staged_fixes(staged: Vec<(PathBuf, String, String, usize)>) -> Result<usize, LintError> {
    commit_staged_fixes_with_hook(staged, |_| {})
}

#[cfg(not(unix))]
fn commit_staged_fixes_with_hook<F>(
    staged: Vec<(PathBuf, String, String, usize)>,
    mut after_backup: F,
) -> Result<usize, LintError>
where
    F: FnMut(&Path),
{
    let count = staged.iter().map(|(_, _, _, edits)| *edits).sum();
    let mut prepared = Vec::with_capacity(staged.len());

    for (path, original_content, content, _) in staged {
        let current_content = match fs::read_to_string(&path) {
            Ok(content) => content,
            Err(error) => {
                let cleanup_failures = cleanup_prepared_fixes(&prepared);
                return Err(LintError::FixApplication(format!(
                    "cannot re-read {} before staging: {error}{}",
                    path.display(),
                    format_cleanup_failures(&cleanup_failures)
                )));
            }
        };
        if current_content != original_content {
            let cleanup_failures = cleanup_prepared_fixes(&prepared);
            return Err(LintError::FixApplication(format!(
                "source changed while fixes were being prepared: {}{}",
                path.display(),
                format_cleanup_failures(&cleanup_failures)
            )));
        }
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => {
                let cleanup_failures = cleanup_prepared_fixes(&prepared);
                return Err(LintError::FixApplication(format!(
                    "cannot inspect {}: {error}{}",
                    path.display(),
                    format_cleanup_failures(&cleanup_failures)
                )));
            }
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            let cleanup_failures = cleanup_prepared_fixes(&prepared);
            return Err(LintError::FixApplication(format!(
                "refusing to replace a non-regular file: {}{}",
                path.display(),
                format_cleanup_failures(&cleanup_failures)
            )));
        }
        if metadata.permissions().readonly() {
            let cleanup_failures = cleanup_prepared_fixes(&prepared);
            return Err(LintError::FixApplication(format!(
                "refusing to apply an automatic fix to a read-only file: {}{}",
                path.display(),
                format_cleanup_failures(&cleanup_failures)
            )));
        }

        let temporary_path = match create_temporary_file(&path, &content, metadata.permissions()) {
            Ok(path) => path,
            Err(error) => {
                let cleanup_failures = cleanup_prepared_fixes(&prepared);
                return Err(LintError::FixApplication(format!(
                    "cannot stage {}: {error}{}",
                    path.display(),
                    format_cleanup_failures(&cleanup_failures)
                )));
            }
        };
        let backup_directory = match create_backup_directory(&path) {
            Ok(directory) => directory,
            Err(error) => {
                let mut cleanup_failures = cleanup_prepared_fixes(&prepared);
                if let Err(cleanup_error) = fs::remove_file(&temporary_path) {
                    if cleanup_error.kind() != std::io::ErrorKind::NotFound {
                        cleanup_failures.push(format!(
                            "cannot remove temporary file {}: {cleanup_error}",
                            temporary_path.display()
                        ));
                    }
                }
                return Err(LintError::FixApplication(format!(
                    "cannot prepare rollback for {}: {error}{}",
                    path.display(),
                    format_cleanup_failures(&cleanup_failures)
                )));
            }
        };
        let backup_name = path.file_name().unwrap_or_default();
        let backup_path = backup_directory.join(backup_name);
        prepared.push(PreparedFix {
            path,
            temporary_path,
            backup_directory,
            backup_path,
            original_content,
            replacement_content: content,
            original_backed_up: false,
            replacement_installed: false,
        });
    }

    for index in 0..prepared.len() {
        let path = prepared[index].path.clone();
        let temporary_path = prepared[index].temporary_path.clone();
        let backup_path = prepared[index].backup_path.clone();
        let expected_content = prepared[index].original_content.clone();
        let current_content = match fs::read_to_string(&path) {
            Ok(content) => content,
            Err(error) => {
                let rollback_failures = rollback_prepared_fixes(&mut prepared[..index]);
                let cleanup_failures = cleanup_prepared_fixes(&prepared);
                return Err(LintError::FixApplication(format!(
                    "cannot re-read {} before replacement: {error}{}{}",
                    path.display(),
                    format_rollback_failures(&rollback_failures),
                    format_cleanup_failures(&cleanup_failures)
                )));
            }
        };
        if current_content != expected_content {
            let rollback_failures = rollback_prepared_fixes(&mut prepared[..index]);
            let cleanup_failures = cleanup_prepared_fixes(&prepared);
            return Err(LintError::FixApplication(format!(
                "source changed immediately before replacement: {}{}{}",
                path.display(),
                format_rollback_failures(&rollback_failures),
                format_cleanup_failures(&cleanup_failures)
            )));
        }

        if let Err(error) = fs::rename(&path, &backup_path) {
            let rollback_failures = rollback_prepared_fixes(&mut prepared[..index]);
            let cleanup_failures = cleanup_prepared_fixes(&prepared);
            return Err(LintError::FixApplication(format!(
                "cannot back up {}: {error}{}{}",
                path.display(),
                format_rollback_failures(&rollback_failures),
                format_cleanup_failures(&cleanup_failures)
            )));
        }
        prepared[index].original_backed_up = true;
        after_backup(&path);

        if let Err(error) = fs::hard_link(&temporary_path, &path) {
            let restore_current =
                fs::hard_link(&backup_path, &path).and_then(|()| fs::remove_file(&backup_path));
            if restore_current.is_ok() {
                prepared[index].original_backed_up = false;
            }
            let rollback_failures = rollback_prepared_fixes(&mut prepared[..index]);
            let cleanup_failures = cleanup_prepared_fixes(&prepared);
            let current_restore_message = restore_current
                .err()
                .map(|restore| {
                    format!(
                        "; cannot restore {} without replacing an existing destination: {restore}; original remains at {}",
                        path.display(),
                        backup_path.display()
                    )
                })
                .unwrap_or_default();
            return Err(LintError::FixApplication(format!(
                "cannot install replacement for {} without replacing an existing destination: {error}{current_restore_message}{}{}",
                path.display(),
                format_rollback_failures(&rollback_failures),
                format_cleanup_failures(&cleanup_failures)
            )));
        }
        prepared[index].replacement_installed = true;
    }

    let mut cleanup_failures = Vec::new();
    for file in &mut prepared {
        if let Err(error) = fs::remove_file(&file.temporary_path) {
            cleanup_failures.push(format!(
                "updated {}, but temporary file remains at {}: {error}",
                file.path.display(),
                file.temporary_path.display()
            ));
        }
        if let Err(error) = fs::remove_file(&file.backup_path) {
            cleanup_failures.push(format!(
                "updated {}, but backup remains at {}: {error}",
                file.path.display(),
                file.backup_path.display()
            ));
        } else {
            file.original_backed_up = false;
            if let Err(error) = fs::remove_dir(&file.backup_directory) {
                cleanup_failures.push(format!(
                    "updated {}, but cannot remove backup directory {}: {error}",
                    file.path.display(),
                    file.backup_directory.display()
                ));
            }
        }
    }
    if !cleanup_failures.is_empty() {
        return Err(LintError::FixApplication(cleanup_failures.join("; ")));
    }

    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn target_classification_uses_workspace_handles_and_rejects_missing_targets() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("README.md");
        let nested = directory.path().join("docs");
        std::fs::create_dir(&nested).unwrap();
        std::fs::write(&file, "# Title\\n").unwrap();

        let parent = Workspace::open(directory.path()).unwrap();
        assert!(parent.exists(&file).unwrap());
        assert!(!parent.is_dir(&file).unwrap());
        assert!(parent.is_dir(&nested).unwrap());
        assert!(!parent.exists(&directory.path().join("missing.md")).unwrap());
    }

    #[test]
    fn bare_relative_file_uses_current_directory_as_workspace_root() {
        assert_eq!(
            analysis_root_for_file(Path::new("README.md")),
            PathBuf::from(".")
        );
        assert_eq!(
            analysis_root_for_file(Path::new("./README.md")),
            PathBuf::from(".")
        );
        assert_eq!(
            analysis_root_for_file(Path::new("docs/README.md")),
            PathBuf::from("docs")
        );
    }

    #[cfg(unix)]
    #[test]
    fn config_discovery_uses_actual_ancestors_after_symlinked_parent() {
        use std::os::unix::fs::symlink;

        let actual_parent = tempfile::tempdir().unwrap();
        let actual_root = actual_parent.path().join("nested");
        let project = actual_root.join("project");
        fs::create_dir_all(&project).unwrap();

        let input_parent = tempfile::tempdir().unwrap();
        let alias = input_parent.path().join("alias");
        symlink(&actual_root, &alias).unwrap();

        let actual_config_dir = actual_parent.path().join(".primo");
        fs::create_dir_all(&actual_config_dir).unwrap();
        fs::write(
            actual_config_dir.join("lint.toml"),
            "[markdown]\nenabled = false\n",
        )
        .unwrap();

        let decoy_config_dir = input_parent.path().join(".primo");
        fs::create_dir_all(&decoy_config_dir).unwrap();
        fs::write(
            decoy_config_dir.join("lint.toml"),
            "[markdown]\nenabled = true\n",
        )
        .unwrap();

        let target = alias.join("project");
        let workspace = Workspace::open(&target).unwrap();
        let request = LintRequest::new(&target);
        let config = load_config(&request, &workspace).unwrap();

        assert!(!config.markdown.enabled);
    }

    #[cfg(unix)]
    #[test]
    fn lint_target_symlinks_are_rejected_without_following_them() {
        use std::os::unix::fs::symlink;

        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("outside.md");
        fs::write(&outside_file, "# Outside\\n").unwrap();

        let workspace = tempfile::tempdir().unwrap();
        let linked_file = workspace.path().join("linked.md");
        symlink(&outside_file, &linked_file).unwrap();

        let result = LintEngine::new().run(LintRequest::new(&linked_file));
        assert!(matches!(result, Err(LintError::InvalidTarget(_))));
        assert_eq!(fs::read_to_string(&outside_file).unwrap(), "# Outside\\n");
    }

    #[test]
    fn markdown_file_is_analyzed_without_being_modified_by_default() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("README.md");
        let original = "# Title";
        fs::write(&path, original).unwrap();

        let report = LintEngine::new().run(LintRequest::new(&path)).unwrap();

        assert!(report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.rule_id == "MD047"));
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
    }

    #[test]
    fn safe_fix_is_applied_only_when_requested() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("README.md");
        fs::write(&path, "# Title").unwrap();

        let mut request = LintRequest::new(&path);
        request.apply_fixes = true;
        let report = LintEngine::new().run(request).unwrap();

        assert_eq!(report.fixes_applied, 1);
        assert_eq!(fs::read_to_string(&path).unwrap(), "# Title\n");
    }

    #[test]
    fn conflicting_fix_and_diff_options_are_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("README.md");
        fs::write(&path, "# Title\n").unwrap();

        let mut request = LintRequest::new(&path);
        request.apply_fixes = true;
        request.diff = true;

        assert!(matches!(
            LintEngine::new().run(request),
            Err(LintError::InvalidOptions(_))
        ));
    }
}

#[cfg(all(test, not(unix)))]
mod fix_transaction_tests {
    use super::*;
    use std::fs;

    #[test]
    fn cleanup_reports_a_temporary_entry_that_cannot_be_removed() {
        let directory = tempfile::tempdir().unwrap();
        let temporary_path = directory.path().join("temporary-directory");
        let backup_directory = directory.path().join("backup");
        fs::create_dir(&temporary_path).unwrap();
        fs::create_dir(&backup_directory).unwrap();
        let prepared = [PreparedFix {
            path: directory.path().join("source.md"),
            temporary_path: temporary_path.clone(),
            backup_directory: backup_directory.clone(),
            backup_path: backup_directory.join("source.md"),
            original_content: "original".to_owned(),
            replacement_content: "updated".to_owned(),
            original_backed_up: false,
            replacement_installed: false,
        }];

        let failures = cleanup_prepared_fixes(&prepared);

        assert!(failures
            .iter()
            .any(|failure| failure.contains(&temporary_path.display().to_string())));
        assert!(!backup_directory.exists());
        fs::remove_dir(&temporary_path).unwrap();
    }

    #[test]
    fn cleanup_preserves_non_empty_backup_directory() {
        let directory = tempfile::tempdir().unwrap();
        let backup_directory = directory.path().join("backup");
        fs::create_dir(&backup_directory).unwrap();
        let backup_path = backup_directory.join("original.md");
        fs::write(&backup_path, "recoverable original").unwrap();
        let prepared = [PreparedFix {
            path: directory.path().join("source.md"),
            temporary_path: directory.path().join("missing-temporary"),
            backup_directory: backup_directory.clone(),
            backup_path: backup_path.clone(),
            original_content: "recoverable original".to_owned(),
            replacement_content: "replacement".to_owned(),
            original_backed_up: true,
            replacement_installed: false,
        }];

        assert!(cleanup_prepared_fixes(&prepared).is_empty());
        assert_eq!(fs::read_to_string(&backup_path).unwrap(), "recoverable original");
        assert!(backup_directory.exists());
    }

    #[test]
    fn rollback_preserves_a_concurrent_edit_and_leaves_the_original_backup() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("README.md");
        let backup_directory = directory.path().join(".backup");
        fs::create_dir(&backup_directory).unwrap();
        let backup_path = backup_directory.join("README.md");
        let temporary_path = directory.path().join(".temporary");
        fs::write(&path, "user edit").unwrap();
        fs::write(&backup_path, "original").unwrap();

        let mut prepared = [PreparedFix {
            path: path.clone(),
            temporary_path,
            backup_directory: backup_directory.clone(),
            backup_path: backup_path.clone(),
            original_content: "original".to_owned(),
            replacement_content: "updated".to_owned(),
            original_backed_up: true,
            replacement_installed: true,
        }];

        let failures = rollback_prepared_fixes(&mut prepared);

        assert!(!failures.is_empty());
        assert_eq!(fs::read_to_string(&path).unwrap(), "user edit");
        assert_eq!(fs::read_to_string(&backup_path).unwrap(), "original");
    }

    #[test]
    fn rollback_restores_original_file_after_replacement_installation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("README.md");
        let backup_directory = directory.path().join(".backup");
        fs::create_dir(&backup_directory).unwrap();
        let backup_path = backup_directory.join("README.md");
        let temporary_path = directory.path().join(".temporary");

        fs::write(&path, "updated").unwrap();
        fs::write(&backup_path, "original").unwrap();

        let mut prepared = [PreparedFix {
            path: path.clone(),
            temporary_path,
            backup_directory: backup_directory.clone(),
            backup_path,
            original_content: "original".to_owned(),
            replacement_content: "updated".to_owned(),
            original_backed_up: true,
            replacement_installed: true,
        }];

        assert!(rollback_prepared_fixes(&mut prepared).is_empty());
        assert_eq!(fs::read_to_string(path).unwrap(), "original");
        assert!(cleanup_prepared_fixes(&prepared).is_empty());
        assert!(!backup_directory.exists());
    }

    #[test]
    fn failed_replacement_reports_and_preserves_backup_when_restore_is_blocked() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("README.md");
        fs::write(&path, "original").unwrap();

        let error = commit_staged_fixes_with_hook(
            vec![(path.clone(), "original".to_owned(), "updated".to_owned(), 1)],
            |backed_up_path| {
                // Simulate another process creating a new file after the original
                // has been moved aside but before the replacement is installed.
                fs::write(backed_up_path, "concurrent edit").unwrap();
            },
        )
        .unwrap_err();

        let LintError::FixApplication(message) = error else {
            panic!("expected a fix application error");
        };
        let backup_path = message
            .split("original remains at ")
            .nth(1)
            .expect("the retained original path must be reported");
        assert!(message.contains("cannot restore"));
        assert_eq!(fs::read_to_string(&path).unwrap(), "concurrent edit");
        assert_eq!(fs::read_to_string(backup_path).unwrap(), "original");

        let backup_directory = Path::new(backup_path).parent().unwrap();
        fs::remove_dir_all(backup_directory).unwrap();
    }
}

#[cfg(all(test, unix))]
mod fix_transaction_tests {
    use super::*;
    use std::fs;

    #[test]
    fn recovery_snapshot_budget_is_checked_without_overflow() {
        assert_eq!(
            next_fix_backup_size(MAX_FIX_BACKUP_BYTES - 1, 1),
            Some(MAX_FIX_BACKUP_BYTES)
        );
        assert_eq!(next_fix_backup_size(MAX_FIX_BACKUP_BYTES, 1), None);
        assert_eq!(next_fix_backup_size(u64::MAX, 1), None);
    }

    #[test]
    fn failed_rollback_retains_original_recovery_snapshots() {
        let directory = tempfile::tempdir().unwrap();
        let first = directory.path().join("first.md");
        let second = directory.path().join("second.md");
        fs::write(&first, "first original").unwrap();
        fs::write(&second, "second user edit").unwrap();
        let workspace = Workspace::open(directory.path()).unwrap();

        let error = commit_staged_fixes_with_hook(
            vec![
                (
                    first.clone(),
                    "first original".to_owned(),
                    "first replacement".to_owned(),
                    1,
                ),
                (
                    second.clone(),
                    "second original".to_owned(),
                    "second replacement".to_owned(),
                    1,
                ),
            ],
            &workspace,
            |path| {
                if path == first.as_path() {
                    fs::write(path, "concurrent edit").unwrap();
                }
            },
        )
        .unwrap_err();

        let LintError::FixApplication(message) = error else {
            panic!("expected a fix application error");
        };
        let retained_path = message
            .split("recovery snapshots retained at ")
            .nth(1)
            .and_then(|value| value.split(" (").next())
            .map(PathBuf::from)
            .expect("recovery directory should be reported");

        assert_eq!(fs::read_to_string(&first).unwrap(), "concurrent edit");
        assert_eq!(fs::read_to_string(&second).unwrap(), "second user edit");
        assert_eq!(
            fs::read_to_string(retained_path.join("first.md")).unwrap(),
            "first original"
        );
        assert_eq!(
            fs::read_to_string(retained_path.join("second.md")).unwrap(),
            "second original"
        );

        fs::remove_dir_all(retained_path).unwrap();
    }

    #[test]
    fn later_conflict_rolls_back_earlier_replacements_without_overwriting_user_edits() {
        let directory = tempfile::tempdir().unwrap();
        let first = directory.path().join("first.md");
        let second = directory.path().join("second.md");
        fs::write(&first, "first original").unwrap();
        fs::write(&second, "second user edit").unwrap();
        let workspace = Workspace::open(directory.path()).unwrap();

        let result = commit_staged_fixes(
            vec![
                (
                    first.clone(),
                    "first original".to_owned(),
                    "first replacement".to_owned(),
                    1,
                ),
                (
                    second.clone(),
                    "second original".to_owned(),
                    "second replacement".to_owned(),
                    1,
                ),
            ],
            &workspace,
        );

        assert!(matches!(result, Err(LintError::FixApplication(_))));
        assert_eq!(fs::read_to_string(first).unwrap(), "first original");
        assert_eq!(fs::read_to_string(second).unwrap(), "second user edit");
    }
}