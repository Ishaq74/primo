use crate::{
    custom::{self, CustomRule},
    discovery::discover_files,
    limits::{MAX_DIAGNOSTICS_PER_ANALYZER, MAX_SOURCE_FILE_BYTES},
    markdown,
    model::{
        source_fingerprint, AnalyzerResult, AnalyzerStatus, Diagnostic, FixSafety, LintError,
        LintReport, Severity, TextEdit,
    },
    rules::find_rule,
    rust,
};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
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
    /// Explicitly trust Cargo build scripts and procedural macros during analysis.
    pub trust_cargo_execution: bool,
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
            trust_cargo_execution: false,
            cargo_timeout_seconds: None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileConfig {
    exclude: Vec<PathBuf>,
    markdown: AnalyzerConfig,
    rust: AnalyzerConfig,
    rules: RuleConfig,
    #[serde(default = "default_cargo_timeout")]
    cargo_timeout_seconds: u64,
    #[serde(default)]
    custom_rules: Vec<CustomRule>,
}

impl Default for FileConfig {
    fn default() -> Self {
        Self {
            exclude: Vec::new(),
            markdown: AnalyzerConfig::default(),
            rust: AnalyzerConfig::default(),
            rules: RuleConfig::default(),
            cargo_timeout_seconds: default_cargo_timeout(),
            custom_rules: Vec::new(),
        }
    }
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
        if !request.target.exists() {
            return Err(LintError::InvalidTarget(request.target));
        }

        let config = load_config(&request)?;
        let cargo_timeout_seconds = request
            .cargo_timeout_seconds
            .unwrap_or(config.cargo_timeout_seconds);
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
        let scan_root = if request.target.is_dir() {
            request.target.clone()
        } else {
            request
                .target
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf()
        };
        let files = discover_files(&request.target, &request.exclusions).map_err(|error| {
            LintError::ReadFile {
                path: request.target.clone(),
                message: error.to_string(),
            }
        })?;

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
                    if fs::metadata(path)
                        .is_ok_and(|metadata| metadata.len() > MAX_SOURCE_FILE_BYTES)
                    {
                        incomplete.push(format!(
                            "Markdown file exceeds the {} MiB analysis limit: {}",
                            MAX_SOURCE_FILE_BYTES / (1024 * 1024),
                            path.display()
                        ));
                        continue;
                    }
                    match fs::read_to_string(path) {
                        Ok(source) => {
                            let analysis = markdown::analyze(path, &source, &scan_root);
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
                analyzers.push(rust::analyze(
                    &rust_files,
                    &request.target,
                    request.trust_cargo_execution,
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
            analyzers.push(custom::analyze(&selected, &config.custom_rules));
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
                let applied = apply_safe_fixes(&report.diagnostics)?;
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

fn default_cargo_timeout() -> u64 {
    120
}

fn load_config(request: &LintRequest) -> Result<FileConfig, LintError> {
    let automatic = if request.config.is_none() {
        let root = if request.target.is_dir() {
            request.target.as_path()
        } else {
            request.target.parent().unwrap_or_else(|| Path::new("."))
        };
        root.ancestors()
            .map(|ancestor| ancestor.join(".primo").join("lint.toml"))
            .find(|path| path.is_file())
    } else {
        None
    };
    let Some(path) = request.config.clone().or(automatic) else {
        return Ok(FileConfig::default());
    };

    let content = fs::read_to_string(&path).map_err(|error| LintError::InvalidConfiguration {
        path: path.clone(),
        message: error.to_string(),
    })?;
    let config: FileConfig =
        toml::from_str(&content).map_err(|error| LintError::InvalidConfiguration {
            path: path.clone(),
            message: error.to_string(),
        })?;
    validate_rule_config(&config.rules, &config.custom_rules, &path)?;
    Ok(config)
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

fn apply_safe_fixes(diagnostics: &[Diagnostic]) -> Result<usize, LintError> {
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
        let original = fs::read_to_string(&path).map_err(|error| {
            LintError::FixApplication(format!("cannot read {}: {error}", path.display()))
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

        let mut updated = original;
        for edit in edits.iter().rev() {
            updated.replace_range(edit.start..edit.end, &edit.replacement);
        }
        staged.push((path, updated, edits.len()));
    }

    let count = staged.iter().map(|(_, _, edits)| *edits).sum();
    // All edits are validated and staged before the first write. Writes are per-file,
    // not a cross-file transaction; a filesystem failure can leave earlier files updated.
    for (path, content, _) in staged {
        fs::write(&path, content).map_err(|error| {
            LintError::FixApplication(format!("cannot write {}: {error}", path.display()))
        })?;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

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
