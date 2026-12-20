use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    Defect,
    RuleViolation,
    Risk,
    Inconsistency,
    Convention,
    Preference,
    Recommendation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Hint,
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixSafety {
    Suggestion,
    SafeAutomatic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextEdit {
    pub start: usize,
    pub end: usize,
    pub expected: String,
    pub replacement: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fix {
    pub title: String,
    pub safety: FixSafety,
    pub path: PathBuf,
    /// FNV-1a fingerprint of the complete source snapshot; a change detector, not a security hash.
    pub source_fingerprint: String,
    pub edits: Vec<TextEdit>,
}

impl Fix {
    /// Returns false if the file content differs from the snapshot used to create this fix.
    pub fn matches_source(&self, source: &str) -> bool {
        self.source_fingerprint == source_fingerprint(source)
    }
}

/// A normalized finding emitted by an analyzer.
///
/// The fields remain public for straightforward report construction and serde
/// interoperability. Callers constructing values must preserve these invariants:
///
/// - `analyzer`, `rule_id`, and `message` are non-empty after trimming;
/// - present `line` and `column` values are one-based (never zero);
/// - a `column` is meaningful only together with a `line`.
///
/// Reports produced by `LintEngine` satisfy these invariants. Consumers of
/// externally supplied or deserialized reports are responsible for validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub analyzer: String,
    pub rule_id: String,
    pub kind: FindingKind,
    pub severity: Severity,
    pub message: String,
    pub path: Option<PathBuf>,
    pub line: Option<usize>,
    pub column: Option<usize>,
    pub help: Option<String>,
    pub fix: Option<Fix>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalyzerStatus {
    Completed,
    Partial,
    Skipped,
    NotApplicable,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyzerResult {
    pub analyzer: String,
    pub status: AnalyzerStatus,
    pub message: Option<String>,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportStatus {
    Completed,
    Partial,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticSummary {
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
    pub hints: usize,
}

impl DiagnosticSummary {
    pub fn from_diagnostics(diagnostics: &[Diagnostic]) -> Self {
        let mut summary = Self::default();
        for diagnostic in diagnostics {
            match diagnostic.severity {
                Severity::Error => summary.errors += 1,
                Severity::Warning => summary.warnings += 1,
                Severity::Info => summary.infos += 1,
                Severity::Hint => summary.hints += 1,
            }
        }
        summary
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintReport {
    pub schema_version: u32,
    pub status: ReportStatus,
    pub summary: DiagnosticSummary,
    pub analyzers: Vec<AnalyzerResult>,
    pub diagnostics: Vec<Diagnostic>,
    pub fixes_applied: usize,
}

impl LintReport {
    pub fn from_analyzers(analyzers: Vec<AnalyzerResult>, fixes_applied: usize) -> Self {
        let diagnostics = analyzers
            .iter()
            .flat_map(|result| result.diagnostics.iter().cloned())
            .collect::<Vec<_>>();
        let partial = analyzers.iter().any(|result| {
            matches!(
                result.status,
                AnalyzerStatus::Partial | AnalyzerStatus::Failed
            )
        });
        let summary = DiagnosticSummary::from_diagnostics(&diagnostics);

        Self {
            schema_version: 1,
            status: if partial {
                ReportStatus::Partial
            } else {
                ReportStatus::Completed
            },
            summary,
            analyzers,
            diagnostics,
            fixes_applied,
        }
    }

    pub fn has_blocking_findings(&self, deny_warnings: bool) -> bool {
        self.summary.errors > 0 || (deny_warnings && self.summary.warnings > 0)
    }

    pub fn has_incomplete_analysis(&self) -> bool {
        self.status == ReportStatus::Partial
    }

    pub fn exit_code(&self, deny_warnings: bool) -> i32 {
        if self.has_blocking_findings(deny_warnings) || self.has_incomplete_analysis() {
            1
        } else {
            0
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LintError {
    InvalidTarget(PathBuf),
    NoSupportedFiles(PathBuf),
    ReadFile { path: PathBuf, message: String },
    InvalidConfiguration { path: PathBuf, message: String },
    InvalidOptions(String),
    FixApplication(String),
    Internal(String),
}

impl std::fmt::Display for LintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTarget(path) => write!(f, "target does not exist: {}", path.display()),
            Self::NoSupportedFiles(path) => write!(
                f,
                "no supported Rust or Markdown files found under {}",
                path.display()
            ),
            Self::ReadFile { path, message } => {
                write!(f, "cannot read {}: {message}", path.display())
            }
            Self::InvalidConfiguration { path, message } => {
                write!(f, "invalid configuration {}: {message}", path.display())
            }
            Self::InvalidOptions(message) => f.write_str(message),
            Self::FixApplication(message) => write!(f, "could not safely apply fixes: {message}"),
            Self::Internal(message) => write!(f, "internal lint error: {message}"),
        }
    }
}

impl std::error::Error for LintError {}

pub(crate) fn source_fingerprint(source: &str) -> String {
    let mut hash = 0xcbf29ce484222325_u64;
    for byte in source.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}
