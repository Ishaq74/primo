use crate::limits::MAX_DIAGNOSTICS_PER_ANALYZER;
use crate::model::{AnalyzerResult, AnalyzerStatus, Diagnostic, FindingKind, Severity};
use crate::workspace::Workspace;
use serde::Deserialize;
use std::{collections::BTreeSet, path::PathBuf};

/// A deliberately non-executable custom rule. Matching is literal, bounded,
/// deterministic, and cannot invoke user code or a regular-expression engine.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomRule {
    pub id: String,
    pub contains: String,
    pub message: String,
    #[serde(default = "default_severity")]
    pub severity: Severity,
    #[serde(default = "default_kind")]
    pub kind: FindingKind,
    /// Optional file extension allow-list (for example ["rs"] or ["md"]).
    #[serde(default)]
    pub extensions: Vec<String>,
}

const MAX_CUSTOM_RULES: usize = 256;
const MAX_MATCHES_PER_FILE_AND_RULE: usize = 10_000;

fn default_severity() -> Severity {
    Severity::Warning
}

fn default_kind() -> FindingKind {
    FindingKind::Recommendation
}

pub fn validate(rules: &[CustomRule]) -> Result<(), String> {
    if rules.len() > MAX_CUSTOM_RULES {
        return Err(format!(
            "at most {MAX_CUSTOM_RULES} custom rules may be configured"
        ));
    }
    let mut ids = BTreeSet::new();
    for rule in rules {
        if !rule.id.starts_with("CUSTOM_")
            || rule.id.len() > 64
            || !rule
                .id
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        {
            return Err(format!(
                "custom rule id '{}' must use CUSTOM_ followed by uppercase ASCII letters, digits, or underscores",
                rule.id
            ));
        }
        if !ids.insert(rule.id.to_ascii_lowercase()) {
            return Err(format!("duplicate custom rule identifier: {}", rule.id));
        }
        if rule.contains.is_empty() || rule.contains.len() > 256 {
            return Err(format!(
                "custom rule {}: 'contains' must contain 1 to 256 bytes",
                rule.id
            ));
        }
        if rule.message.trim().is_empty() || rule.message.len() > 1_024 {
            return Err(format!(
                "custom rule {}: message must contain 1 to 1024 bytes",
                rule.id
            ));
        }
        if rule.extensions.len() > 16
            || rule.extensions.iter().any(|ext| {
                ext.is_empty() || ext.len() > 16 || !ext.chars().all(|c| c.is_ascii_alphanumeric())
            })
        {
            return Err(format!(
                "custom rule {}: extensions must contain at most 16 short ASCII alphanumeric suffixes without dots",
                rule.id
            ));
        }
    }
    Ok(())
}

pub fn analyze(files: &[PathBuf], rules: &[CustomRule], workspace: &Workspace) -> AnalyzerResult {
    let mut diagnostics = Vec::new();
    let mut failures = Vec::new();
    let mut applicable = 0usize;

    'rules: for rule in rules {
        for path in files {
            if !rule.extensions.is_empty()
                && !path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|ext| {
                        rule.extensions
                            .iter()
                            .any(|allowed| allowed.eq_ignore_ascii_case(ext))
                    })
            {
                continue;
            }
            applicable += 1;
            let source = match workspace.read_to_string(path) {
                Ok(source) => source,
                Err(error)
                    if error.kind() == std::io::ErrorKind::InvalidData
                        && error.to_string().contains("analysis limit") =>
                {
                    failures.push(format!(
                        "custom rule {} skipped oversized source file: {}",
                        rule.id,
                        path.display()
                    ));
                    continue;
                }
                Err(error) => {
                    failures.push(format!(
                        "could not securely read {} for {}: {error}",
                        path.display(),
                        rule.id
                    ));
                    continue;
                }
            };
            let mut matches_for_file = 0usize;
            'lines: for (line_index, line) in source.lines().enumerate() {
                let mut offset = 0usize;
                let mut character_column = 1usize;
                while let Some(found) = line[offset..].find(&rule.contains) {
                    if diagnostics.len() == MAX_DIAGNOSTICS_PER_ANALYZER {
                        failures.push(format!(
                            "custom analysis exceeded the global diagnostic limit ({MAX_DIAGNOSTICS_PER_ANALYZER})"
                        ));
                        break 'rules;
                    }
                    if matches_for_file == MAX_MATCHES_PER_FILE_AND_RULE {
                        failures.push(format!(
                            "{} exceeded the per-file match limit ({MAX_MATCHES_PER_FILE_AND_RULE}) for {}",
                            path.display(),
                            rule.id
                        ));
                        break 'lines;
                    }
                    let byte_column = offset + found;
                    character_column += line[offset..byte_column].chars().count();
                    let column = character_column;
                    diagnostics.push(Diagnostic {
                        analyzer: "custom".to_owned(),
                        rule_id: rule.id.clone(),
                        kind: rule.kind,
                        severity: rule.severity,
                        message: rule.message.clone(),
                        path: Some(path.clone()),
                        line: Some(line_index + 1),
                        column: Some(column),
                        help: Some(format!("literal match: {}", rule.contains)),
                        fix: None,
                    });
                    matches_for_file += 1;
                    character_column += rule.contains.chars().count();
                    offset = byte_column + rule.contains.len();
                    if offset >= line.len() {
                        break;
                    }
                }
            }
        }
    }

    AnalyzerResult {
        analyzer: "custom".to_owned(),
        status: if rules.is_empty() || applicable == 0 {
            AnalyzerStatus::NotApplicable
        } else if failures.is_empty() {
            AnalyzerStatus::Completed
        } else if diagnostics.is_empty() {
            AnalyzerStatus::Failed
        } else {
            AnalyzerStatus::Partial
        },
        message: if failures.is_empty() {
            None
        } else {
            Some(failures.join("; "))
        },
        diagnostics,
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};
    use tempfile::tempdir;

    #[test]
    fn custom_rules_read_through_workspace_and_reject_symlink_replacements() {
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        fs::create_dir(root.path().join("src")).unwrap();
        let safe = root.path().join("src/safe.rs");
        let escaped = root.path().join("src/escaped.rs");
        fs::write(&safe, "fn safe() { forbidden(); }").unwrap();
        fs::write(
            outside.path().join("outside.rs"),
            "fn outside() { forbidden(); }",
        )
        .unwrap();
        symlink(outside.path().join("outside.rs"), &escaped).unwrap();

        let workspace = Workspace::open(root.path()).unwrap();
        let rule = CustomRule {
            id: "CUSTOM_FORBIDDEN".to_owned(),
            contains: "forbidden".to_owned(),
            message: "forbidden call".to_owned(),
            severity: Severity::Warning,
            kind: FindingKind::Recommendation,
            extensions: vec!["rs".to_owned()],
        };

        let report = analyze(&[safe.clone(), escaped], &[rule], &workspace);

        assert_eq!(report.status, AnalyzerStatus::Partial);
        assert_eq!(report.diagnostics.len(), 1);
        assert_eq!(report.diagnostics[0].path.as_deref(), Some(safe.as_path()));
        assert!(report
            .message
            .as_deref()
            .is_some_and(|message| message.contains("could not securely read")));
    }
}
