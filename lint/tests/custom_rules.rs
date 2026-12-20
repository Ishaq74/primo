use primo_lint::{AnalyzerStatus, LintEngine, LintRequest};
use std::fs;

#[test]
fn declarative_custom_rules_report_literal_matches_with_positions() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("sample.rs");
    let config = directory.path().join("lint.toml");
    fs::write(&source, "fn main() { let _ = TODO; }\n").unwrap();
    fs::write(
        &config,
        r#"
[[custom_rules]]
id = "CUSTOM_TODO"
contains = "TODO"
message = "Remove the TODO marker before release."
severity = "warning"
kind = "recommendation"
extensions = ["rs"]
"#,
    )
    .unwrap();

    let mut request = LintRequest::new(&source);
    request.config = Some(config);
    let report = LintEngine::new().run(request).unwrap();

    let finding = report
        .diagnostics
        .iter()
        .find(|item| item.rule_id == "CUSTOM_TODO")
        .unwrap();
    assert_eq!(finding.line, Some(1));
    assert_eq!(finding.column, Some(21));
    assert_eq!(finding.message, "Remove the TODO marker before release.");
    assert_eq!(finding.kind, primo_lint::FindingKind::Recommendation);
    assert_eq!(finding.severity, primo_lint::Severity::Warning);
    assert_eq!(
        report
            .analyzers
            .iter()
            .find(|analyzer| analyzer.analyzer == "custom")
            .unwrap()
            .status,
        AnalyzerStatus::Completed
    );
}

#[test]
fn custom_rules_reject_duplicate_ids_and_oversized_patterns() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("sample.md");
    let config = directory.path().join("lint.toml");
    fs::write(&source, "# Guide\n").unwrap();
    fs::write(
        &config,
        r#"
[[custom_rules]]
id = "CUSTOM_DUP"
contains = "one"
message = "first"

[[custom_rules]]
id = "CUSTOM_DUP"
contains = "two"
message = "second"
"#,
    )
    .unwrap();

    let mut request = LintRequest::new(&source);
    request.config = Some(config);
    let error = LintEngine::new().run(request).unwrap_err();
    assert!(error
        .to_string()
        .contains("duplicate custom rule identifier"));
}

#[test]
fn custom_rules_can_be_scoped_to_extensions() {
    let directory = tempfile::tempdir().unwrap();
    let markdown = directory.path().join("guide.md");
    let config = directory.path().join("lint.toml");
    fs::write(&markdown, "TODO\n").unwrap();
    fs::write(
        &config,
        r#"
[[custom_rules]]
id = "CUSTOM_RUST_ONLY"
contains = "TODO"
message = "Rust marker"
extensions = ["rs"]
"#,
    )
    .unwrap();

    let mut request = LintRequest::new(&markdown);
    request.config = Some(config);
    let report = LintEngine::new().run(request).unwrap();
    assert!(!report
        .diagnostics
        .iter()
        .any(|item| item.rule_id == "CUSTOM_RUST_ONLY"));
}

#[test]
fn custom_rules_report_unicode_character_columns() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("guide.md");
    let config = directory.path().join("lint.toml");
    fs::write(&source, "é TODO\n").unwrap();
    fs::write(
        &config,
        r#"
[[custom_rules]]
id = "CUSTOM_TODO"
contains = "TODO"
message = "Remove this marker."
"#,
    )
    .unwrap();

    let mut request = LintRequest::new(&source);
    request.config = Some(config);
    let report = LintEngine::new().run(request).unwrap();
    let finding = report
        .diagnostics
        .iter()
        .find(|item| item.rule_id == "CUSTOM_TODO")
        .unwrap();
    assert_eq!(finding.column, Some(3));
}

#[test]
fn custom_rule_ids_can_be_disabled_by_configuration() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("guide.md");
    let config = directory.path().join("lint.toml");
    fs::write(&source, "TODO\n").unwrap();
    fs::write(
        &config,
        r#"
[[custom_rules]]
id = "CUSTOM_TODO"
contains = "TODO"
message = "Remove this marker."

[rules]
disable = ["CUSTOM_TODO"]
"#,
    )
    .unwrap();

    let mut request = LintRequest::new(&source);
    request.config = Some(config);
    let report = LintEngine::new().run(request).unwrap();
    assert!(!report
        .diagnostics
        .iter()
        .any(|item| item.rule_id == "CUSTOM_TODO"));
}

#[test]
fn custom_rule_literal_length_is_bounded() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("guide.md");
    let config = directory.path().join("lint.toml");
    fs::write(&source, "content\n").unwrap();
    let pattern = "x".repeat(257);
    fs::write(
        &config,
        format!(
            "[[custom_rules]]\nid = \"CUSTOM_LONG\"\ncontains = \"{pattern}\"\nmessage = \"Long pattern\"\n"
        ),
    )
    .unwrap();

    let mut request = LintRequest::new(&source);
    request.config = Some(config);
    let error = LintEngine::new().run(request).unwrap_err();
    assert!(error.to_string().contains("1 to 256 bytes"));
}

#[test]
fn custom_rule_match_volume_is_bounded_and_reported_as_partial() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("guide.md");
    let config = directory.path().join("lint.toml");
    fs::write(&source, "x".repeat(10_001)).unwrap();
    fs::write(
        &config,
        r#"
[[custom_rules]]
id = "CUSTOM_X"
contains = "x"
message = "Found x."
"#,
    )
    .unwrap();

    let mut request = LintRequest::new(&source);
    request.config = Some(config);
    let report = LintEngine::new().run(request).unwrap();

    assert_eq!(
        report
            .diagnostics
            .iter()
            .filter(|item| item.rule_id == "CUSTOM_X")
            .count(),
        10_000
    );
    let custom = report
        .analyzers
        .iter()
        .find(|analyzer| analyzer.analyzer == "custom")
        .unwrap();
    assert_eq!(custom.status, AnalyzerStatus::Partial);
    assert!(custom
        .message
        .as_deref()
        .unwrap()
        .contains("per-file match limit"));
}

#[test]
fn preference_rules_cannot_be_promoted_to_error_severity() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("guide.md");
    let config = directory.path().join("lint.toml");
    fs::write(&source, "x\n").unwrap();
    fs::write(
        &config,
        r#"
[[custom_rules]]
id = "CUSTOM_PREFERENCE"
contains = "x"
message = "Consider a different style."
kind = "preference"
severity = "warning"

[rules.severity]
CUSTOM_PREFERENCE = "error"
"#,
    )
    .unwrap();

    let mut request = LintRequest::new(&source);
    request.config = Some(config);
    let error = LintEngine::new().run(request).unwrap_err();
    assert!(error
        .to_string()
        .contains("preference rule CUSTOM_PREFERENCE cannot use error severity"));
}

#[test]
fn custom_rule_diagnostics_have_a_global_memory_bound() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("guide.md");
    let config = directory.path().join("lint.toml");
    fs::write(&source, "x".repeat(10_000)).unwrap();
    fs::write(
        &config,
        r#"
[[custom_rules]]
id = "CUSTOM_X1"
contains = "x"
message = "First."

[[custom_rules]]
id = "CUSTOM_X2"
contains = "x"
message = "Second."

[[custom_rules]]
id = "CUSTOM_X3"
contains = "x"
message = "Third."
"#,
    )
    .unwrap();

    let mut request = LintRequest::new(&source);
    request.config = Some(config);
    let report = LintEngine::new().run(request).unwrap();

    assert_eq!(
        report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.analyzer == "custom")
            .count(),
        25_000
    );
    let custom = report
        .analyzers
        .iter()
        .find(|analyzer| analyzer.analyzer == "custom")
        .unwrap();
    assert_eq!(custom.status, AnalyzerStatus::Partial);
    assert!(custom
        .message
        .as_deref()
        .unwrap()
        .contains("global diagnostic limit"));
}
