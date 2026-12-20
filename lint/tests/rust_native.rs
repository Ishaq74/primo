use primo_lint::{LintEngine, LintRequest, Selection};
use std::fs;

#[test]
fn native_rust_analysis_works_without_a_cargo_manifest() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("standalone.rs");
    fs::write(
        &source,
        "fn risky(value: Option<u32>) -> u32 {\n    value.unwrap()\n}\n",
    )
    .unwrap();

    let mut request = LintRequest::new(&source);
    request.selection = Selection::Rust;
    let report = LintEngine::new().run(request).unwrap();

    assert!(report.diagnostics.iter().any(|diagnostic| {
        diagnostic.rule_id == "PRIMO_RUST_UNWRAP"
            && diagnostic.path.as_deref() == Some(source.as_path())
            && diagnostic.line == Some(2)
    }));
    assert_eq!(report.exit_code(false), 1);
}

#[test]
fn native_rust_analysis_reports_syntax_errors() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("broken.rs");
    fs::write(&source, "fn broken( {\n").unwrap();

    let mut request = LintRequest::new(&source);
    request.selection = Selection::Rust;
    let report = LintEngine::new().run(request).unwrap();

    assert!(report.diagnostics.iter().any(|diagnostic| {
        diagnostic.rule_id == "PRIMO_RUST_SYNTAX"
            && diagnostic.severity == primo_lint::Severity::Error
            && diagnostic.path.as_deref() == Some(source.as_path())
    }));
}

#[test]
fn native_rust_analysis_flags_unsafe_blocks_and_explicit_panics() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("risk.rs");
    fs::write(
        &source,
        "fn risky() {\n    unsafe { core::ptr::read(0 as *const u8); }\n    panic!(\"stop\");\n}\n",
    )
    .unwrap();

    let mut request = LintRequest::new(&source);
    request.selection = Selection::Rust;
    let report = LintEngine::new().run(request).unwrap();

    assert!(report
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.rule_id == "PRIMO_RUST_UNSAFE"));
    assert!(report
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.rule_id == "PRIMO_RUST_PANIC"));
}

#[test]
fn oversized_rust_source_is_skipped_and_reported_as_partial() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("large.rs");
    fs::File::create(&source)
        .unwrap()
        .set_len(32 * 1024 * 1024 + 1)
        .unwrap();

    let mut request = LintRequest::new(&source);
    request.selection = Selection::Rust;
    let report = LintEngine::new().run(request).unwrap();
    let rust = report
        .analyzers
        .iter()
        .find(|analyzer| analyzer.analyzer == "rust")
        .unwrap();

    assert_eq!(rust.status, primo_lint::AnalyzerStatus::Partial);
    assert!(rust
        .message
        .as_deref()
        .unwrap()
        .contains("32 MiB native analysis limit"));
}

#[test]
fn native_rust_parser_handles_a_deterministic_adversarial_corpus() {
    let directory = tempfile::tempdir().unwrap();
    let engine = LintEngine::new();
    let alphabet = [
        "fn", "(", ")", "{", "}", "[", "]", "unsafe", "unwrap", "panic!", "let", "mut", ":", ";",
        "->", "=>", "?", "!", "é", "0", "\n",
    ];

    for seed in 0..100_u64 {
        let source = directory.path().join(format!("case-{seed}.rs"));
        let mut state = seed.wrapping_add(17);
        let mut text = String::new();
        for _ in 0..200 {
            state = state
                .wrapping_mul(2_862_933_555_777_941_757)
                .wrapping_add(3_037_000_493);
            text.push_str(alphabet[(state as usize) % alphabet.len()]);
            text.push(' ');
        }
        fs::write(&source, text).unwrap();

        let mut request = LintRequest::new(&source);
        request.selection = Selection::Rust;
        let first = engine.run(request.clone()).unwrap();
        let second = engine.run(request).unwrap();
        assert_eq!(first, second, "non-deterministic result for seed {seed}");
    }
}

#[test]
fn native_rust_analysis_checks_public_unsafe_api_documentation() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("unsafe_api.rs");
    fs::write(
        &source,
        "pub unsafe fn undocumented() {}\n\n/// Documented operation.\n///\n/// # Safety\n/// The caller must uphold the documented invariant.\npub unsafe fn documented() {}\n",
    )
    .unwrap();

    let mut request = LintRequest::new(&source);
    request.selection = Selection::Rust;
    let report = LintEngine::new().run(request).unwrap();

    let findings = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.rule_id == "PRIMO_RUST_UNSAFE_API_DOC")
        .collect::<Vec<_>>();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].line, Some(1));
}

#[test]
fn native_rust_analyzer_diagnostic_accumulation_is_bounded() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("many_unwraps.rs");
    let mut text = String::from("fn risky() {\n");
    for _ in 0..25_001 {
        text.push_str("let _ = Some(1).unwrap();\n");
    }
    text.push_str("}\n");
    fs::write(&source, text).unwrap();

    let mut request = LintRequest::new(&source);
    request.selection = Selection::Rust;
    let report = LintEngine::new().run(request).unwrap();

    assert_eq!(report.diagnostics.len(), 25_000);
    let rust = report
        .analyzers
        .iter()
        .find(|analyzer| analyzer.analyzer == "rust")
        .unwrap();
    assert_eq!(rust.status, primo_lint::AnalyzerStatus::Partial);
    assert!(rust
        .message
        .as_deref()
        .unwrap()
        .contains("diagnostic limit"));
}

#[test]
fn native_rust_analysis_respects_safety_comments_and_requires_safety_section() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("safety_contract.rs");
    fs::write(
        &source,
        "pub unsafe fn documented_without_contract() {}\n\n/// This has general documentation, but no safety contract.\npub unsafe fn missing_safety_section() {}\n\npub fn justified_block() {\n    let value = 7_i32;\n    // SAFETY: the pointer comes from a live, aligned reference.\n    unsafe { std::ptr::read(&value); }\n}\n",
    )
    .unwrap();

    let mut request = LintRequest::new(&source);
    request.selection = Selection::Rust;
    let report = LintEngine::new().run(request).unwrap();

    let unsafe_api_findings = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.rule_id == "PRIMO_RUST_UNSAFE_API_DOC")
        .collect::<Vec<_>>();
    assert_eq!(unsafe_api_findings.len(), 2);
    assert!(report
        .diagnostics
        .iter()
        .all(|diagnostic| diagnostic.rule_id != "PRIMO_RUST_UNSAFE"));
}

#[test]
fn native_rust_analysis_flags_memory_safety_escape_hatches() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("memory-escape-hatches.rs");
    fs::write(
        &source,
        "fn leak(value: String) { std::mem::forget(value); }\nunsafe fn convert(value: u32) -> f32 { std::mem::transmute(value) }\nunsafe fn empty_string() -> String { std::mem::zeroed() }\n",
    )
    .unwrap();

    let mut request = LintRequest::new(&source);
    request.selection = Selection::Rust;
    let report = LintEngine::new().run(request).unwrap();

    for rule in [
        "PRIMO_RUST_MEM_FORGET",
        "PRIMO_RUST_MEM_TRANSMUTE",
        "PRIMO_RUST_MEM_ZEROED",
    ] {
        assert!(
            report
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.rule_id == rule),
            "missing native finding {rule}"
        );
    }
}
