use primo_lint::{AnalyzerStatus, LintEngine, LintRequest, Selection};
use std::{collections::BTreeSet, fs};

#[test]
fn markdown_rules_are_exercised_through_the_public_engine() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("guide.md");
    fs::write(
        &path,
        "# Top\n\n### Jump\n\n#NoSpace\nparagraph\n# Heading\nparagraph\n```rust\nfn main() {}\n```\n- item\nparagraph\n![](image.png)\n[broken](missing.md#missing)",
    )
    .unwrap();

    let report = LintEngine::new().run(LintRequest::new(&path)).unwrap();
    let rule_ids = report
        .diagnostics
        .iter()
        .map(|diagnostic| diagnostic.rule_id.as_str())
        .collect::<BTreeSet<_>>();

    for expected in [
        "MD001", "MD018", "MD022", "MD031", "MD032", "MD045", "MD051", "MD047",
    ] {
        assert!(
            rule_ids.contains(expected),
            "missing {expected}: {rule_ids:?}"
        );
    }
    for diagnostic in &report.diagnostics {
        assert!(!diagnostic.analyzer.trim().is_empty());
        assert!(!diagnostic.rule_id.trim().is_empty());
        assert!(!diagnostic.message.trim().is_empty());
        assert!(diagnostic.line.is_none_or(|line| line > 0));
        assert!(diagnostic.column.is_none_or(|column| column > 0));
        assert!(diagnostic.column.is_none() || diagnostic.line.is_some());
    }
}

#[test]
fn project_discovery_skips_generated_directories() {
    let directory = tempfile::tempdir().unwrap();
    fs::create_dir_all(directory.path().join("target")).unwrap();
    fs::write(directory.path().join("README.md"), "#Visible").unwrap();
    fs::write(directory.path().join("target/generated.md"), "#Hidden").unwrap();

    let report = LintEngine::new()
        .run(LintRequest::new(directory.path()))
        .unwrap();

    assert!(report.diagnostics.iter().all(|diagnostic| {
        diagnostic.path.as_deref() != Some(directory.path().join("target/generated.md").as_path())
    }));
    assert!(report.diagnostics.iter().any(|diagnostic| {
        diagnostic.path.as_deref() == Some(directory.path().join("README.md").as_path())
    }));

    assert!(LintEngine::new()
        .run(LintRequest::new(directory.path().join("target")))
        .is_err());
}

#[test]
fn rust_files_without_a_cargo_manifest_are_reported_as_partial() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("standalone.rs");
    fs::write(&path, "fn main() {}\n").unwrap();

    let mut request = LintRequest::new(&path);
    request.selection = Selection::Rust;
    let report = LintEngine::new().run(request).unwrap();

    let rust = report
        .analyzers
        .iter()
        .find(|analyzer| analyzer.analyzer == "rust")
        .unwrap();
    assert_eq!(rust.status, AnalyzerStatus::Partial);
    assert_eq!(report.exit_code(false), 1);
}

#[test]
fn safe_fix_is_explicit_and_verified_through_the_public_engine() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("guide.md");
    fs::write(&path, "# Title").unwrap();

    let mut request = LintRequest::new(&path);
    request.apply_fixes = true;
    let report = LintEngine::new().run(request).unwrap();

    assert_eq!(report.fixes_applied, 1);
    assert_eq!(fs::read_to_string(path).unwrap(), "# Title\n");
}

#[test]
fn unreadable_local_markdown_fragment_makes_analysis_partial() {
    let directory = tempfile::tempdir().unwrap();
    let document = directory.path().join("guide.md");
    let unreadable_target = directory.path().join("invalid-utf8.md");
    fs::write(&unreadable_target, [0xff, 0xfe]).unwrap();
    fs::write(&document, "[target](invalid-utf8.md#section)\n").unwrap();

    let report = LintEngine::new().run(LintRequest::new(&document)).unwrap();

    let markdown = report
        .analyzers
        .iter()
        .find(|analyzer| analyzer.analyzer == "markdown")
        .unwrap();
    assert_eq!(markdown.status, AnalyzerStatus::Partial);
    assert!(markdown
        .message
        .as_deref()
        .is_some_and(|message| message.contains("could not validate fragment")));
    assert_eq!(report.exit_code(false), 1);
}

#[test]
fn duplicate_heading_fragments_receive_stable_numeric_suffixes() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("guide.md");
    fs::write(
        &path,
        "# Guide\n\n## Setup\n\n## Setup\n\n[second](#setup-1)\n[missing](#setup-2)\n",
    )
    .unwrap();

    let report = LintEngine::new().run(LintRequest::new(&path)).unwrap();
    let broken_fragments = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.rule_id == "MD051")
        .collect::<Vec<_>>();

    assert_eq!(broken_fragments.len(), 1);
    assert!(broken_fragments[0]
        .message
        .contains("local link fragment does not exist: #setup-2"));
}

#[test]
fn unreadable_markdown_file_does_not_discard_other_file_findings() {
    let directory = tempfile::tempdir().unwrap();
    fs::write(directory.path().join("README.md"), "# Visible").unwrap();
    fs::write(directory.path().join("invalid.md"), [0xff, 0xfe]).unwrap();

    let report = LintEngine::new()
        .run(LintRequest::new(directory.path()))
        .unwrap();

    let markdown = report
        .analyzers
        .iter()
        .find(|analyzer| analyzer.analyzer == "markdown")
        .unwrap();
    assert_eq!(markdown.status, AnalyzerStatus::Partial);
    assert!(markdown
        .message
        .as_deref()
        .is_some_and(|message| message.contains("could not read Markdown file")));
    assert!(report
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.rule_id == "MD047"));
    assert_eq!(report.exit_code(false), 1);
}

#[test]
fn unicode_positions_are_one_based_character_columns_and_external_links_are_skipped() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("guide.md");
    fs::write(
        &path,
        "éé [missing](missing.md)\n[external](https://example.com/#not-checked)\n",
    )
    .unwrap();

    let report = LintEngine::new().run(LintRequest::new(&path)).unwrap();
    let broken_link = report
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.rule_id == "MD051")
        .unwrap();

    assert_eq!(broken_link.line, Some(1));
    assert_eq!(broken_link.column, Some(4));
    assert_eq!(
        report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.rule_id == "MD051")
            .count(),
        1
    );
}

#[test]
fn project_discovery_order_is_stable() {
    let directory = tempfile::tempdir().unwrap();
    fs::write(directory.path().join("z.md"), "#Zed").unwrap();
    fs::write(directory.path().join("a.md"), "#Alpha").unwrap();

    let first = LintEngine::new()
        .run(LintRequest::new(directory.path()))
        .unwrap();
    let second = LintEngine::new()
        .run(LintRequest::new(directory.path()))
        .unwrap();

    let first_paths = first
        .diagnostics
        .iter()
        .filter_map(|diagnostic| diagnostic.path.clone())
        .collect::<std::collections::BTreeSet<_>>();
    let second_paths = second
        .diagnostics
        .iter()
        .filter_map(|diagnostic| diagnostic.path.clone())
        .collect::<std::collections::BTreeSet<_>>();

    assert_eq!(first_paths, second_paths);
    let ordered_paths = first_paths.into_iter().collect::<Vec<_>>();
    assert_eq!(ordered_paths.len(), 2);
    assert!(ordered_paths[0] < ordered_paths[1]);
}

#[cfg(unix)]
#[test]
fn project_discovery_does_not_follow_symbolic_links() {
    use std::os::unix::fs::symlink;

    let directory = tempfile::tempdir().unwrap();
    let external = tempfile::tempdir().unwrap();
    let linked_file = external.path().join("outside.md");
    let linked_directory = external.path().join("generated");
    fs::write(&linked_file, "#Outside").unwrap();
    fs::create_dir(&linked_directory).unwrap();
    fs::write(linked_directory.join("hidden.md"), "#Hidden").unwrap();

    fs::write(directory.path().join("README.md"), "#Visible").unwrap();
    symlink(&linked_file, directory.path().join("linked.md")).unwrap();
    symlink(&linked_directory, directory.path().join("linked-directory")).unwrap();

    let report = LintEngine::new()
        .run(LintRequest::new(directory.path()))
        .unwrap();

    assert!(report.diagnostics.iter().all(|diagnostic| {
        diagnostic.path.as_deref() != Some(directory.path().join("linked.md").as_path())
            && diagnostic.path.as_deref()
                != Some(
                    directory
                        .path()
                        .join("linked-directory/hidden.md")
                        .as_path(),
                )
    }));
}

#[test]
fn generated_fix_uses_utf8_safe_byte_offsets_and_rejects_stale_sources() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("unicode.md");
    let source = "# Café";
    fs::write(&path, source).unwrap();

    let report = LintEngine::new().run(LintRequest::new(&path)).unwrap();
    let fix = report
        .diagnostics
        .iter()
        .find_map(|diagnostic| diagnostic.fix.as_ref())
        .unwrap();

    assert!(fix.matches_source(source));
    assert!(!fix.matches_source("# Changed"));
    assert_eq!(fix.edits.len(), 1);
    assert_eq!(fix.edits[0].start, source.len());
    assert_eq!(fix.edits[0].end, source.len());
    assert!(source.is_char_boundary(fix.edits[0].start));
}

#[test]
fn clean_markdown_fixture_has_no_native_rule_findings() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("clean.md");
    fs::write(
        &path,
        "# Guide\n\n## Details\n\nA paragraph.\n\n```rust\nfn main() {}\n```\n\n- item\n\n![description](image.png)\n\n[section](#guide)\n",
    )
    .unwrap();

    let report = LintEngine::new().run(LintRequest::new(&path)).unwrap();
    assert!(
        report.diagnostics.is_empty(),
        "unexpected findings: {:#?}",
        report.diagnostics
    );
}

#[test]
fn large_markdown_documents_and_repeated_fragment_links_are_handled() {
    let directory = tempfile::tempdir().unwrap();
    let document = directory.path().join("large.md");
    let target = directory.path().join("target.md");

    let mut source = String::from("# Guide\n\n");
    for index in 0..5_000 {
        source.push_str(&format!("## Section {index}\n\n"));
    }
    for _ in 0..1_000 {
        source.push_str("[target](target.md#target)\n");
    }

    let mut target_source = String::from("# Target\n\n");
    for index in 0..2_000 {
        target_source.push_str(&format!("## Target section {index}\n\n"));
    }

    fs::write(&document, source).unwrap();
    fs::write(&target, target_source).unwrap();

    let report = LintEngine::new()
        .run(LintRequest::new(directory.path()))
        .unwrap();
    assert!(
        report.diagnostics.is_empty(),
        "unexpected findings: {:#?}",
        report.diagnostics
    );
}

#[test]
fn explicit_fix_applies_multiple_independent_safe_markdown_edits() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("guide.md");
    fs::write(&path, "#Title").unwrap();

    let mut request = LintRequest::new(&path);
    request.apply_fixes = true;
    let report = LintEngine::new().run(request).unwrap();

    assert_eq!(report.fixes_applied, 2);
    assert_eq!(fs::read_to_string(path).unwrap(), "# Title\n");
    assert!(!report
        .diagnostics
        .iter()
        .any(|diagnostic| matches!(diagnostic.rule_id.as_str(), "MD018" | "MD047")));
}

#[test]
fn cargo_timeout_outside_the_supported_range_is_rejected_before_analysis() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("guide.md");
    fs::write(&path, "# Guide\n").unwrap();

    let mut request = LintRequest::new(&path);
    request.cargo_timeout_seconds = Some(0);
    let error = LintEngine::new().run(request).unwrap_err();

    assert!(error
        .to_string()
        .contains("Cargo timeout must be between 1 and 600 seconds"));
}

#[test]
fn oversized_markdown_source_is_skipped_and_reported_as_partial() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("large.md");
    std::fs::File::create(&path)
        .unwrap()
        .set_len(32 * 1024 * 1024 + 1)
        .unwrap();

    let report = LintEngine::new().run(LintRequest::new(&path)).unwrap();
    let markdown = report
        .analyzers
        .iter()
        .find(|analyzer| analyzer.analyzer == "markdown")
        .unwrap();

    assert_eq!(markdown.status, AnalyzerStatus::Partial);
    assert!(markdown
        .message
        .as_deref()
        .unwrap()
        .contains("32 MiB analysis limit"));
}

#[test]
fn explicit_fix_repairs_multiple_markdown_block_spacing_rules() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("guide.md");
    fs::write(
        &path,
        "#Title\nparagraph\n```rust\nfn main() {}\n```\n- item\nparagraph",
    )
    .unwrap();

    let engine = LintEngine::new();
    let initial = engine.run(LintRequest::new(&path)).unwrap();
    let heading = initial
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.rule_id == "MD018")
        .unwrap();
    assert!(heading.fix.is_some(), "{heading:#?}");
    let list = initial
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.rule_id == "MD032")
        .unwrap();
    let list_edits = &list.fix.as_ref().unwrap().edits;
    assert_eq!(
        list_edits.iter().map(|edit| edit.start).collect::<Vec<_>>(),
        vec![42, 49],
        "{list:#?}"
    );

    let mut request = LintRequest::new(&path);
    request.apply_fixes = true;
    let report = engine.run(request).unwrap();

    assert!(report.fixes_applied >= 5, "{report:#?}");
    let fixed = fs::read_to_string(path).unwrap();
    assert_eq!(
        fixed,
        "# Title\n\nparagraph\n\n```rust\nfn main() {}\n```\n\n- item\n\nparagraph\n"
    );
    assert!(
        report.diagnostics.is_empty(),
        "remaining diagnostics: {:#?}",
        report.diagnostics
    );
}

#[test]
fn blank_line_fixes_preserve_crlf_line_endings() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("windows.md");
    fs::write(&path, "before\r\n# Title\r\nafter\r\n").unwrap();

    let mut request = LintRequest::new(&path);
    request.apply_fixes = true;
    let report = LintEngine::new().run(request).unwrap();

    assert!(report.fixes_applied >= 2);
    assert_eq!(
        fs::read_to_string(path).unwrap(),
        "before\r\n\r\n# Title\r\n\r\nafter\r\n"
    );
}

#[test]
fn markdown_parser_handles_a_deterministic_adversarial_corpus() {
    let directory = tempfile::tempdir().unwrap();
    let engine = LintEngine::new();
    let alphabet = [
        "#", "##", " ", "\n", "[", "]", "(", ")", "!", "`", "```", "-", "*", "_", ":", "/", "é",
        ">", "|", "\\",
    ];

    for seed in 0..100_u64 {
        let path = directory.path().join(format!("case-{seed}.md"));
        let mut state = seed.wrapping_add(1);
        let mut source = String::new();
        for _ in 0..300 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            source.push_str(alphabet[(state as usize) % alphabet.len()]);
        }
        fs::write(&path, source).unwrap();

        let mut request = LintRequest::new(&path);
        request.selection = Selection::Markdown;
        let first = engine.run(request.clone()).unwrap();
        let second = engine.run(request).unwrap();
        assert_eq!(first, second, "non-deterministic result for seed {seed}");
    }
}

#[test]
fn markdown_links_cannot_read_files_outside_the_analysis_root() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("project");
    fs::create_dir(&root).unwrap();
    fs::write(directory.path().join("outside.md"), "# Outside\n").unwrap();
    fs::write(root.join("README.md"), "[outside](../outside.md#outside)\n").unwrap();

    let report = LintEngine::new().run(LintRequest::new(&root)).unwrap();

    assert!(report.diagnostics.iter().any(|diagnostic| {
        diagnostic.rule_id == "MD051" && diagnostic.message.contains("escapes the analysis root")
    }));
}

#[cfg(unix)]
#[test]
fn markdown_links_cannot_escape_through_symlinks() {
    use std::os::unix::fs::symlink;

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("project");
    fs::create_dir(&root).unwrap();
    let outside = directory.path().join("outside.md");
    fs::write(&outside, "# Outside\n").unwrap();
    symlink(&outside, root.join("linked.md")).unwrap();
    fs::write(root.join("README.md"), "[outside](linked.md#outside)\n").unwrap();

    let report = LintEngine::new().run(LintRequest::new(&root)).unwrap();

    assert!(report.diagnostics.iter().any(|diagnostic| {
        diagnostic.rule_id == "MD051" && diagnostic.message.contains("escapes the analysis root")
    }));
}

#[test]
fn oversized_linked_markdown_targets_are_not_loaded_for_fragments() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    fs::write(root.join("README.md"), "[large](large.md#section)\n").unwrap();
    std::fs::File::create(root.join("large.md"))
        .unwrap()
        .set_len(32 * 1024 * 1024 + 1)
        .unwrap();

    let report = LintEngine::new().run(LintRequest::new(root)).unwrap();
    let markdown = report
        .analyzers
        .iter()
        .find(|analyzer| analyzer.analyzer == "markdown")
        .unwrap();

    assert_eq!(markdown.status, AnalyzerStatus::Partial);
    assert!(markdown
        .message
        .as_deref()
        .unwrap()
        .contains("fragment target exceeds the 32 MiB analysis limit"));
}

#[test]
fn markdown_analyzer_diagnostic_accumulation_is_bounded() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("many-headings.md");
    fs::write(&path, "#NoSpace\n".repeat(25_001)).unwrap();

    let mut request = LintRequest::new(&path);
    request.selection = Selection::Markdown;
    let report = LintEngine::new().run(request).unwrap();

    assert_eq!(report.diagnostics.len(), 25_000);
    let markdown = report
        .analyzers
        .iter()
        .find(|analyzer| analyzer.analyzer == "markdown")
        .unwrap();
    assert_eq!(markdown.status, AnalyzerStatus::Partial);
    assert!(markdown
        .message
        .as_deref()
        .unwrap()
        .contains("diagnostic limit"));
}

#[test]
fn markdown_multiple_spaces_after_atx_marker_are_reported_and_fixed() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("heading-spacing.md");
    fs::write(&path, "#  Double space\n\n```md\n#  inside fence\n```\n").unwrap();

    let report = LintEngine::new().run(LintRequest::new(&path)).unwrap();
    let findings = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.rule_id == "MD019")
        .collect::<Vec<_>>();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].line, Some(1));

    let mut request = LintRequest::new(&path);
    request.apply_fixes = true;
    let fixed = LintEngine::new().run(request).unwrap();
    assert_eq!(fixed.fixes_applied, 1);
    assert_eq!(
        fs::read_to_string(path).unwrap(),
        "# Double space\n\n```md\n#  inside fence\n```\n"
    );
}

#[test]
fn markdown_control_characters_do_not_panic_the_parser_or_shift_offsets() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("control-characters.md");
    let mut bytes = vec![
        0x20, 0x20, 0x20, 0x20, 0x20, 0x2b, 0x5b, 0x5e, 0x7d, 0x0d, 0x7d, 0x0d, 0x05, 0x0d, 0x05,
        0x0d, 0xb6, 0x20, 0x0a, 0x5b, 0x5e, 0x5e, 0x20, 0x5d, 0x3a, 0x00, 0x00, 0x0d, 0x05, 0x0d,
        0x05, 0x0d, 0xb6, 0x20, 0x0a,
    ];
    bytes.extend_from_slice(b"\n# Stable heading\n### Skipped level\n");
    let source = String::from_utf8_lossy(&bytes).into_owned();
    fs::write(&path, source).unwrap();

    let mut request = LintRequest::new(&path);
    request.selection = Selection::Markdown;
    let report = LintEngine::new().run(request).unwrap();

    let markdown = report
        .analyzers
        .iter()
        .find(|analyzer| analyzer.analyzer == "markdown")
        .unwrap();
    assert_eq!(markdown.status, AnalyzerStatus::Completed);
    assert!(report
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.rule_id == "MD001"));
    assert!(report.diagnostics.iter().all(|diagnostic| {
        diagnostic.line.is_none_or(|line| line > 0)
            && diagnostic.column.is_none_or(|column| column > 0)
    }));
}

#[test]
fn markdown_parser_handles_the_first_fuzz_regression_without_panicking() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("parser-panic.md");
    let bytes = [
        0xa8, 0xa8, 0xa8, 0xa8, 0xa8, 0xa8, 0xa8, 0xa8, 0xa8, 0xa8, 0xa8, 0xa8, 0xa8, 0xa8, 0xa8,
        0xa8, 0xa8, 0xa8, 0xa8, 0xa8, 0xa8, 0x3e, 0x0a, 0x3e, 0x1a, 0x79, 0x00, 0x0a, 0x3e, 0x1e,
        0x3a, 0x79, 0x00, 0x0a, 0x3e, 0x1e, 0x79, 0x00, 0x00, 0x00, 0x60, 0x3e, 0x0a, 0x3e, 0x1a,
        0x79, 0x00, 0x0a, 0x3e, 0x1e, 0x3a, 0x79, 0x00, 0x0a, 0x3e, 0x1e, 0x79, 0x00, 0x00, 0x00,
        0x60, 0xe8,
    ];
    let source = String::from_utf8_lossy(&bytes);
    fs::write(&path, source.as_bytes()).unwrap();

    let mut request = LintRequest::new(&path);
    request.selection = Selection::Markdown;
    let report = LintEngine::new().run(request).unwrap();

    let markdown = report
        .analyzers
        .iter()
        .find(|analyzer| analyzer.analyzer == "markdown")
        .unwrap();
    assert_eq!(markdown.status, AnalyzerStatus::Completed);
    assert!(markdown
        .message
        .as_deref()
        .is_none_or(|message| !message.contains("parser panicked")));
}

#[test]
fn markdown_parser_handles_the_tight_paragraph_fuzz_regression() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("tight-paragraph-regression.md");
    let bytes = [
        0x13, 0x2e, 0x2a, 0x0a, 0x01, 0x05, 0x5b, 0x5e, 0x27, 0x5d, 0x3a, 0x2a, 0x0a, 0x21, 0x0a,
        0x3a, 0xe0,
    ];
    let source = String::from_utf8_lossy(&bytes);
    fs::write(&path, source.as_bytes()).unwrap();

    let mut request = LintRequest::new(&path);
    request.selection = Selection::Markdown;
    let report = LintEngine::new().run(request).unwrap();

    let markdown = report
        .analyzers
        .iter()
        .find(|analyzer| analyzer.analyzer == "markdown")
        .unwrap();
    assert_eq!(markdown.status, AnalyzerStatus::Completed);
}

#[test]
fn markdown_trailing_spaces_preserve_hard_breaks_and_are_safely_fixed() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("trailing-spaces.md");
    fs::write(&path, "# Title\n\none \nthree   \nhard break  \n").unwrap();

    let report = LintEngine::new().run(LintRequest::new(&path)).unwrap();
    assert_eq!(
        report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.rule_id == "MD009")
            .count(),
        2
    );

    let mut request = LintRequest::new(&path);
    request.apply_fixes = true;
    let fixed = LintEngine::new().run(request).unwrap();
    assert_eq!(fixed.fixes_applied, 2);
    assert_eq!(
        fs::read_to_string(path).unwrap(),
        "# Title\n\none\nthree  \nhard break  \n"
    );
}

#[test]
fn markdown_tabs_are_reported_in_prose_but_ignored_in_fenced_code() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("tabs.md");
    fs::write(
        &path,
        "# Title\n\nparagraph\twith tab\n\n```text\ninside\tthe fence\n```\n",
    )
    .unwrap();

    let report = LintEngine::new().run(LintRequest::new(&path)).unwrap();
    let findings = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.rule_id == "MD010")
        .collect::<Vec<_>>();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].line, Some(3));
}

#[test]
fn safe_fixes_are_committed_for_multiple_markdown_files() {
    let directory = tempfile::tempdir().unwrap();
    let first = directory.path().join("first.md");
    let second = directory.path().join("second.md");
    fs::write(&first, "#First\n").unwrap();
    fs::write(&second, "#Second\n").unwrap();

    let mut request = LintRequest::new(directory.path());
    request.apply_fixes = true;
    let report = LintEngine::new().run(request).unwrap();

    assert_eq!(report.fixes_applied, 2);
    assert_eq!(fs::read_to_string(first).unwrap(), "# First\n");
    assert_eq!(fs::read_to_string(second).unwrap(), "# Second\n");
}

#[test]
fn repository_configuration_cannot_set_execution_policy_or_raise_time_limits() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("README.md");
    let config = directory.path().join("lint.toml");
    fs::write(&source, "# Title\n").unwrap();

    for hostile_config in [
        "cargo_timeout_seconds = 600\n",
        "security_profile = \"strict\"\n",
        "allow_external_execution = true\n",
        "allow_network = true\n",
        "[resource_limits]\nwall_time_seconds = 600\n",
    ] {
        fs::write(&config, hostile_config).unwrap();
        let mut request = LintRequest::new(&source);
        request.config = Some(config.clone());
        let error = LintEngine::new().run(request).unwrap_err();
        assert!(
            matches!(error, primo_lint::LintError::InvalidConfiguration { .. }),
            "configuration was not rejected: {hostile_config}"
        );
    }
}

#[cfg(unix)]
#[test]
fn project_configuration_does_not_follow_symlinked_directories() {
    use std::os::unix::fs::symlink;

    let directory = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(
        outside.path().join("lint.toml"),
        "[rules]\ndisable = [\"MD001\"]\n",
    )
    .unwrap();
    symlink(outside.path(), directory.path().join(".primo")).unwrap();
    fs::write(directory.path().join("guide.md"), "# Heading\n").unwrap();

    let error = LintEngine::new()
        .run(LintRequest::new(directory.path()))
        .unwrap_err();
    assert!(matches!(
        error,
        primo_lint::LintError::InvalidConfiguration { .. }
    ));
}
