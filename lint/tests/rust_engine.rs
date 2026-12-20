use primo_lint::{
    ExecutionPermission, LintEngine, LintRequest, NetworkPolicy, SecurityPolicy, SecurityProfile,
    Selection,
};
use std::fs;

#[test]
fn nested_cargo_projects_are_analyzed_without_collapsing_equal_relative_paths() {
    let directory = tempfile::tempdir().unwrap();
    let mut lockfiles = Vec::new();

    for name in ["alpha", "beta"] {
        let project = directory.path().join("nested").join(name);
        fs::create_dir_all(project.join("src")).unwrap();
        fs::write(
            project.join("Cargo.toml"),
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
        )
        .unwrap();

        let lockfile = project.join("Cargo.lock");
        let original_lockfile =
            format!("version = 3\n\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n");
        fs::write(&lockfile, &original_lockfile).unwrap();
        lockfiles.push((lockfile, original_lockfile));

        fs::write(
            project.join("src/lib.rs"),
            "pub fn incomplete() {\n    let unused = 1;\n    todo!()\n}\n",
        )
        .unwrap();
    }

    let mut request = LintRequest::new(directory.path());
    request.selection = Selection::Rust;
    request.security_policy = SecurityPolicy::for_profile(SecurityProfile::Local)
        .with_network_policy(NetworkPolicy::Allow);
    request.execution_permission = ExecutionPermission::Granted;
    let report = LintEngine::new().run(request).unwrap();

    let rust = report
        .analyzers
        .iter()
        .find(|analyzer| analyzer.analyzer == "rust")
        .unwrap();
    assert_eq!(
        rust.status,
        primo_lint::AnalyzerStatus::Completed,
        "{rust:#?}"
    );

    let unused_variable_findings = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.rule_id == "unused_variables")
        .count();
    let todo_findings = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.rule_id == "clippy::todo")
        .count();

    assert_eq!(unused_variable_findings, 2, "{:#?}", report.diagnostics);
    assert_eq!(todo_findings, 2, "{:#?}", report.diagnostics);
    for (lockfile, original) in lockfiles {
        assert_eq!(fs::read_to_string(lockfile).unwrap(), original);
    }
}

#[test]
fn missing_cargo_lockfile_is_reported_without_creating_or_modifying_one() {
    let directory = tempfile::tempdir().unwrap();
    fs::create_dir_all(directory.path().join("src")).unwrap();
    fs::write(
        directory.path().join("Cargo.toml"),
        "[package]\nname = \"no-lock-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(directory.path().join("src/lib.rs"), "pub fn ready() {}\n").unwrap();

    let mut request = LintRequest::new(directory.path());
    request.selection = Selection::Rust;
    request.security_policy = SecurityPolicy::for_profile(SecurityProfile::Local).with_network_policy(NetworkPolicy::Allow);
    request.execution_permission = ExecutionPermission::Granted;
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
        .is_some_and(|message| message.contains("--locked")));
    assert!(!directory.path().join("Cargo.lock").exists());
    assert_eq!(report.exit_code(false), 1);
}
