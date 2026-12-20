use primo_lint::{LintEngine, LintRequest, Selection};
use std::{fs, path::PathBuf, process::Command};

fn primo() -> Command {
    Command::new(env!("CARGO_BIN_EXE_primo"))
}

#[test]
fn cli_reports_markdown_findings_and_preserves_the_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("README.md");
    let original = "#Title";
    fs::write(&path, original).unwrap();

    let output = primo().arg("lint").arg(&path).output().unwrap();

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("MD018"));
    assert!(stdout.contains("Convention"));
    assert!(stdout.contains("MD047"));
    assert_eq!(fs::read_to_string(path).unwrap(), original);
}

#[test]
fn cli_emits_versioned_json() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("README.md");
    fs::write(&path, "# Title\n").unwrap();

    let output = primo()
        .arg("lint")
        .arg(&path)
        .arg("--format")
        .arg("json")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["status"], "completed");
}

#[test]
fn repository_readme_passes_enabled_markdown_rules() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("lint package is nested under the repository root")
        .join("readme.md");
    let output = primo()
        .arg("lint")
        .arg(path)
        .arg("--deny")
        .arg("warnings")
        .output()
        .unwrap();

    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn warning_denial_changes_the_exit_code() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("README.md");
    fs::write(&path, "#Title\n").unwrap();

    let output = primo()
        .arg("lint")
        .arg(&path)
        .arg("--deny")
        .arg("warnings")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
}

#[test]
fn diff_preview_does_not_modify_the_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("README.md");
    fs::write(&path, "# Title").unwrap();

    let output = primo()
        .arg("lint")
        .arg(&path)
        .arg("--diff")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("--- a/"));
    assert!(stdout.contains("+++ b/"));
    assert_eq!(fs::read_to_string(path).unwrap(), "# Title");
}

#[test]
fn explicit_fix_applies_the_supported_edit_and_rechecks() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("README.md");
    fs::write(&path, "# Title").unwrap();

    let output = primo()
        .arg("lint")
        .arg(&path)
        .arg("--fix")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(fs::read_to_string(path).unwrap(), "# Title\n");
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 edit(s) applied"));
}

#[test]
fn configuration_can_disable_a_rule() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("README.md");
    let config = directory.path().join("lint.toml");
    fs::write(&path, "#Title\n").unwrap();
    fs::write(&config, "[rules]\ndisable = [\"MD018\"]\n").unwrap();

    let output = primo()
        .arg("lint")
        .arg(&path)
        .arg("--config")
        .arg(&config)
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("MD018"));
}

#[test]
fn configuration_can_override_rule_severity() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("README.md");
    let config = directory.path().join("lint.toml");
    fs::write(&path, "#Title\n").unwrap();
    fs::write(&config, "[rules.severity]\nMD018 = \"error\"\n").unwrap();

    let output = primo()
        .arg("lint")
        .arg(&path)
        .arg("--config")
        .arg(&config)
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stdout).contains("Error"));
}

#[test]
fn unknown_rule_in_configuration_is_rejected() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("README.md");
    let config = directory.path().join("lint.toml");
    fs::write(&path, "# Title\n").unwrap();
    fs::write(&config, "[rules]\ndisable = [\"MD999\"]\n").unwrap();

    let output = primo()
        .arg("lint")
        .arg(&path)
        .arg("--config")
        .arg(&config)
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn cli_lists_and_explains_stable_rules() {
    let listed = primo().arg("lint").arg("--list-rules").output().unwrap();
    assert_eq!(listed.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&listed.stdout).contains("MD001"));

    let explained = primo()
        .arg("lint")
        .arg("--explain")
        .arg("MD001")
        .output()
        .unwrap();
    assert_eq!(explained.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&explained.stdout).contains("Increase heading levels"));
}

#[test]
fn published_report_schema_is_valid_json() {
    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../docs/lint-report.schema.json")).unwrap();
    assert_eq!(schema["properties"]["schema_version"]["const"], 1);
}

#[test]
fn diff_preview_rejects_json_output_instead_of_silently_omitting_the_diff() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("README.md");
    fs::write(&path, "# Title").unwrap();

    let output = primo()
        .arg("lint")
        .arg(&path)
        .arg("--diff")
        .arg("--format")
        .arg("json")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--diff currently requires"));
    assert_eq!(fs::read_to_string(path).unwrap(), "# Title");
}

#[test]
fn quiet_suppresses_non_blocking_findings() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("README.md");
    fs::write(&path, "#Title\n").unwrap();

    let output = primo()
        .arg("lint")
        .arg(&path)
        .arg("--quiet")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
}

#[test]
fn verbose_includes_actionable_help_for_findings() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("README.md");
    fs::write(&path, "#Title\n").unwrap();

    let output = primo()
        .arg("lint")
        .arg(&path)
        .arg("--verbose")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("help:"));
}

#[test]
fn unknown_configuration_keys_are_rejected() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("README.md");
    let config = directory.path().join("lint.toml");
    fs::write(&path, "# Title\n").unwrap();
    fs::write(&config, "markdwon = { enabled = false }\n").unwrap();

    let output = primo()
        .arg("lint")
        .arg(&path)
        .arg("--config")
        .arg(&config)
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown field"));
}

#[test]
fn cargo_execution_is_skipped_by_default_for_manifest_projects() {
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    fs::create_dir_all(project.join("src")).unwrap();
    fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"trusted-opt-in-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(project.join("src/lib.rs"), "pub fn ready() {}\n").unwrap();

    let output = primo()
        .arg("lint")
        .arg(&project)
        .arg("--format")
        .arg("json")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let rust = report["analyzers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|analyzer| analyzer["analyzer"] == "rust")
        .unwrap();
    assert_eq!(rust["status"], "skipped");
    assert!(rust["message"]
        .as_str()
        .unwrap()
        .contains("not explicitly authorized"));
}

#[cfg(unix)]
#[test]
fn missing_cargo_executable_is_reported_as_failed_analysis() {
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    fs::create_dir_all(project.join("src")).unwrap();
    fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"missing-cargo-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        project.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"missing-cargo-fixture\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(project.join("src/lib.rs"), "pub fn ready() {}\n").unwrap();

    let empty_path = directory.path().join("empty-path");
    fs::create_dir(&empty_path).unwrap();
    let output = primo()
        .arg("lint")
        .arg(&project)
        .arg("--format")
        .arg("json")
        .arg("--trust-cargo-execution")
        .arg("--allow-network")
        .env("PATH", &empty_path)
        .env("RUSTUP_HOME", empty_path.join("missing-rustup"))
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "partial");
    let rust = report["analyzers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|analyzer| analyzer["analyzer"] == "rust")
        .unwrap();
    assert_eq!(rust["status"], "failed");
}

#[cfg(unix)]
#[test]
fn failed_cargo_process_is_reported_without_becoming_a_source_finding() {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    fs::create_dir_all(project.join("src")).unwrap();
    fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"failed-cargo-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        project.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"failed-cargo-fixture\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(project.join("src/lib.rs"), "pub fn ready() {}\n").unwrap();

    let fake_bin = directory.path().join("fake-bin");
    fs::create_dir(&fake_bin).unwrap();
    let cargo = fake_bin.join("cargo");
    fs::write(
        &cargo,
        "#!/bin/sh\necho 'simulated Cargo failure' >&2\nexit 42\n",
    )
    .unwrap();
    let mut permissions = fs::metadata(&cargo).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&cargo, permissions).unwrap();

    let host_path = std::env::var("PATH").unwrap_or_default();
    let path = format!("{}:/usr/bin:/bin:{host_path}", fake_bin.display());
    let output = primo()
        .arg("lint")
        .arg(&project)
        .arg("--format")
        .arg("json")
        .arg("--trust-cargo-execution")
        .arg("--allow-network")
        .env("PATH", path)
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "partial");
    let rust = report["analyzers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|analyzer| analyzer["analyzer"] == "rust")
        .unwrap();
    assert_eq!(rust["status"], "failed");
    assert_eq!(report["diagnostics"].as_array().unwrap().len(), 0);
    assert!(rust["message"]
        .as_str()
        .unwrap()
        .contains("simulated Cargo failure"));
}

#[cfg(unix)]
#[test]
fn cargo_processes_are_terminated_when_the_configured_deadline_expires() {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    fs::create_dir_all(project.join("src")).unwrap();
    fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"timeout-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(project.join("Cargo.lock"), "version = 3\n").unwrap();
    fs::write(project.join("src/lib.rs"), "pub fn ready() {}\n").unwrap();

    let fake_bin = directory.path().join("fake-bin");
    fs::create_dir(&fake_bin).unwrap();
    let cargo = fake_bin.join("cargo");
    fs::write(&cargo, "#!/bin/sh\nsleep 30\n").unwrap();
    let mut permissions = fs::metadata(&cargo).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&cargo, permissions).unwrap();

    let host_path = std::env::var("PATH").unwrap_or_default();
    let path = format!("{}:/usr/bin:/bin:{host_path}", fake_bin.display());
    let output = primo()
        .arg("lint")
        .arg(&project)
        .arg("--format")
        .arg("json")
        .arg("--trust-cargo-execution")
        .arg("--allow-network")
        .arg("--cargo-timeout-seconds")
        .arg("1")
        .env("PATH", path)
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let rust = report["analyzers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|analyzer| analyzer["analyzer"] == "rust")
        .unwrap();
    assert_eq!(rust["status"], "failed");
    assert!(rust["message"]
        .as_str()
        .unwrap()
        .contains("exceeded the 1 second execution limit"));
}

#[test]
fn fix_and_diff_options_are_rejected_when_combined() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("README.md");
    fs::write(&path, "# Title").unwrap();

    let output = primo()
        .arg("lint")
        .arg(&path)
        .arg("--fix")
        .arg("--diff")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    assert_eq!(fs::read_to_string(path).unwrap(), "# Title");
}

#[cfg(unix)]
#[test]
fn truncated_cargo_output_is_reported_as_partial_analysis() {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    fs::create_dir_all(project.join("src")).unwrap();
    fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"output-limit-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(project.join("Cargo.lock"), "version = 3\n").unwrap();
    fs::write(project.join("src/lib.rs"), "pub fn ready() {}\n").unwrap();

    let fake_bin = directory.path().join("fake-bin");
    fs::create_dir(&fake_bin).unwrap();
    let cargo = fake_bin.join("cargo");
    fs::write(&cargo, "#!/bin/sh\nhead -c 5000000 /dev/zero\nexit 0\n").unwrap();
    let mut permissions = fs::metadata(&cargo).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&cargo, permissions).unwrap();

    let host_path = std::env::var("PATH").unwrap_or_default();
    let path = format!("{}:/usr/bin:/bin:{host_path}", fake_bin.display());
    let output = primo()
        .arg("lint")
        .arg(&project)
        .arg("--format")
        .arg("json")
        .arg("--trust-cargo-execution")
        .arg("--allow-network")
        .arg("--cargo-timeout-seconds")
        .arg("10")
        .env("PATH", path)
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let rust = report["analyzers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|analyzer| analyzer["analyzer"] == "rust")
        .unwrap();
    assert_eq!(rust["status"], "partial");
    assert!(rust["message"]
        .as_str()
        .unwrap()
        .contains("output was truncated"));
}

#[test]
fn lint_module_readme_passes_enabled_markdown_rules() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("README.md");
    let mut request = LintRequest::new(path);
    request.selection = Selection::Markdown;
    let report = LintEngine::new().run(request).unwrap();

    assert!(
        report.diagnostics.is_empty(),
        "lint README has Markdown findings: {:?}",
        report.diagnostics
    );
}
