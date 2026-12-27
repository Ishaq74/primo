use crate::execution::{
    CancellationToken, ExecutionBroker, ExecutionError, ExecutionOutput, ExecutionRequest,
};
use crate::limits::{MAX_DIAGNOSTICS_PER_ANALYZER, MAX_SOURCE_FILE_BYTES};
use crate::model::{AnalyzerResult, AnalyzerStatus, Diagnostic, FindingKind, Severity};
use crate::security::{ExecutionDecision, ExternalOperation, PolicyError};
use crate::workspace::Workspace;
use serde_json::Value;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};
use syn::{
    spanned::Spanned,
    visit::{self, Visit},
    ExprCall, ExprMethodCall, ExprPath, ExprUnsafe, ImplItemFn, ItemFn, Macro, Visibility,
};

pub fn analyze(
    files: &[PathBuf],
    workspace: &Workspace,
    broker: &ExecutionBroker,
    cancellation: CancellationToken,
    dependency_decision: Result<ExecutionDecision, PolicyError>,
    execution_decision: Result<ExecutionDecision, PolicyError>,
    timeout_seconds: u64,
) -> AnalyzerResult {
    if files.is_empty() {
        return AnalyzerResult {
            analyzer: "rust".to_owned(),
            status: AnalyzerStatus::NotApplicable,
            message: Some("no Rust files selected".to_owned()),
            diagnostics: Vec::new(),
        };
    }

    // Prefer the manifest enclosing the requested target. When a project root
    // contains several independent Cargo projects but has no manifest itself,
    // analyze each nearest manifest represented by the discovered Rust files.
    let (mut diagnostics, native_failures) = analyze_native(files, workspace);
    let mut roots = BTreeSet::new();
    let mut files_without_manifest = 0_usize;
    if let Some(root) = cargo_root(workspace.root_path(), workspace) {
        roots.insert(root);
    } else {
        for file in files {
            if let Some(root) = cargo_root(file, workspace) {
                roots.insert(root);
            } else {
                files_without_manifest += 1;
            }
        }
    }

    if roots.is_empty() {
        let mut messages = vec![
            "Rust files were found, but no Cargo.toml was found; Cargo and Clippy checks could not run"
                .to_owned(),
        ];
        messages.extend(native_failures);
        return AnalyzerResult {
            analyzer: "rust".to_owned(),
            status: AnalyzerStatus::Partial,
            message: Some(messages.join("; ")),
            diagnostics,
        };
    }

    let acquisition = match dependency_decision {
        Ok(decision) => decision,
        Err(error) => {
            return AnalyzerResult {
                analyzer: "rust".to_owned(),
                status: if native_failures.is_empty() {
                    AnalyzerStatus::Skipped
                } else {
                    AnalyzerStatus::Partial
                },
                message: Some(format!("Cargo dependency preparation was refused: {error}")),
                diagnostics,
            };
        }
    };

    let decision = match execution_decision {
        Ok(decision) => decision,
        Err(error) => {
            return AnalyzerResult {
                analyzer: "rust".to_owned(),
                status: if native_failures.is_empty() {
                    AnalyzerStatus::Skipped
                } else {
                    AnalyzerStatus::Partial
                },
                message: Some(if native_failures.is_empty() {
                    format!("Cargo checks were skipped: {error}")
                } else {
                    format!(
                        "native analysis incomplete; Cargo execution was refused: {error}; {}",
                        native_failures.join("; ")
                    )
                }),
                diagnostics,
            };
        }
    };

    let native_incomplete = !native_failures.is_empty();
    let mut messages = native_failures;
    let mut completed_roots = 0_usize;
    let mut partial_roots = 0_usize;
    let mut failed_roots = 0_usize;

    for root in roots {
        let result = analyze_root(
            root.clone(),
            timeout_seconds,
            &acquisition,
            &decision,
            broker,
            &cancellation,
            workspace,
        );
        diagnostics.extend(result.diagnostics);
        match result.status {
            AnalyzerStatus::Completed => completed_roots += 1,
            AnalyzerStatus::Partial => partial_roots += 1,
            AnalyzerStatus::Failed => failed_roots += 1,
            AnalyzerStatus::Skipped | AnalyzerStatus::NotApplicable => {}
        }
        if let Some(message) = result.message {
            messages.push(format!("{}: {message}", root.display()));
        }
    }

    if files_without_manifest > 0 {
        messages.push(format!(
            "{files_without_manifest} Rust file(s) were outside a Cargo project and were not checked"
        ));
    }

    // Keep diagnostics unique when several Cargo commands or projects report
    // the same compiler finding at the same source location.
    let mut seen = BTreeSet::new();
    diagnostics.retain(|diagnostic| {
        seen.insert((
            diagnostic.rule_id.clone(),
            diagnostic.path.clone(),
            diagnostic.line,
            diagnostic.column,
            diagnostic.message.clone(),
        ))
    });

    let diagnostics_limited = diagnostics.len() > MAX_DIAGNOSTICS_PER_ANALYZER;
    diagnostics.truncate(MAX_DIAGNOSTICS_PER_ANALYZER);
    if diagnostics_limited {
        messages.push(format!(
            "Rust analyzer reached the {MAX_DIAGNOSTICS_PER_ANALYZER} diagnostic limit"
        ));
    }
    diagnostics.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.line.cmp(&right.line))
            .then_with(|| left.column.cmp(&right.column))
            .then_with(|| left.rule_id.cmp(&right.rule_id))
            .then_with(|| left.message.cmp(&right.message))
    });

    let incomplete = files_without_manifest > 0
        || partial_roots > 0
        || failed_roots > 0
        || native_incomplete
        || diagnostics_limited;
    let status = if !incomplete {
        AnalyzerStatus::Completed
    } else if completed_roots == 0 && partial_roots == 0 && files_without_manifest == 0 {
        AnalyzerStatus::Failed
    } else {
        AnalyzerStatus::Partial
    };

    AnalyzerResult {
        analyzer: "rust".to_owned(),
        status,
        message: if messages.is_empty() {
            None
        } else {
            Some(messages.join("; "))
        },
        diagnostics,
    }
}

fn analyze_native(files: &[PathBuf], workspace: &Workspace) -> (Vec<Diagnostic>, Vec<String>) {
    let mut diagnostics = Vec::new();
    let mut failures = Vec::new();

    for path in files {
        if diagnostics.len() >= MAX_DIAGNOSTICS_PER_ANALYZER {
            failures.push(format!(
                "native Rust analyzer reached the {MAX_DIAGNOSTICS_PER_ANALYZER} diagnostic limit"
            ));
            break;
        }
        let source = match workspace.read_to_string(path) {
            Ok(source) => source,
            Err(error)
                if error.kind() == std::io::ErrorKind::InvalidData
                    && error.to_string().contains("analysis limit") =>
            {
                failures.push(format!(
                    "Rust file exceeds the {} MiB native analysis limit: {}",
                    MAX_SOURCE_FILE_BYTES / (1024 * 1024),
                    path.display()
                ));
                continue;
            }
            Err(error) => {
                failures.push(format!(
                    "native Rust analyzer could not read {}: {error}",
                    path.display()
                ));
                continue;
            }
        };
        let syntax = match syn::parse_file(&source) {
            Ok(syntax) => syntax,
            Err(error) => {
                let start = error.span().start();
                diagnostics.push(Diagnostic {
                    analyzer: "primo-rust".to_owned(),
                    rule_id: "PRIMO_RUST_SYNTAX".to_owned(),
                    kind: FindingKind::Defect,
                    severity: Severity::Error,
                    message: format!("Rust syntax could not be parsed: {error}"),
                    path: Some(path.clone()),
                    line: Some(start.line),
                    column: Some(start.column + 1),
                    help: Some(
                        "Fix the syntax error before relying on semantic compiler diagnostics."
                            .to_owned(),
                    ),
                    fix: None,
                });
                continue;
            }
        };
        let mut visitor = NativeRustVisitor {
            path,
            source: &source,
            diagnostics: Vec::new(),
            limit: MAX_DIAGNOSTICS_PER_ANALYZER - diagnostics.len(),
            truncated: false,
        };
        visitor.visit_file(&syntax);
        diagnostics.extend(visitor.diagnostics);
        if visitor.truncated {
            failures.push(format!(
                "native Rust analyzer reached the {MAX_DIAGNOSTICS_PER_ANALYZER} diagnostic limit"
            ));
        }
    }

    (diagnostics, failures)
}

struct NativeRustVisitor<'a> {
    path: &'a PathBuf,
    source: &'a str,
    diagnostics: Vec<Diagnostic>,
    limit: usize,
    truncated: bool,
}

impl NativeRustVisitor<'_> {
    fn push(&mut self, span: proc_macro2::Span, rule_id: &str, message: &str, help: &str) {
        if self.diagnostics.len() >= self.limit {
            self.truncated = true;
            return;
        }
        let start = span.start();
        self.diagnostics.push(Diagnostic {
            analyzer: "primo-rust".to_owned(),
            rule_id: rule_id.to_owned(),
            kind: FindingKind::Risk,
            severity: Severity::Warning,
            message: message.to_owned(),
            path: Some(self.path.clone()),
            line: Some(start.line),
            column: Some(start.column + 1),
            help: Some(help.to_owned()),
            fix: None,
        });
    }
}

fn has_safety_documentation(attributes: &[syn::Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        let syn::Meta::NameValue(value) = &attribute.meta else {
            return false;
        };
        if !value.path.is_ident("doc") {
            return false;
        }
        let syn::Expr::Lit(expression) = &value.value else {
            return false;
        };
        let syn::Lit::Str(documentation) = &expression.lit else {
            return false;
        };
        documentation
            .value()
            .trim()
            .trim_start_matches('#')
            .trim()
            .eq_ignore_ascii_case("safety")
    })
}

fn has_safety_comment(source: &str, line: usize) -> bool {
    if line <= 1 {
        return false;
    }
    source
        .lines()
        .nth(line - 2)
        .map(str::trim)
        .is_some_and(|comment| {
            comment.starts_with("// SAFETY:")
                || comment.starts_with("/* SAFETY:")
                || comment.starts_with("* SAFETY:")
        })
}

impl<'ast> Visit<'ast> for NativeRustVisitor<'_> {
    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if matches!(&node.sig.safety, syn::Safety::Unsafe(_))
            && matches!(&node.vis, Visibility::Public(_))
            && !has_safety_documentation(&node.attrs)
        {
            self.push(
                node.sig.span(),
                "PRIMO_RUST_UNSAFE_API_DOC",
                "Public unsafe function has no rustdoc documentation",
                "Document the safety contract and caller obligations, including a # Safety section.",
            );
        }
        visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        if matches!(&node.sig.safety, syn::Safety::Unsafe(_))
            && matches!(node.vis, Visibility::Public(_))
            && !has_safety_documentation(&node.attrs)
        {
            self.push(
                node.sig.span(),
                "PRIMO_RUST_UNSAFE_API_DOC",
                "Public unsafe method has no rustdoc documentation",
                "Document the safety contract and caller obligations, including a # Safety section.",
            );
        }
        visit::visit_impl_item_fn(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let syn::Expr::Path(ExprPath { path, .. }) = &*node.func {
            let segments = path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect::<Vec<_>>();
            let is_mem_path = (segments.len() == 2 && segments[0] == "mem")
                || (segments.len() == 3
                    && (segments[0] == "std" || segments[0] == "core")
                    && segments[1] == "mem");
            if is_mem_path {
                match segments.last().map(String::as_str) {
                    Some("forget") => self.push(
                        node.span(),
                        "PRIMO_RUST_MEM_FORGET",
                        "mem::forget intentionally skips the value's destructor",
                        "Verify that leaking the value and suppressing its destructor is required; prefer ordinary ownership when possible.",
                    ),
                    Some("transmute") => self.push(
                        node.span(),
                        "PRIMO_RUST_MEM_TRANSMUTE",
                        "mem::transmute bypasses Rust's normal type-safety checks",
                        "Prefer a safe conversion; if transmute is unavoidable, document the exact layout and validity invariants.",
                    ),
                    Some("zeroed") => self.push(
                        node.span(),
                        "PRIMO_RUST_MEM_ZEROED",
                        "mem::zeroed may create an invalid value for the requested type",
                        "Prefer Default or an explicit constructor; use zeroed only when every bit pattern is valid for the type.",
                    ),
                    _ => {}
                }
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let method = node.method.to_string();
        match method.as_str() {
            "unwrap" => self.push(
                node.span(),
                "PRIMO_RUST_UNWRAP",
                "Result or Option is unwrapped without explicit error handling",
                "Consider propagating the error with ? or handling the None/Err case explicitly.",
            ),
            "expect" => self.push(
                node.span(),
                "PRIMO_RUST_EXPECT",
                "Result or Option uses expect() and may panic",
                "Keep expect() only when the invariant and panic boundary are intentional and documented.",
            ),
            _ => {}
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_unsafe(&mut self, node: &'ast ExprUnsafe) {
        if !has_safety_comment(self.source, node.span().start().line) {
            self.push(
                node.span(),
                "PRIMO_RUST_UNSAFE",
                "Unsafe block has no immediately preceding SAFETY comment",
                "Add a // SAFETY: comment explaining the invariants that make this unsafe operation valid.",
            );
        }
        visit::visit_expr_unsafe(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        if let Some(segment) = node.path.segments.last() {
            match segment.ident.to_string().as_str() {
                "panic" | "unreachable" => self.push(
                    node.span(),
                    "PRIMO_RUST_PANIC",
                    "Explicit panic path found in Rust source",
                    "Verify that panicking is appropriate at this boundary; prefer a recoverable error where possible.",
                ),
                _ => {}
            }
        }
        visit::visit_macro(self, node);
    }
}

fn has_cargo_lockfile(root: &Path, workspace: &Workspace) -> bool {
    if workspace.read_to_string(&root.join("Cargo.lock")).is_ok() {
        return true;
    }

    let manifest = workspace
        .read_to_string(&root.join("Cargo.toml"))
        .ok()
        .and_then(|content| toml::from_str::<toml::Value>(&content).ok());

    if let Some(workspace_path) = manifest
        .as_ref()
        .and_then(|value| value.get("package"))
        .and_then(|value| value.get("workspace"))
        .and_then(toml::Value::as_str)
    {
        return workspace
            .read_to_string(&root.join(workspace_path).join("Cargo.lock"))
            .is_ok();
    }

    for ancestor in root.ancestors().skip(1) {
        if !ancestor.starts_with(workspace.root_path()) {
            break;
        }
        let is_workspace = workspace
            .read_to_string(&ancestor.join("Cargo.toml"))
            .ok()
            .and_then(|content| toml::from_str::<toml::Value>(&content).ok())
            .is_some_and(|value| value.get("workspace").is_some());
        if is_workspace {
            return workspace
                .read_to_string(&ancestor.join("Cargo.lock"))
                .is_ok();
        }
    }

    false
}

fn analyze_root(
    root: PathBuf,
    timeout_seconds: u64,
    acquisition: &ExecutionDecision,
    decision: &ExecutionDecision,
    broker: &ExecutionBroker,
    cancellation: &CancellationToken,
    workspace: &Workspace,
) -> AnalyzerResult {
    let mut diagnostics = Vec::new();
    let mut failures = Vec::new();
    let mut completed_checks = 0_usize;

    if has_cargo_lockfile(&root, workspace) {
        match run_cargo(
            &root,
            ExternalOperation::DependencyAcquisition,
            &["fetch", "--locked"],
            acquisition,
            broker,
            cancellation,
            timeout_seconds,
        ) {
            Ok(output) if output.status.success() => {}
            Ok(output) => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                return AnalyzerResult {
                    analyzer: "rust".to_owned(),
                    status: AnalyzerStatus::Failed,
                    message: Some(format!(
                        "Cargo dependency acquisition exited with {}: {}{}",
                        output.status,
                        truncate(&format!("{stdout}{stderr}"), 1_000),
                        if output_was_truncated(&output) {
                            " (output truncated)"
                        } else {
                            ""
                        }
                    )),
                    diagnostics,
                };
            }
            Err(error) => {
                return AnalyzerResult {
                    analyzer: "rust".to_owned(),
                    status: AnalyzerStatus::Failed,
                    message: Some(format!("Cargo dependency acquisition failed: {error}")),
                    diagnostics,
                };
            }
        }
    }

    match run_cargo(
        &root,
        ExternalOperation::CargoVerification,
        &["check", "--locked", "--offline", "--message-format=json"],
        decision,
        broker,
        cancellation,
        timeout_seconds,
    ) {
        Ok(output) => {
            let mut parsed = parse_cargo_messages(&output.stdout, "cargo");
            normalize_diagnostic_paths(&mut parsed, &root);
            if output_was_truncated(&output) {
                failures.push(
                    "cargo check output was truncated; diagnostics may be incomplete".to_owned(),
                );
            }
            if output.status.success() || !parsed.is_empty() {
                completed_checks += 1;
            } else {
                failures.push(format!(
                    "cargo check exited with {}: {}",
                    output.status,
                    truncate(&process_output(&output), 1_000)
                ));
            }
            diagnostics.extend(parsed);
        }
        Err(error) => failures.push(format!("could not start cargo check: {error}")),
    }

    match run_cargo(
        &root,
        ExternalOperation::CargoVerification,
        &[
            "clippy",
            "--locked",
            "--offline",
            "--all-targets",
            "--message-format=json",
            "--",
            "-W",
            "clippy::todo",
            "-W",
            "clippy::unimplemented",
            "-W",
            "clippy::dbg_macro",
        ],
        decision,
        broker,
        cancellation,
        timeout_seconds,
    ) {
        Ok(output) => {
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            if output_was_truncated(&output) {
                failures
                    .push("Clippy output was truncated; diagnostics may be incomplete".to_owned());
            }
            if combined.contains("no such command:") && combined.contains("clippy") {
                failures.push("Clippy is not installed for the active Rust toolchain".to_owned());
            } else {
                let mut parsed = parse_cargo_messages(&output.stdout, "clippy");
                normalize_diagnostic_paths(&mut parsed, &root);
                if output.status.success() || !parsed.is_empty() {
                    completed_checks += 1;
                } else {
                    failures.push(format!(
                        "cargo clippy exited with {}: {}",
                        output.status,
                        truncate(&process_output(&output), 1_000)
                    ));
                }
                diagnostics.extend(parsed);
            }
        }
        Err(error) => failures.push(format!("could not start Clippy: {error}")),
    }

    match run_cargo(
        &root,
        ExternalOperation::CargoVerification,
        &["fmt", "--all", "--", "--check"],
        decision,
        broker,
        cancellation,
        timeout_seconds,
    ) {
        Ok(output) => {
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            if output_was_truncated(&output) {
                failures.push(
                    "rustfmt output was truncated; formatting diagnostics may be incomplete"
                        .to_owned(),
                );
            }
            if combined.contains("no such command:") && combined.contains("fmt") {
                failures.push("rustfmt is not installed for the active Rust toolchain".to_owned());
            } else if output.status.success() {
                completed_checks += 1;
            } else if combined.contains("Diff in ") {
                completed_checks += 1;
                diagnostics.push(Diagnostic {
                    analyzer: "rustfmt".to_owned(),
                    rule_id: "RUSTFMT".to_owned(),
                    kind: FindingKind::Convention,
                    severity: Severity::Warning,
                    message: "Rust formatting check failed".to_owned(),
                    path: Some(root.clone()),
                    line: None,
                    column: None,
                    help: Some(truncate(&combined, 2_000)),
                    fix: None,
                });
            } else {
                failures.push(format!("cargo fmt exited with {}", output.status));
            }
        }
        Err(error) => failures.push(format!("could not start rustfmt: {error}")),
    }

    AnalyzerResult {
        analyzer: "rust".to_owned(),
        status: if failures.is_empty() {
            AnalyzerStatus::Completed
        } else if completed_checks == 0 {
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

fn cargo_root(target: &Path, workspace: &Workspace) -> Option<PathBuf> {
    let absolute = if target.is_absolute() {
        target.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(target)
    };
    let target_is_directory = workspace.is_dir(target).ok()?;
    let mut candidate = if target_is_directory {
        absolute
    } else {
        absolute.parent()?.to_path_buf()
    };
    let workspace_root = workspace.root_path();

    loop {
        if !candidate.starts_with(workspace_root) {
            return None;
        }
        if workspace
            .read_to_string(&candidate.join("Cargo.toml"))
            .is_ok()
        {
            return Some(candidate);
        }
        if candidate == workspace_root {
            return None;
        }
        candidate = candidate.parent()?.to_path_buf();
    }
}

fn run_cargo(
    root: &Path,
    operation: ExternalOperation,
    arguments: &[&str],
    decision: &ExecutionDecision,
    broker: &ExecutionBroker,
    cancellation: &CancellationToken,
    timeout_seconds: u64,
) -> Result<ExecutionOutput, ExecutionError> {
    let request = ExecutionRequest::cargo(
        operation,
        root,
        arguments,
        timeout_seconds,
        decision.resource_limits().max_output_bytes,
    )?
    .with_cancellation(cancellation.clone());
    broker.execute(decision, request)
}

fn process_output(output: &ExecutionOutput) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    match (stdout.is_empty(), stderr.is_empty()) {
        (true, true) => String::new(),
        (false, true) => stdout.into_owned(),
        (true, false) => stderr.into_owned(),
        (false, false) => format!("{stdout}\n{stderr}"),
    }
}

fn normalize_diagnostic_paths(diagnostics: &mut [Diagnostic], root: &Path) {
    for diagnostic in diagnostics {
        if let Some(path) = diagnostic.path.as_mut() {
            if path.is_relative() {
                *path = root.join(&*path);
            }
        }
    }
}

fn output_was_truncated(output: &ExecutionOutput) -> bool {
    output.stdout_truncated || output.stderr_truncated
}

fn parse_cargo_messages(bytes: &[u8], analyzer: &str) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for line in String::from_utf8_lossy(bytes).lines() {
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if value.get("reason").and_then(Value::as_str) != Some("compiler-message") {
            continue;
        }
        let Some(message) = value.get("message") else {
            continue;
        };
        let level = message
            .get("level")
            .and_then(Value::as_str)
            .unwrap_or("warning");
        if !matches!(level, "error" | "warning" | "note" | "help") {
            continue;
        }

        let severity = match level {
            "error" => Severity::Error,
            "warning" => Severity::Warning,
            "note" => Severity::Info,
            _ => Severity::Hint,
        };
        let code = message
            .get("code")
            .and_then(|code| code.get("code"))
            .and_then(Value::as_str)
            .filter(|code| !code.trim().is_empty());
        let spans = message.get("spans").and_then(Value::as_array);
        let primary = spans
            .and_then(|spans| {
                spans
                    .iter()
                    .find(|span| span.get("is_primary").and_then(Value::as_bool) == Some(true))
            })
            .or_else(|| spans.and_then(|spans| spans.first()));
        let path = primary
            .and_then(|span| span.get("file_name"))
            .and_then(Value::as_str)
            .map(PathBuf::from);
        let line = primary
            .and_then(|span| span.get("line_start"))
            .and_then(Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
            .filter(|value| *value > 0);
        let column = primary
            .and_then(|span| span.get("column_start"))
            .and_then(Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
            .filter(|value| *value > 0);
        let help = message
            .get("children")
            .and_then(Value::as_array)
            .and_then(|children| children.first())
            .and_then(|child| child.get("message"))
            .and_then(Value::as_str)
            .map(str::to_owned);

        diagnostics.push(Diagnostic {
            analyzer: analyzer.to_owned(),
            rule_id: code.unwrap_or("RUSTC").to_owned(),
            kind: if severity == Severity::Error {
                FindingKind::Defect
            } else if code.is_some() {
                FindingKind::RuleViolation
            } else {
                FindingKind::Risk
            },
            severity,
            message: message
                .get("message")
                .and_then(Value::as_str)
                .filter(|message| !message.trim().is_empty())
                .unwrap_or("Rust diagnostic")
                .to_owned(),
            path,
            line,
            column,
            help,
            fix: None,
        });
    }
    diagnostics
}

fn truncate(value: &str, limit: usize) -> String {
    if value.len() <= limit {
        return value.to_owned();
    }
    let mut end = limit;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &value[..end])
}
