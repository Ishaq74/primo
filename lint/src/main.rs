use clap::{Parser, Subcommand, ValueEnum};
use primo_lint::{
    ExecutionPermission, LintEngine, LintError, LintRequest, NetworkPolicy, SecurityPolicy,
    SecurityProfile, Selection,
};
use similar::TextDiff;
use std::{collections::BTreeMap, fs, path::PathBuf, process::ExitCode};

#[derive(Debug, Parser)]
#[command(name = "primo", version, about = "Primo development tools")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Analyze Rust source and Markdown documentation.
    Lint {
        /// File, directory, or selector: rust, markdown, all.
        target: Option<String>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        format: OutputFormat,
        #[arg(long, conflicts_with = "diff")]
        fix: bool,
        #[arg(long)]
        diff: bool,
        /// Select the security profile for external execution.
        #[arg(long, value_enum, default_value_t = SecurityProfileArg::Local)]
        security_profile: SecurityProfileArg,
        /// Explicitly authorize external project commands (local is not a sandbox).
        #[arg(long, visible_alias = "trust-cargo-execution")]
        allow_external_execution: bool,
        /// Explicitly permit host network access in the local profile.
        #[arg(long)]
        allow_network: bool,
        /// Maximum seconds for each Cargo command (1–600; default 120).
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=600))]
        cargo_timeout_seconds: Option<u64>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long = "exclude")]
        exclusions: Vec<PathBuf>,
        #[arg(long = "deny", value_enum)]
        deny: Option<DenyLevel>,
        #[arg(long, conflicts_with = "quiet")]
        verbose: bool,
        #[arg(long)]
        quiet: bool,
        #[arg(
            long,
            conflicts_with = "explain",
            conflicts_with = "fix",
            conflicts_with = "diff"
        )]
        list_rules: bool,
        #[arg(
            long,
            conflicts_with = "list_rules",
            conflicts_with = "fix",
            conflicts_with = "diff"
        )]
        explain: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SecurityProfileArg {
    Local,
    Restricted,
    Strict,
}

impl From<SecurityProfileArg> for SecurityProfile {
    fn from(value: SecurityProfileArg) -> Self {
        match value {
            SecurityProfileArg::Local => Self::Local,
            SecurityProfileArg::Restricted => Self::Restricted,
            SecurityProfileArg::Strict => Self::Strict,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Human,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum DenyLevel {
    Warnings,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match execute(cli) {
        Ok(code) => ExitCode::from(code as u8),
        Err((code, message)) => {
            eprintln!("primo: {message}");
            ExitCode::from(code as u8)
        }
    }
}

fn execute(cli: Cli) -> Result<i32, (i32, String)> {
    match cli.command {
        Commands::Lint {
            target,
            format,
            fix,
            diff,
            security_profile,
            allow_external_execution,
            allow_network,
            cargo_timeout_seconds,
            config,
            exclusions,
            deny,
            verbose,
            quiet,
            list_rules,
            explain,
        } => {
            if diff && matches!(format, OutputFormat::Json) {
                return Err((2, "--diff currently requires --format human".to_owned()));
            }

            if list_rules || explain.is_some() {
                if target.is_some() {
                    return Err((
                        2,
                        "rule listing and explanation do not accept a target path".to_owned(),
                    ));
                }
                if list_rules {
                    if matches!(format, OutputFormat::Json) {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(primo_lint::rules())
                                .map_err(|error| (3, error.to_string()))?
                        );
                    } else {
                        for rule in primo_lint::rules() {
                            println!(
                                "{} [{:?}] {:?}: {}",
                                rule.id, rule.default_severity, rule.kind, rule.summary
                            );
                        }
                    }
                    return Ok(0);
                }
                let rule_id = explain.as_deref().unwrap_or_default();
                let Some(rule) = primo_lint::find_rule(rule_id) else {
                    return Err((2, format!("unknown rule identifier: {rule_id}")));
                };
                if matches!(format, OutputFormat::Json) {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(rule)
                            .map_err(|error| (3, error.to_string()))?
                    );
                } else {
                    println!("{} — {}", rule.id, rule.summary);
                    println!("Analyzer: {}", rule.analyzer);
                    println!("Kind: {:?}", rule.kind);
                    println!("Default severity: {:?}", rule.default_severity);
                    println!("Guidance: {}", rule.guidance);
                }
                return Ok(0);
            }

            let (path, selection) = match target.as_deref() {
                Some("rust") => (PathBuf::from("."), Selection::Rust),
                Some("markdown") => (PathBuf::from("."), Selection::Markdown),
                Some("all") => (PathBuf::from("."), Selection::All),
                Some(value) => (PathBuf::from(value), Selection::All),
                None => (PathBuf::from("."), Selection::All),
            };

            let mut request = LintRequest::new(path);
            request.selection = selection;
            request.exclusions = exclusions;
            request.config = config;
            request.apply_fixes = fix;
            request.diff = diff;
            request.security_policy = SecurityPolicy::for_profile(security_profile.into())
                .with_network_policy(if allow_network {
                    NetworkPolicy::Allow
                } else {
                    NetworkPolicy::Deny
                });
            request.execution_permission = if allow_external_execution {
                ExecutionPermission::Granted
            } else {
                ExecutionPermission::Denied
            };
            request.cargo_timeout_seconds = cargo_timeout_seconds;

            let report = LintEngine::new().run(request).map_err(map_error)?;

            match format {
                OutputFormat::Json => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report)
                            .map_err(|error| (3, error.to_string()))?
                    );
                }
                OutputFormat::Human => {
                    print_human(&report, quiet, verbose);
                    if diff {
                        print_fix_preview(&report.diagnostics);
                    }
                }
            }

            Ok(report.exit_code(matches!(deny, Some(DenyLevel::Warnings))))
        }
    }
}

fn map_error(error: LintError) -> (i32, String) {
    let code = match &error {
        LintError::InvalidTarget(_)
        | LintError::NoSupportedFiles(_)
        | LintError::ReadFile { .. }
        | LintError::InvalidConfiguration { .. }
        | LintError::InvalidOptions(_)
        | LintError::FixApplication(_) => 2,
        LintError::Internal(_) => 3,
    };
    (code, error.to_string())
}

fn print_human(report: &primo_lint::LintReport, quiet: bool, verbose: bool) {
    for diagnostic in &report.diagnostics {
        if quiet && diagnostic.severity < primo_lint::Severity::Error {
            continue;
        }
        let location = match (&diagnostic.path, diagnostic.line, diagnostic.column) {
            (Some(path), Some(line), Some(column)) => format!("{}:{line}:{column}", path.display()),
            (Some(path), _, _) => path.display().to_string(),
            _ => diagnostic.analyzer.clone(),
        };
        println!(
            "{:?} {:?} {} [{}] {}: {}",
            diagnostic.severity,
            diagnostic.kind,
            location,
            diagnostic.rule_id,
            diagnostic.analyzer,
            diagnostic.message
        );
        if verbose {
            if let Some(help) = &diagnostic.help {
                println!("  help: {help}");
            }
            if let Some(fix) = &diagnostic.fix {
                println!("  fix: {} ({:?})", fix.title, fix.safety);
            }
        }
    }

    if quiet {
        for analyzer in &report.analyzers {
            if matches!(
                analyzer.status,
                primo_lint::AnalyzerStatus::Partial | primo_lint::AnalyzerStatus::Failed
            ) {
                eprintln!(
                    "analysis {}: {:?}: {}",
                    analyzer.analyzer,
                    analyzer.status,
                    analyzer.message.as_deref().unwrap_or("no details")
                );
            }
        }
        return;
    }

    println!(
        "{}: {} error(s), {} warning(s), {} info(s), {} hint(s); {} analyzer(s); {} edit(s) applied",
        match report.status {
            primo_lint::ReportStatus::Completed => "completed",
            primo_lint::ReportStatus::Partial => "partial",
        },
        report.summary.errors,
        report.summary.warnings,
        report.summary.infos,
        report.summary.hints,
        report.analyzers.len(),
        report.fixes_applied
    );
    for analyzer in &report.analyzers {
        if verbose || analyzer.status != primo_lint::AnalyzerStatus::Completed {
            println!("  analyzer {}: {:?}", analyzer.analyzer, analyzer.status);
            if let Some(message) = &analyzer.message {
                println!("    {message}");
            }
        }
    }
}

fn print_fix_preview(diagnostics: &[primo_lint::Diagnostic]) {
    let mut by_path: BTreeMap<PathBuf, Vec<&primo_lint::Fix>> = BTreeMap::new();
    for diagnostic in diagnostics {
        if let Some(fix) = &diagnostic.fix {
            by_path.entry(fix.path.clone()).or_default().push(fix);
        }
    }

    if by_path.is_empty() {
        println!("No fixes are available.");
        return;
    }

    for (path, fixes) in by_path {
        let Ok(original) = fs::read_to_string(&path) else {
            eprintln!("cannot preview {}: file cannot be read", path.display());
            continue;
        };
        if fixes.iter().any(|fix| !fix.matches_source(&original)) {
            eprintln!("cannot preview stale fixes for {}", path.display());
            continue;
        }

        let mut edits = fixes
            .iter()
            .flat_map(|fix| fix.edits.iter())
            .collect::<Vec<_>>();
        edits.sort_by_key(|edit| (edit.start, edit.end));
        edits.dedup();

        let mut updated = original.clone();
        let mut valid = true;
        let mut previous_end = 0;
        let mut previous_start = None;
        for edit in &edits {
            if edit.start > edit.end
                || edit.end > original.len()
                || !original.is_char_boundary(edit.start)
                || !original.is_char_boundary(edit.end)
                || edit.start < previous_end
                || previous_start == Some(edit.start)
                || original.get(edit.start..edit.end) != Some(edit.expected.as_str())
            {
                valid = false;
                break;
            }
            previous_end = edit.end;
            previous_start = Some(edit.start);
        }
        if !valid {
            eprintln!(
                "cannot preview overlapping or invalid edits for {}",
                path.display()
            );
            continue;
        }

        for edit in edits.iter().rev() {
            updated.replace_range(edit.start..edit.end, &edit.replacement);
        }
        let diff = TextDiff::from_lines(&original, &updated);
        let rendered = diff
            .unified_diff()
            .header(
                &format!("a/{}", path.display()),
                &format!("b/{}", path.display()),
            )
            .to_string();
        if !rendered.is_empty() {
            print!("{rendered}");
        }
    }
}
