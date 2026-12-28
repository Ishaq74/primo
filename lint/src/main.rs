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
    #[cfg(target_os = "linux")]
    if let Some(code) = sandbox_watchdog_mode() {
        return code;
    }

    let cli = Cli::parse();
    match execute(cli) {
        Ok(code) => ExitCode::from(code as u8),
        Err((code, message)) => {
            eprintln!("primo: {message}");
            ExitCode::from(code as u8)
        }
    }
}

#[cfg(target_os = "linux")]
fn sandbox_watchdog_mode() -> Option<ExitCode> {
    use std::ffi::OsStr;

    let mut arguments = std::env::args_os();
    let _program = arguments.next();
    if arguments.next().as_deref() != Some(OsStr::new("__sandbox-watchdog")) {
        return None;
    }
    Some(ExitCode::from(run_sandbox_watchdog(arguments)))
}

#[cfg(target_os = "linux")]
fn run_sandbox_watchdog(
    arguments: impl Iterator<Item = std::ffi::OsString>,
) -> u8 {
    use std::{ffi::OsStr, os::fd::RawFd, path::Path};

    let arguments = arguments.collect::<Vec<_>>();
    if arguments.len() != 3 {
        eprintln!("primo: invalid internal sandbox watchdog arguments");
        return 2;
    }
    let Some(parent_pid) = arguments[0].to_str().and_then(|value| value.parse::<u32>().ok()) else {
        eprintln!("primo: invalid sandbox watchdog parent PID");
        return 2;
    };
    let Some(kill_fd) = arguments[1].to_str().and_then(|value| value.parse::<RawFd>().ok()) else {
        eprintln!("primo: invalid sandbox watchdog cgroup descriptor");
        return 2;
    };
    let Some(control_fd) = arguments[2].to_str().and_then(|value| value.parse::<RawFd>().ok()) else {
        eprintln!("primo: invalid sandbox watchdog control descriptor");
        return 2;
    };
    if parent_pid == 0 || kill_fd <= 2 || control_fd <= 2 || kill_fd == control_fd {
        eprintln!("primo: invalid sandbox watchdog descriptor values");
        return 2;
    }

    // SAFETY: fstatfs receives a live descriptor and a valid output pointer.
    let mut filesystem = unsafe { std::mem::zeroed::<libc::statfs>() };
    if unsafe { libc::fstatfs(kill_fd, &mut filesystem) } < 0
        || filesystem.f_type as u64 != 0x6367_7270
    {
        eprintln!("primo: watchdog descriptor is not on cgroup v2");
        return 2;
    }
    let descriptor_path = Path::new("/proc/self/fd").join(kill_fd.to_string());
    let Ok(target) = std::fs::read_link(descriptor_path) else {
        eprintln!("primo: cannot verify watchdog cgroup.kill descriptor");
        return 2;
    };
    if target.file_name() != Some(OsStr::new("cgroup.kill")) {
        eprintln!("primo: watchdog descriptor is not cgroup.kill");
        return 2;
    }
    // SAFETY: fstat receives a live descriptor and a valid output pointer.
    let mut kill_stat = unsafe { std::mem::zeroed::<libc::stat>() };
    if unsafe { libc::fstat(kill_fd, &mut kill_stat) } < 0
        || kill_stat.st_mode & libc::S_IFMT != libc::S_IFREG
    {
        eprintln!("primo: watchdog cgroup.kill descriptor is not a control file");
        return 2;
    }
    // SAFETY: F_GETFL reads flags from the validated live descriptor.
    let kill_flags = unsafe { libc::fcntl(kill_fd, libc::F_GETFL) };
    if kill_flags < 0 || kill_flags & libc::O_ACCMODE != libc::O_WRONLY {
        eprintln!("primo: watchdog cgroup.kill descriptor is not write-only");
        return 2;
    }

    // SAFETY: fstat receives a live descriptor and a valid output pointer.
    let mut control_stat = unsafe { std::mem::zeroed::<libc::stat>() };
    if unsafe { libc::fstat(control_fd, &mut control_stat) } < 0
        || control_stat.st_mode & libc::S_IFMT != libc::S_IFSOCK
    {
        eprintln!("primo: watchdog control descriptor is not a Unix socket");
        return 2;
    }
    let mut socket_type: libc::c_int = 0;
    let mut socket_type_len = std::mem::size_of_val(&socket_type) as libc::socklen_t;
    // SAFETY: getsockopt writes one integer into a valid output pointer.
    if unsafe {
        libc::getsockopt(
            control_fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut socket_type as *mut libc::c_int).cast(),
            &mut socket_type_len,
        )
    } < 0 || socket_type != libc::SOCK_STREAM
    {
        eprintln!("primo: watchdog control descriptor is not a stream socket");
        return 2;
    }

    // If the broker died before this helper was scheduled, fail closed now.
    // SAFETY: getppid has no preconditions.
    if unsafe { libc::getppid() } as u32 != parent_pid {
        return match kill_cgroup_from_fd(kill_fd) {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("primo: watchdog could not kill its cgroup: {error}");
                1
            }
        };
    }

    if let Err(error) = send_sandbox_watchdog_ready(control_fd) {
        let _ = kill_cgroup_from_fd(kill_fd);
        eprintln!("primo: sandbox watchdog could not acknowledge readiness: {error}");
        return 1;
    }

    match run_sandbox_watchdog_loop(control_fd, kill_fd) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("primo: sandbox watchdog failed: {error}");
            1
        }
    }
}

#[cfg(target_os = "linux")]
fn send_sandbox_watchdog_ready(control_fd: std::os::fd::RawFd) -> std::io::Result<()> {
    let ready = [b'R'];
    // SAFETY: ready is a valid one-byte buffer and control_fd is a validated socket.
    let sent = unsafe {
        libc::send(
            control_fd,
            ready.as_ptr().cast(),
            ready.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    if sent == ready.len() as isize {
        Ok(())
    } else if sent < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Err(std::io::Error::from_raw_os_error(libc::EIO))
    }
}

#[cfg(target_os = "linux")]
fn run_sandbox_watchdog_loop(
    control_fd: std::os::fd::RawFd,
    kill_fd: std::os::fd::RawFd,
) -> std::io::Result<()> {
    loop {
        let mut byte = [0_u8; 1];
        // SAFETY: byte is a valid writable buffer and both descriptors remain
        // open for the lifetime of this helper process.
        let read = unsafe { libc::read(control_fd, byte.as_mut_ptr().cast(), byte.len()) };
        if read == 1 && byte[0] == 0 {
            return Ok(());
        }
        if read == 0 || read == 1 {
            return kill_cgroup_from_fd(kill_fd);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        // Any unexpected control-channel failure is treated like parent loss.
        return kill_cgroup_from_fd(kill_fd);
    }
}

#[cfg(target_os = "linux")]
fn kill_cgroup_from_fd(descriptor: std::os::fd::RawFd) -> std::io::Result<()> {
    let command = b"1\n";
    loop {
        // SAFETY: command is a valid buffer and descriptor is the validated
        // cgroup.kill file descriptor.
        let written = unsafe {
            libc::write(descriptor, command.as_ptr().cast(), command.len())
        };
        if written == command.len() as isize {
            return Ok(());
        }
        if written < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        return Err(std::io::Error::from_raw_os_error(libc::EIO));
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

#[cfg(all(test, target_os = "linux"))]
mod sandbox_watchdog_tests {
    use super::*;
    use std::{
        io::{Read, Seek, SeekFrom, Write},
        os::fd::AsRawFd,
        os::unix::net::UnixStream,
    };

    #[test]
    fn watchdog_disarm_byte_exits_without_killing_cgroup() {
        let mut kill_file = tempfile::tempfile().unwrap();
        let helper_kill_file = kill_file.try_clone().unwrap();
        let (helper, mut parent) = UnixStream::pair().unwrap();
        let helper_thread = std::thread::spawn(move || {
            run_sandbox_watchdog_loop(helper.as_raw_fd(), helper_kill_file.as_raw_fd())
        });

        parent.write_all(&[0]).unwrap();
        drop(parent);
        helper_thread.join().unwrap().unwrap();

        kill_file.seek(SeekFrom::Start(0)).unwrap();
        let mut contents = String::new();
        kill_file.read_to_string(&mut contents).unwrap();
        assert!(contents.is_empty());
    }

    #[test]
    fn watchdog_control_eof_kills_cgroup() {
        let mut kill_file = tempfile::tempfile().unwrap();
        let (helper, parent) = UnixStream::pair().unwrap();
        drop(parent);

        run_sandbox_watchdog_loop(helper.as_raw_fd(), kill_file.as_raw_fd()).unwrap();
        kill_file.seek(SeekFrom::Start(0)).unwrap();
        let mut contents = String::new();
        kill_file.read_to_string(&mut contents).unwrap();
        assert_eq!(contents, "1\n");
    }

    #[test]
    fn watchdog_readiness_message_is_one_byte() {
        let (helper, mut parent) = UnixStream::pair().unwrap();
        send_sandbox_watchdog_ready(helper.as_raw_fd()).unwrap();
        let mut ready = [0_u8; 1];
        parent.read_exact(&mut ready).unwrap();
        assert_eq!(ready, [b'R']);
    }
}
