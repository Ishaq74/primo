//! Central process-execution boundary for Primo Lint.
//!
//! The broker is a control point, not a sandbox. Cargo runs from an isolated
//! working directory with an explicit environment allowlist. Build scripts
//! still execute with the host user's filesystem and network permissions in
//! the local profile; platform isolation is a separate layer.

use crate::security::{BackendCapabilities, ExecutionDecision, ExternalOperation};
use std::{
    collections::BTreeMap,
    env,
    ffi::{OsStr, OsString},
    fmt, fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExternalProgram {
    Cargo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EnvironmentPolicy {
    CargoAllowlist,
}

#[derive(Debug, Clone, Default)]
pub struct CancellationToken(Arc<AtomicBool>);

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Debug)]
pub(crate) struct ExecutionRequest {
    operation: ExternalOperation,
    program: ExternalProgram,
    arguments: Vec<OsString>,
    manifest_path: PathBuf,
    environment: EnvironmentPolicy,
    timeout: Duration,
    max_output_bytes: usize,
    cancellation: CancellationToken,
}

/// Immutable, typed description of the requested Cargo launch.
///
/// This is intent, not yet a host-resolved command: the backend must resolve
/// trusted executables and map every host path into its own mount namespace.
#[derive(Debug, Clone)]
pub(crate) struct ExecutionLaunchIntent {
    pub(crate) operation: ExternalOperation,
    pub(crate) program: ExternalProgram,
    pub(crate) arguments: Vec<OsString>,
    pub(crate) manifest_path: PathBuf,
    pub(crate) environment: EnvironmentPolicy,
    pub(crate) timeout: Duration,
    pub(crate) max_output_bytes: usize,
    pub(crate) cancellation: CancellationToken,
}

impl From<&ExecutionRequest> for ExecutionLaunchIntent {
    fn from(request: &ExecutionRequest) -> Self {
        Self {
            operation: request.operation,
            program: request.program,
            arguments: request.arguments.clone(),
            manifest_path: request.manifest_path.clone(),
            environment: request.environment,
            timeout: request.timeout,
            max_output_bytes: request.max_output_bytes,
            cancellation: request.cancellation.clone(),
        }
    }
}

impl ExecutionLaunchIntent {
    fn validate(&self, decision: &ExecutionDecision) -> Result<(), ExecutionError> {
        if self.operation != decision.operation()
            || !self.manifest_path.is_absolute()
            || self.arguments.iter().any(|argument| argument.is_empty())
            || self.timeout.is_zero()
            || self.max_output_bytes == 0
        {
            return Err(ExecutionError::InvalidDecision);
        }
        match (self.program, self.environment) {
            (ExternalProgram::Cargo, EnvironmentPolicy::CargoAllowlist) => {}
        }
        if self.cancellation.is_cancelled() {
            return Err(ExecutionError::Cancelled);
        }
        Ok(())
    }
}

impl ExecutionRequest {
    pub(crate) fn with_cancellation(mut self, cancellation: CancellationToken) -> Self {
        self.cancellation = cancellation;
        self
    }

    pub(crate) fn cargo(
        operation: ExternalOperation,
        manifest_root: &Path,
        arguments: &[&str],
        timeout_seconds: u64,
        max_output_bytes: usize,
    ) -> Result<Self, ExecutionError> {
        let manifest_path =
            fs::canonicalize(manifest_root.join("Cargo.toml")).map_err(|error| {
                ExecutionError::Environment {
                    message: format!(
                        "resolving Cargo manifest {}: {error}",
                        manifest_root.join("Cargo.toml").display()
                    ),
                }
            })?;
        Ok(Self {
            operation,
            program: ExternalProgram::Cargo,
            arguments: arguments.iter().map(OsString::from).collect(),
            manifest_path,
            environment: EnvironmentPolicy::CargoAllowlist,
            timeout: Duration::from_secs(timeout_seconds),
            max_output_bytes,
            cancellation: CancellationToken::default(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcessStatus {
    success: bool,
    code: Option<i32>,
    signal: Option<i32>,
}

impl ProcessStatus {
    pub(crate) fn from_exit_status(status: std::process::ExitStatus) -> Self {
        #[cfg(unix)]
        use std::os::unix::process::ExitStatusExt;

        Self {
            success: status.success(),
            code: status.code(),
            #[cfg(unix)]
            signal: status.signal(),
            #[cfg(not(unix))]
            signal: None,
        }
    }

    pub(crate) fn success(&self) -> bool {
        self.success
    }
}

impl fmt::Display for ProcessStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.success {
            return formatter.write_str("success");
        }
        if let Some(code) = self.code {
            return write!(formatter, "exit code {code}");
        }
        if let Some(signal) = self.signal {
            return write!(formatter, "terminated by signal {signal}");
        }
        formatter.write_str("terminated without an exit code")
    }
}

#[derive(Debug)]
pub(crate) struct ExecutionOutput {
    pub(crate) status: ProcessStatus,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    pub(crate) stdout_truncated: bool,
    pub(crate) stderr_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExecutionError {
    Environment {
        message: String,
    },
    Spawn {
        program: &'static str,
        message: String,
    },
    Io {
        stage: &'static str,
        message: String,
    },
    ReaderPanicked {
        stream: &'static str,
    },
    TimedOut {
        seconds: u64,
    },
    InvalidDecision,
    SandboxUnavailable,
    SandboxCapabilitiesUnverified,
    Cancelled,
}

impl fmt::Display for ExecutionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Environment { message } => {
                write!(
                    formatter,
                    "could not prepare controlled Cargo environment: {message}"
                )
            }
            Self::Spawn { program, message } => {
                write!(formatter, "could not start {program}: {message}")
            }
            Self::Io { stage, message } => write!(formatter, "{stage}: {message}"),
            Self::ReaderPanicked { stream } => {
                write!(formatter, "{stream} reader thread panicked")
            }
            Self::TimedOut { seconds } => {
                write!(
                    formatter,
                    "Cargo command exceeded the {seconds} second execution limit"
                )
            }
            Self::InvalidDecision => {
                formatter.write_str("execution decision does not authorize this request")
            }
            Self::SandboxUnavailable => {
                formatter.write_str("the requested sandbox backend is unavailable")
            }
            Self::SandboxCapabilitiesUnverified => {
                formatter.write_str("the sandbox backend did not verify every required capability")
            }
            Self::Cancelled => formatter.write_str("external execution was cancelled"),
        }
    }
}

impl std::error::Error for ExecutionError {}

pub(crate) trait ProcessRunner: Send + Sync {
    fn run(&self, request: &ExecutionRequest) -> Result<ExecutionOutput, ExecutionError>;
}

/// OS backends own the complete isolation boundary and process lifecycle for
/// restricted operations. They must prepare and launch the final command inside
/// that boundary; the broker's host process runner is deliberately unavailable.
pub(crate) trait SandboxBackend: Send + Sync {
    /// Return the backend's current evidence, not merely platform support.
    fn capabilities(&self) -> BackendCapabilities;

    /// Prepare, launch, supervise, and tear down an isolated execution.
    ///
    /// Implementations must fail closed: they must not launch the host command
    /// as a fallback if any setup or verification step fails.
    fn execute(
        &self,
        intent: &ExecutionLaunchIntent,
        decision: &ExecutionDecision,
    ) -> Result<ExecutionOutput, ExecutionError>;
}

pub(crate) struct ExecutionBroker {
    runner: Box<dyn ProcessRunner>,
    sandbox_backend: Option<Box<dyn SandboxBackend>>,
}

impl ExecutionBroker {
    pub(crate) fn system(project_root: &Path) -> Self {
        Self {
            runner: Box::new(SystemProcessRunner {
                project_root: project_root.to_path_buf(),
                environment: Mutex::new(None),
            }),
            sandbox_backend: None,
        }
    }

    #[cfg(test)]
    fn with_runner(runner: impl ProcessRunner + 'static) -> Self {
        Self {
            runner: Box::new(runner),
            sandbox_backend: None,
        }
    }

    /// Construct the production broker with an explicitly supplied sandbox backend.
    ///
    /// The ordinary local runner remains available only for operations whose
    /// policy does not require the sandbox. Restricted operations are routed
    /// exclusively through the backend and fail closed when its capabilities
    /// do not satisfy the decision.
    pub(crate) fn system_with_sandbox_backend(
        project_root: &Path,
        sandbox_backend: impl SandboxBackend + 'static,
    ) -> Self {
        Self {
            runner: Box::new(SystemProcessRunner {
                project_root: project_root.to_path_buf(),
                environment: Mutex::new(None),
            }),
            sandbox_backend: Some(Box::new(sandbox_backend)),
        }
    }

    #[cfg(test)]
    fn with_sandbox_backend(
        runner: impl ProcessRunner + 'static,
        sandbox_backend: impl SandboxBackend + 'static,
    ) -> Self {
        Self {
            runner: Box::new(runner),
            sandbox_backend: Some(Box::new(sandbox_backend)),
        }
    }

    pub(crate) fn execute(
        &self,
        decision: &ExecutionDecision,
        request: ExecutionRequest,
    ) -> Result<ExecutionOutput, ExecutionError> {
        if decision.operation() != request.operation {
            return Err(ExecutionError::InvalidDecision);
        }
        let requirements = decision.requirements();
        if requirements.requires_backend() {
            let backend = self
                .sandbox_backend
                .as_ref()
                .ok_or(ExecutionError::SandboxUnavailable)?;
            if !backend.capabilities().satisfies(requirements) {
                return Err(ExecutionError::SandboxCapabilitiesUnverified);
            }
            let intent = ExecutionLaunchIntent::from(&request);
            intent.validate(decision)?;
            return backend.execute(&intent, decision);
        }
        self.runner.run(&request)
    }
}

pub(crate) struct CargoEnvironment {
    home_path: PathBuf,
    target_base: PathBuf,
    target_directories: BTreeMap<PathBuf, TempDir>,
    cargo: PathBuf,
    variables: BTreeMap<OsString, OsString>,
    // Drop this last, after per-project target directories have been removed.
    _home: TempDir,
}

/// Host-resolved Cargo inputs shared by the local runner and Linux sandbox.
/// Paths remain host paths here; the sandbox backend must map them through its
/// own pinned mount plan before constructing Bubblewrap arguments.
#[derive(Debug, Clone)]
pub(crate) struct PreparedCargoLaunch {
    pub(crate) executable: PathBuf,
    pub(crate) arguments: Vec<OsString>,
    pub(crate) working_directory: PathBuf,
    pub(crate) environment: BTreeMap<OsString, OsString>,
}

impl CargoEnvironment {
    pub(crate) fn new(project_root: &Path) -> Result<Self, ExecutionError> {
        let project_root = canonical_project_root(project_root)?;
        let host_path = env::var_os("PATH").unwrap_or_default();
        let host_home = env::var_os("HOME")
            .or_else(|| env::var_os("USERPROFILE"))
            .map(PathBuf::from);
        if host_home.as_ref().is_some_and(|path| !path.is_absolute()) {
            return Err(ExecutionError::Environment {
                message: "HOME/USERPROFILE must be an absolute path".to_owned(),
            });
        }
        let rustup_home = match env::var_os("RUSTUP_HOME") {
            Some(path) => {
                let path = PathBuf::from(path);
                if !path.is_absolute() {
                    return Err(ExecutionError::Environment {
                        message: "RUSTUP_HOME must be an absolute path".to_owned(),
                    });
                }
                if !path.is_dir() {
                    return Err(ExecutionError::Environment {
                        message: format!("RUSTUP_HOME is not a directory: {}", path.display()),
                    });
                }
                reject_project_path(&path, &project_root, "RUSTUP_HOME")?;
                let resolved =
                    fs::canonicalize(&path).map_err(|error| ExecutionError::Environment {
                        message: format!("resolving RUSTUP_HOME {}: {error}", path.display()),
                    })?;
                reject_project_path(&resolved, &project_root, "RUSTUP_HOME")?;
                Some(resolved)
            }
            None => {
                if let Some(path) = host_home
                    .map(|home| home.join(".rustup"))
                    .filter(|path| path.is_dir())
                {
                    reject_project_path(&path, &project_root, "RUSTUP_HOME")?;
                    Some(
                        fs::canonicalize(&path).map_err(|error| ExecutionError::Environment {
                            message: format!("resolving Rustup home {}: {error}", path.display()),
                        })?,
                    )
                } else {
                    None
                }
            }
        };
        if let Some(path) = rustup_home.as_deref() {
            reject_project_path(path, &project_root, "RUSTUP_HOME")?;
        }
        let home = tempfile::Builder::new()
            .prefix("primo-cargo-")
            .tempdir()
            .map_err(|error| ExecutionError::Environment {
                message: format!("creating temporary Cargo home: {error}"),
            })?;
        if home.path().starts_with(&project_root) {
            return Err(ExecutionError::Environment {
                message: "temporary Cargo home must not be inside the analyzed project".to_owned(),
            });
        }
        let home_path =
            fs::canonicalize(home.path()).map_err(|error| ExecutionError::Environment {
                message: format!("resolving temporary Cargo home: {error}"),
            })?;
        if home_path.starts_with(&project_root) {
            return Err(ExecutionError::Environment {
                message: "temporary Cargo home must not be inside the analyzed project".to_owned(),
            });
        }
        ensure_no_cargo_config_ancestors(&home_path)?;
        ensure_no_rustup_override_ancestors(&home_path)?;

        let rustup_toolchain = resolve_rustup_toolchain(
            rustup_home.as_deref(),
            env::var_os("RUSTUP_TOOLCHAIN"),
            &home_path,
            &host_path,
            &project_root,
        )?;
        let cargo_from_path = resolve_executable("cargo", &host_path, &project_root);

        let (cargo, rustc, rustdoc, rustfmt, cargo_fmt, cargo_clippy, toolchain_bin) =
            if let Some(rustup_home) = rustup_home.as_deref() {
                let toolchain =
                    rustup_toolchain
                        .as_deref()
                        .ok_or_else(|| ExecutionError::Environment {
                            message: "Rustup home exists but no toolchain could be selected"
                                .to_owned(),
                        })?;
                if Path::new(toolchain).is_absolute() {
                    reject_project_path(Path::new(toolchain), &project_root, "Rustup toolchain")?;
                }
                let bin = resolve_toolchain_bin(rustup_home, toolchain)?;
                reject_project_path(&bin, &project_root, "Rustup toolchain")?;
                let cargo = match cargo_from_path {
                    Ok(path) => path,
                    Err(_) => resolve_executable("cargo", bin.as_os_str(), &project_root)?,
                };
                (
                    cargo.clone(),
                    resolve_adjacent_or_toolchain("rustc", &cargo, &bin, &project_root),
                    resolve_adjacent_or_toolchain("rustdoc", &cargo, &bin, &project_root),
                    resolve_adjacent_or_toolchain("rustfmt", &cargo, &bin, &project_root),
                    resolve_adjacent_or_toolchain("cargo-fmt", &cargo, &bin, &project_root),
                    resolve_adjacent_or_toolchain("cargo-clippy", &cargo, &bin, &project_root),
                    Some(bin),
                )
            } else {
                (
                    cargo_from_path?,
                    resolve_executable("rustc", &host_path, &project_root).ok(),
                    resolve_executable("rustdoc", &host_path, &project_root).ok(),
                    resolve_executable("rustfmt", &host_path, &project_root).ok(),
                    resolve_executable("cargo-fmt", &host_path, &project_root).ok(),
                    resolve_executable("cargo-clippy", &host_path, &project_root).ok(),
                    None,
                )
            };

        let target_dir = home_path.join("target");
        fs::create_dir(&target_dir).map_err(|error| ExecutionError::Environment {
            message: format!("creating isolated target directory: {error}"),
        })?;
        let temporary_directory = home_path.join("tmp");
        fs::create_dir(&temporary_directory).map_err(|error| ExecutionError::Environment {
            message: format!("creating isolated temporary directory: {error}"),
        })?;

        let mut path_directories = Vec::new();
        if let Some(bin) = toolchain_bin.as_deref() {
            add_path_directory(&mut path_directories, bin, &project_root);
        }
        add_parent(&mut path_directories, &cargo, &project_root);
        for executable in [&rustc, &rustdoc, &rustfmt, &cargo_fmt, &cargo_clippy]
            .into_iter()
            .flatten()
        {
            add_parent(&mut path_directories, executable, &project_root);
        }

        #[cfg(unix)]
        {
            for system_path in ["/usr/bin", "/bin", "/usr/local/bin"] {
                add_path_directory(&mut path_directories, Path::new(system_path), &project_root);
            }
            for directory in env::split_paths(&host_path) {
                if [
                    "cc",
                    "clang",
                    "cmake",
                    "pkg-config",
                    "make",
                    "ninja",
                    "git",
                    "python3",
                    "perl",
                ]
                .iter()
                .any(|tool| directory.join(tool).is_file())
                {
                    add_path_directory(&mut path_directories, &directory, &project_root);
                }
            }
        }

        #[cfg(windows)]
        {
            if let Some(system_root) = env::var_os("SystemRoot") {
                let root = PathBuf::from(system_root);
                add_path_directory(&mut path_directories, &root.join("System32"), &project_root);
                add_path_directory(&mut path_directories, &root, &project_root);
            }
            for directory in env::split_paths(&host_path) {
                if [
                    "link.exe",
                    "cl.exe",
                    "clang.exe",
                    "cmake.exe",
                    "ninja.exe",
                    "git.exe",
                ]
                .iter()
                .any(|tool| directory.join(tool).is_file())
                {
                    add_path_directory(&mut path_directories, &directory, &project_root);
                }
            }
        }

        let path =
            env::join_paths(&path_directories).map_err(|error| ExecutionError::Environment {
                message: format!("constructing tool PATH: {error}"),
            })?;
        let mut variables = BTreeMap::new();
        let isolated_home = home_path.as_os_str().to_os_string();
        variables.insert(OsString::from("HOME"), isolated_home.clone());
        variables.insert(OsString::from("CARGO_HOME"), isolated_home);
        variables.insert(OsString::from("PATH"), path);
        variables.insert(OsString::from("CARGO_TERM_COLOR"), OsString::from("never"));
        variables.insert(OsString::from("GIT_CONFIG_NOSYSTEM"), OsString::from("1"));
        variables.insert(OsString::from("GIT_TERMINAL_PROMPT"), OsString::from("0"));

        #[cfg(windows)]
        variables.insert(
            OsString::from("USERPROFILE"),
            home_path.as_os_str().to_os_string(),
        );

        for key in ["SystemRoot", "WINDIR"] {
            if let Some(value) = env::var_os(key) {
                variables.insert(OsString::from(key), value);
            }
        }
        for key in ["TEMP", "TMP", "TMPDIR"] {
            variables.insert(
                OsString::from(key),
                temporary_directory.as_os_str().to_os_string(),
            );
        }

        #[cfg(windows)]
        for key in [
            "INCLUDE",
            "LIB",
            "LIBPATH",
            "VCToolsInstallDir",
            "VSINSTALLDIR",
            "VCINSTALLDIR",
            "WindowsSdkDir",
            "WindowsSDKVersion",
            "UniversalCRTSdkDir",
            "UCRTVersion",
            "Platform",
            "VisualStudioVersion",
        ] {
            if let Some(value) = env::var_os(key) {
                variables.insert(OsString::from(key), value);
            }
        }

        #[cfg(target_os = "macos")]
        for key in ["SDKROOT", "DEVELOPER_DIR"] {
            if let Some(value) = env::var_os(key) {
                variables.insert(OsString::from(key), value);
            }
        }

        if let Some(path) = rustup_home {
            variables.insert(
                OsString::from("RUSTUP_HOME"),
                path.as_os_str().to_os_string(),
            );
        }
        if let Some(toolchain) = rustup_toolchain {
            variables.insert(OsString::from("RUSTUP_TOOLCHAIN"), toolchain);
        }
        for (key, executable) in [("RUSTC", rustc), ("RUSTDOC", rustdoc), ("RUSTFMT", rustfmt)] {
            if let Some(path) = executable {
                variables.insert(OsString::from(key), path.into_os_string());
            }
        }

        Ok(Self {
            home_path,
            target_base: target_dir,
            target_directories: BTreeMap::new(),
            cargo,
            variables,
            _home: home,
        })
    }
}

impl CargoEnvironment {
    /// Resolve a typed launch intent using the same isolated Cargo home,
    /// toolchain allowlist, and per-project target directory as the local runner.
    pub(crate) fn prepare_launch(
        &mut self,
        intent: &ExecutionLaunchIntent,
    ) -> Result<PreparedCargoLaunch, ExecutionError> {
        if intent.program != ExternalProgram::Cargo {
            return Err(ExecutionError::InvalidDecision);
        }
        let manifest_root = intent.manifest_path.parent().unwrap_or(&intent.manifest_path);
        let target_directory = self.target_dir_for(manifest_root)?;
        let executable = match intent.program {
            ExternalProgram::Cargo => self.cargo.clone(),
        };
        let mut arguments = intent.arguments.clone();
        let insertion = arguments
            .iter()
            .position(|argument| argument == OsStr::new("--"))
            .unwrap_or(arguments.len());
        arguments.splice(
            insertion..insertion,
            [
                OsString::from("--manifest-path"),
                intent.manifest_path.as_os_str().to_os_string(),
            ],
        );
        let mut environment = self.variables.clone();
        match intent.environment {
            EnvironmentPolicy::CargoAllowlist => {
                environment.insert(
                    OsString::from("CARGO_TARGET_DIR"),
                    target_directory.into_os_string(),
                );
            }
        }
        if intent.operation == ExternalOperation::CargoVerification {
            environment.insert(OsString::from("CARGO_NET_OFFLINE"), OsString::from("true"));
        }
        Ok(PreparedCargoLaunch {
            executable,
            arguments,
            working_directory: self.home_path.clone(),
            environment,
        })
    }

    fn target_dir_for(&mut self, manifest_root: &Path) -> Result<PathBuf, ExecutionError> {
        let root =
            fs::canonicalize(manifest_root).map_err(|error| ExecutionError::Environment {
                message: format!(
                    "resolving Cargo manifest root {}: {error}",
                    manifest_root.display()
                ),
            })?;
        if let Some(directory) = self.target_directories.get(&root) {
            return Ok(directory.path().to_path_buf());
        }
        let directory = tempfile::Builder::new()
            .prefix("project-target-")
            .tempdir_in(&self.target_base)
            .map_err(|error| ExecutionError::Environment {
                message: format!("creating per-project target directory: {error}"),
            })?;
        let path = directory.path().to_path_buf();
        self.target_directories.insert(root, directory);
        Ok(path)
    }
}

fn canonical_project_root(path: &Path) -> Result<PathBuf, ExecutionError> {
    let canonical = fs::canonicalize(path).map_err(|error| ExecutionError::Environment {
        message: format!(
            "resolving analyzed project path {}: {error}",
            path.display()
        ),
    })?;
    let fallback = if canonical.is_dir() {
        canonical.clone()
    } else {
        canonical
            .parent()
            .ok_or_else(|| ExecutionError::Environment {
                message: "analyzed project path has no parent directory".to_owned(),
            })?
            .to_path_buf()
    };
    let mut current = fallback.as_path();
    loop {
        if current.join("Cargo.toml").is_file() {
            return Ok(current.to_path_buf());
        }
        match current.parent() {
            Some(parent) => current = parent,
            None => return Ok(fallback),
        }
    }
}

fn reject_project_path(
    path: &Path,
    project_root: &Path,
    label: &str,
) -> Result<(), ExecutionError> {
    let resolved_inside_project = fs::canonicalize(path)
        .map(|resolved| resolved.starts_with(project_root))
        .unwrap_or(false);
    if path.starts_with(project_root) || resolved_inside_project {
        return Err(ExecutionError::Environment {
            message: format!(
                "{label} resolves inside the analyzed project: {}",
                path.display()
            ),
        });
    }
    Ok(())
}

fn ensure_no_cargo_config_ancestors(directory: &Path) -> Result<(), ExecutionError> {
    for ancestor in directory.ancestors() {
        let cargo_directory = ancestor.join(".cargo");
        for name in ["config", "config.toml"] {
            let config = cargo_directory.join(name);
            if config.exists() {
                return Err(ExecutionError::Environment {
                    message: format!(
                        "Cargo configuration outside the isolated home was found at {}",
                        config.display()
                    ),
                });
            }
        }
    }
    for name in ["config", "config.toml"] {
        let config = directory.join(name);
        if config.exists() {
            return Err(ExecutionError::Environment {
                message: format!(
                    "unexpected Cargo home configuration at {}",
                    config.display()
                ),
            });
        }
    }
    Ok(())
}

fn resolve_toolchain_bin(rustup_home: &Path, toolchain: &OsStr) -> Result<PathBuf, ExecutionError> {
    let requested = toolchain.to_string_lossy();
    let requested_path = Path::new(requested.as_ref());
    if requested_path.is_absolute() {
        let bin = requested_path.join("bin");
        if bin.is_dir() {
            return fs::canonicalize(&bin).map_err(|error| ExecutionError::Environment {
                message: format!(
                    "resolving custom Rust toolchain at {}: {error}",
                    bin.display()
                ),
            });
        }
        return Err(ExecutionError::Environment {
            message: format!(
                "custom Rust toolchain has no bin directory: {}",
                bin.display()
            ),
        });
    }
    let toolchains = rustup_home.join("toolchains");
    let exact = toolchains.join(requested.as_ref()).join("bin");
    if exact.is_dir() {
        return fs::canonicalize(&exact).map_err(|error| ExecutionError::Environment {
            message: format!("resolving Rustup toolchain at {}: {error}", exact.display()),
        });
    }

    let prefix = format!("{requested}-");
    let mut matches = fs::read_dir(&toolchains)
        .map_err(|error| ExecutionError::Environment {
            message: format!(
                "reading Rustup toolchains at {}: {error}",
                toolchains.display()
            ),
        })?
        .filter_map(Result::ok)
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.starts_with(&prefix) || name == requested.as_ref()
        })
        .map(|entry| entry.path().join("bin"))
        .filter(|path| path.is_dir())
        .collect::<Vec<_>>();
    matches.sort();
    if matches.len() != 1 {
        return Err(ExecutionError::Environment {
            message: format!(
                "Rustup toolchain {requested} did not resolve to exactly one installed toolchain"
            ),
        });
    }
    fs::canonicalize(&matches[0]).map_err(|error| ExecutionError::Environment {
        message: format!(
            "resolving Rustup toolchain at {}: {error}",
            matches[0].display()
        ),
    })
}

fn ensure_no_rustup_override_ancestors(directory: &Path) -> Result<(), ExecutionError> {
    for ancestor in directory.ancestors() {
        for name in ["rust-toolchain", "rust-toolchain.toml"] {
            let override_file = ancestor.join(name);
            if override_file.exists() {
                return Err(ExecutionError::Environment {
                    message: format!(
                        "Rustup override outside the analyzed project was found at {}",
                        override_file.display()
                    ),
                });
            }
        }
    }
    Ok(())
}

fn resolve_rustup_toolchain(
    rustup_home: Option<&Path>,
    requested: Option<OsString>,
    working_directory: &Path,
    host_path: &OsStr,
    project_root: &Path,
) -> Result<Option<OsString>, ExecutionError> {
    if let Some(requested) = requested {
        if rustup_home.is_none() {
            return Err(ExecutionError::Environment {
                message: "RUSTUP_TOOLCHAIN requires a valid RUSTUP_HOME".to_owned(),
            });
        }
        return Ok(Some(requested));
    }
    let Some(rustup_home) = rustup_home else {
        return Ok(None);
    };

    // Rustup documents settings.toml as an internal format. Query its CLI
    // from the isolated working directory instead of parsing that file.
    let rustup = resolve_executable("rustup", host_path, project_root)?;
    let (stdout, _stderr) = run_rustup_probe(&rustup, rustup_home, working_directory)?;
    let active = String::from_utf8_lossy(&stdout);
    parse_active_toolchain(&active).map(Some)
}

fn run_rustup_probe(
    rustup: &Path,
    rustup_home: &Path,
    working_directory: &Path,
) -> Result<(Vec<u8>, Vec<u8>), ExecutionError> {
    let mut command = Command::new(rustup);
    command
        .args(["show", "active-toolchain"])
        .current_dir(working_directory)
        .env_clear()
        .env("RUSTUP_HOME", rustup_home)
        .env("HOME", working_directory)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    command.env("USERPROFILE", working_directory);
    #[cfg(windows)]
    for key in ["SystemRoot", "WINDIR"] {
        if let Some(value) = env::var_os(key) {
            command.env(key, value);
        }
    }
    let mut child = command
        .spawn()
        .map_err(|error| ExecutionError::Environment {
            message: format!("starting Rustup toolchain discovery: {error}"),
        })?;
    let stdout = match child.stdout.take() {
        Some(stdout) => stdout,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(ExecutionError::Environment {
                message: "Rustup stdout pipe was not created".to_owned(),
            });
        }
    };
    let stderr = match child.stderr.take() {
        Some(stderr) => stderr,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(ExecutionError::Environment {
                message: "Rustup stderr pipe was not created".to_owned(),
            });
        }
    };
    let stdout_reader = thread::spawn(move || read_bounded(stdout, 8 * 1024));
    let stderr_reader = thread::spawn(move || read_bounded(stderr, 8 * 1024));
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(ExecutionError::Environment {
                    message: format!("waiting for Rustup toolchain discovery: {error}"),
                });
            }
        }
        if started.elapsed() >= Duration::from_secs(5) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            return Err(ExecutionError::Environment {
                message: "Rustup toolchain discovery exceeded five seconds".to_owned(),
            });
        }
        thread::sleep(Duration::from_millis(20));
    };
    let (stdout, stdout_truncated) = stdout_reader
        .join()
        .map_err(|_| ExecutionError::ReaderPanicked {
            stream: "Rustup stdout",
        })?
        .map_err(|error| ExecutionError::Environment {
            message: format!("reading Rustup stdout: {error}"),
        })?;
    let (stderr, stderr_truncated) = stderr_reader
        .join()
        .map_err(|_| ExecutionError::ReaderPanicked {
            stream: "Rustup stderr",
        })?
        .map_err(|error| ExecutionError::Environment {
            message: format!("reading Rustup stderr: {error}"),
        })?;
    if stdout_truncated || stderr_truncated {
        return Err(ExecutionError::Environment {
            message: "Rustup toolchain discovery output exceeded 8 KiB per stream".to_owned(),
        });
    }
    if !status.success() {
        return Err(ExecutionError::Environment {
            message: format!(
                "Rustup could not report the active toolchain: {}",
                String::from_utf8_lossy(&stderr).trim()
            ),
        });
    }
    Ok((stdout, stderr))
}

fn parse_active_toolchain(output: &str) -> Result<OsString, ExecutionError> {
    let output = output.trim();
    if output.contains("(overridden by") {
        return Err(ExecutionError::Environment {
            message: "an ambient Rustup directory override is active".to_owned(),
        });
    }
    let name = output.strip_suffix("(default)").unwrap_or(output).trim();
    if name.is_empty() {
        return Err(ExecutionError::Environment {
            message: "Rustup returned an empty active toolchain name".to_owned(),
        });
    }
    Ok(OsString::from(name))
}

fn add_parent(directories: &mut Vec<PathBuf>, executable: &Path, project_root: &Path) {
    if let Some(parent) = executable.parent() {
        add_path_directory(directories, parent, project_root);
    }
}

fn add_path_directory(directories: &mut Vec<PathBuf>, directory: &Path, project_root: &Path) {
    if !directory.is_absolute() || !directory.is_dir() || directory.starts_with(project_root) {
        return;
    }
    let resolved = fs::canonicalize(directory).unwrap_or_else(|_| directory.to_path_buf());
    if resolved.starts_with(project_root) {
        return;
    }
    if !directories.contains(&resolved) {
        directories.push(resolved);
    }
}

fn resolve_adjacent_or_toolchain(
    name: &str,
    cargo: &Path,
    toolchain_bin: &Path,
    project_root: &Path,
) -> Option<PathBuf> {
    if let Some(parent) = cargo.parent() {
        if let Ok(executable) = resolve_executable(name, parent.as_os_str(), project_root) {
            return Some(executable);
        }
    }
    resolve_executable(name, toolchain_bin.as_os_str(), project_root).ok()
}

fn resolve_executable(
    name: &str,
    path: &OsStr,
    project_root: &Path,
) -> Result<PathBuf, ExecutionError> {
    for directory in env::split_paths(path) {
        if !directory.is_absolute() {
            continue;
        }
        #[cfg(windows)]
        let candidates = [format!("{name}.exe"), name.to_owned()];
        #[cfg(not(windows))]
        let candidates = [name.to_owned()];

        for candidate in candidates {
            let path = directory.join(candidate);
            if path.starts_with(project_root) {
                continue;
            }
            if path.is_file() {
                let resolved =
                    fs::canonicalize(&path).map_err(|error| ExecutionError::Environment {
                        message: format!("resolving {name} at {}: {error}", path.display()),
                    })?;
                if resolved.starts_with(project_root) {
                    continue;
                }
                return Ok(path);
            }
        }
    }

    Err(ExecutionError::Environment {
        message: format!("{name} was not found on the caller's PATH"),
    })
}

struct SystemProcessRunner {
    project_root: PathBuf,
    environment: Mutex<Option<CargoEnvironment>>,
}

impl ProcessRunner for SystemProcessRunner {
    fn run(&self, request: &ExecutionRequest) -> Result<ExecutionOutput, ExecutionError> {
        if request.cancellation.is_cancelled() {
            return Err(ExecutionError::Cancelled);
        }

        let mut guard = self
            .environment
            .lock()
            .map_err(|_| ExecutionError::Environment {
                message: "Cargo environment lock was poisoned".to_owned(),
            })?;
        if guard.is_none() {
            *guard = Some(CargoEnvironment::new(&self.project_root)?);
        }
        let environment = guard.as_mut().expect("environment initialized above");
        let intent = ExecutionLaunchIntent::from(request);
        let prepared = environment.prepare_launch(&intent)?;

        let mut command = Command::new(&prepared.executable);
        command
            .args(&prepared.arguments)
            .current_dir(&prepared.working_directory)
            .env_clear()
            .envs(&prepared.environment)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }

        let mut child = command.spawn().map_err(|error| ExecutionError::Spawn {
            program: "cargo",
            message: error.to_string(),
        })?;
        let stdout = match child.stdout.take() {
            Some(stdout) => stdout,
            None => {
                terminate_process_tree(&mut child);
                let _ = child.wait();
                return Err(ExecutionError::Io {
                    stage: "creating stdout pipe",
                    message: "pipe was not created".to_owned(),
                });
            }
        };
        let stderr = match child.stderr.take() {
            Some(stderr) => stderr,
            None => {
                terminate_process_tree(&mut child);
                let _ = child.wait();
                return Err(ExecutionError::Io {
                    stage: "creating stderr pipe",
                    message: "pipe was not created".to_owned(),
                });
            }
        };
        let output_limit = request.max_output_bytes;
        let stdout_reader = thread::spawn(move || read_bounded(stdout, output_limit));
        let stderr_reader = thread::spawn(move || read_bounded(stderr, output_limit));
        let started = Instant::now();
        let mut timed_out = false;
        let mut cancelled = false;

        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(error) => {
                    terminate_process_tree(&mut child);
                    let _ = child.wait();
                    return Err(ExecutionError::Io {
                        stage: "waiting for external process",
                        message: error.to_string(),
                    });
                }
            }
            if request.cancellation.is_cancelled() {
                cancelled = true;
                terminate_process_tree(&mut child);
                break child.wait().map_err(|error| ExecutionError::Io {
                    stage: "waiting for cancelled external process",
                    message: error.to_string(),
                })?;
            }
            if started.elapsed() >= request.timeout {
                timed_out = true;
                terminate_process_tree(&mut child);
                break child.wait().map_err(|error| ExecutionError::Io {
                    stage: "waiting for terminated external process",
                    message: error.to_string(),
                })?;
            }
            thread::sleep(Duration::from_millis(50));
        };

        let (stdout, stdout_truncated) = stdout_reader
            .join()
            .map_err(|_| ExecutionError::ReaderPanicked { stream: "stdout" })?
            .map_err(|error| ExecutionError::Io {
                stage: "reading stdout",
                message: error.to_string(),
            })?;
        let (stderr, stderr_truncated) = stderr_reader
            .join()
            .map_err(|_| ExecutionError::ReaderPanicked { stream: "stderr" })?
            .map_err(|error| ExecutionError::Io {
                stage: "reading stderr",
                message: error.to_string(),
            })?;

        if cancelled || request.cancellation.is_cancelled() {
            return Err(ExecutionError::Cancelled);
        }
        if timed_out {
            return Err(ExecutionError::TimedOut {
                seconds: request.timeout.as_secs(),
            });
        }

        Ok(ExecutionOutput {
            status: ProcessStatus::from_exit_status(status),
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
        })
    }
}

fn read_bounded<R: Read>(mut reader: R, limit: usize) -> std::io::Result<(Vec<u8>, bool)> {
    let mut captured = Vec::new();
    let mut buffer = [0_u8; 8 * 1024];
    let mut truncated = false;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let remaining = limit.saturating_sub(captured.len());
        let keep = remaining.min(read);
        captured.extend_from_slice(&buffer[..keep]);
        truncated |= keep < read;
    }
    Ok((captured, truncated))
}

#[cfg(test)]
mod bounded_output_tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn bounded_reader_retains_only_the_limit_and_marks_truncation() {
        let (captured, truncated) = read_bounded(Cursor::new(b"abcdefgh"), 3).unwrap();
        assert_eq!(captured, b"abc");
        assert!(truncated);
    }

    #[test]
    fn bounded_reader_does_not_mark_exact_limit_as_truncated() {
        let (captured, truncated) = read_bounded(Cursor::new(b"abc"), 3).unwrap();
        assert_eq!(captured, b"abc");
        assert!(!truncated);
    }
}

fn terminate_process_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        // This kills descendants that remain in the process group; detached
        // descendants may escape. The operation is not a sandbox boundary.
        let process_group = -(child.id() as i32);
        // SAFETY: the negative PID targets the process group created for this child.
        unsafe {
            libc::kill(process_group, libc::SIGKILL);
        }
        let _ = child.kill();
    }

    #[cfg(windows)]
    {
        // Best-effort process-tree termination; no Job Object is configured here.
        if let Some(system_root) = env::var_os("SystemRoot") {
            let taskkill = PathBuf::from(system_root)
                .join("System32")
                .join("taskkill.exe");
            let _ = Command::new(taskkill)
                .args(["/PID", &child.id().to_string(), "/T", "/F"])
                .status();
        }
        let _ = child.kill();
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = child.kill();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::{
        BackendCapabilities, ExecutionPermission, NetworkPolicy, SecurityPolicy, SecurityProfile,
    };
    use std::sync::{Arc, Mutex};

    type CapturedRequest = (PathBuf, Vec<OsString>, Duration, usize);

    struct FakeRunner {
        requests: Arc<Mutex<Vec<CapturedRequest>>>,
    }

    impl ProcessRunner for FakeRunner {
        fn run(&self, request: &ExecutionRequest) -> Result<ExecutionOutput, ExecutionError> {
            self.requests.lock().unwrap().push((
                request.manifest_path.clone(),
                request.arguments.clone(),
                request.timeout,
                request.max_output_bytes,
            ));
            Ok(ExecutionOutput {
                status: ProcessStatus {
                    success: true,
                    code: Some(0),
                    signal: None,
                },
                stdout: b"fake output".to_vec(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
            })
        }
    }

    struct FakeSandboxBackend {
        capabilities: BackendCapabilities,
        executed: Arc<AtomicBool>,
        decisions: Arc<Mutex<Vec<ExecutionDecision>>>,
    }

    impl SandboxBackend for FakeSandboxBackend {
        fn capabilities(&self) -> BackendCapabilities {
            self.capabilities
        }

        fn execute(
            &self,
            intent: &ExecutionLaunchIntent,
            decision: &ExecutionDecision,
        ) -> Result<ExecutionOutput, ExecutionError> {
            if !self.capabilities.satisfies(decision.requirements()) {
                return Err(ExecutionError::SandboxCapabilitiesUnverified);
            }
            self.decisions.lock().unwrap().push(*decision);
            assert_eq!(intent.operation, ExternalOperation::CargoVerification);
            assert_eq!(intent.program, ExternalProgram::Cargo);
            assert_eq!(intent.environment, EnvironmentPolicy::CargoAllowlist);
            assert!(intent.manifest_path.is_absolute());
            assert_eq!(intent.arguments, [OsString::from("check")]);
            assert_eq!(intent.timeout, Duration::from_secs(5));
            assert_eq!(intent.max_output_bytes, 1024);
            assert!(!intent.cancellation.is_cancelled());
            self.executed.store(true, Ordering::SeqCst);
            Ok(ExecutionOutput {
                status: ProcessStatus {
                    success: true,
                    code: Some(0),
                    signal: None,
                },
                stdout: b"isolated fake output".to_vec(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
            })
        }
    }

    fn verified_backend_capabilities() -> BackendCapabilities {
        use crate::security::CapabilityState::Verified;
        BackendCapabilities::new(Verified, Verified, Verified, Verified, Verified, Verified)
    }

    #[test]
    fn cancelled_request_is_rejected_before_process_creation() {
        let token = CancellationToken::new();
        token.cancel();
        let decision = SecurityPolicy::for_profile(SecurityProfile::Local)
            .with_network_policy(NetworkPolicy::Allow)
            .authorize(
                ExternalOperation::CargoVerification,
                ExecutionPermission::Granted,
                &BackendCapabilities::none(),
            )
            .unwrap();
        let request = ExecutionRequest::cargo(
            ExternalOperation::CargoVerification,
            Path::new("."),
            &["check"],
            1,
            128,
        )
        .unwrap()
        .with_cancellation(token);
        let result = ExecutionBroker::system(Path::new(".")).execute(&decision, request);
        assert_eq!(result.unwrap_err(), ExecutionError::Cancelled);
    }

    #[test]
    fn broker_refuses_to_launch_when_backend_capabilities_are_not_verified() {
        use crate::security::CapabilityState::{Activated, Verified};

        let requests = Arc::new(Mutex::new(Vec::new()));
        let executed = Arc::new(AtomicBool::new(false));
        let backend = FakeSandboxBackend {
            capabilities: BackendCapabilities::new(
                Activated, Verified, Verified, Verified, Verified, Verified,
            ),
            executed: Arc::clone(&executed),
            decisions: Arc::new(Mutex::new(Vec::new())),
        };
        let broker = ExecutionBroker::with_sandbox_backend(
            FakeRunner {
                requests: Arc::clone(&requests),
            },
            backend,
        );
        let decision = SecurityPolicy::for_profile(SecurityProfile::Restricted)
            .authorize(
                ExternalOperation::CargoVerification,
                ExecutionPermission::Granted,
                &verified_backend_capabilities(),
            )
            .unwrap();
        let directory = tempfile::tempdir().unwrap();
        fs::write(
            directory.path().join("Cargo.toml"),
            r#"[package]
name = "sandbox-fixture"
version = "0.1.0"
edition = "2021"
"#,
        )
        .unwrap();
        let request = ExecutionRequest::cargo(
            ExternalOperation::CargoVerification,
            directory.path(),
            &["check"],
            5,
            1024,
        )
        .unwrap();

        assert_eq!(
            broker.execute(&decision, request).unwrap_err(),
            ExecutionError::SandboxCapabilitiesUnverified,
        );
        assert!(!executed.load(Ordering::SeqCst));
        assert!(requests.lock().unwrap().is_empty());
    }

    #[test]
    fn isolated_execution_is_owned_by_backend_not_host_runner() {
        let executed = Arc::new(AtomicBool::new(false));
        let received_decisions = Arc::new(Mutex::new(Vec::new()));
        let broker = ExecutionBroker::system_with_sandbox_backend(
            Path::new("."),
            FakeSandboxBackend {
                capabilities: verified_backend_capabilities(),
                executed: Arc::clone(&executed),
                decisions: Arc::clone(&received_decisions),
            },
        );
        let limits = crate::security::ResourceLimits {
            wall_time_seconds: 30,
            max_output_bytes: 2048,
            max_processes: 7,
            max_memory_bytes: 256 * 1024 * 1024,
            max_disk_bytes: 512 * 1024 * 1024,
        };
        let decision = SecurityPolicy::for_profile(SecurityProfile::Restricted)
            .with_resource_limits(limits)
            .authorize(
                ExternalOperation::CargoVerification,
                ExecutionPermission::Granted,
                &verified_backend_capabilities(),
            )
            .unwrap();
        let directory = tempfile::tempdir().unwrap();
        fs::write(
            directory.path().join("Cargo.toml"),
            "[package]\nname = \"sandbox-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let request = ExecutionRequest::cargo(
            ExternalOperation::CargoVerification,
            directory.path(),
            &["check"],
            5,
            1024,
        )
        .unwrap();

        let output = broker.execute(&decision, request).unwrap();

        assert!(executed.load(Ordering::SeqCst));
        let received = received_decisions.lock().unwrap();
        assert_eq!(received.as_slice(), &[decision]);
        assert_eq!(received[0].resource_limits(), limits);
        assert_eq!(
            received[0].network_policy(),
            crate::security::NetworkPolicy::Deny
        );
        assert_eq!(
            received[0].filesystem_scope(),
            crate::security::FilesystemScope::WorkspaceOnly
        );
        assert!(output.status.success());
        assert_eq!(output.stdout, b"isolated fake output");
    }

    #[test]
    fn cancelled_isolated_intent_is_rejected_before_backend_dispatch() {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let executed = Arc::new(AtomicBool::new(false));
        let broker = ExecutionBroker::with_sandbox_backend(
            FakeRunner {
                requests: Arc::clone(&requests),
            },
            FakeSandboxBackend {
                capabilities: verified_backend_capabilities(),
                executed: Arc::clone(&executed),
                decisions: Arc::new(Mutex::new(Vec::new())),
            },
        );
        let decision = SecurityPolicy::for_profile(SecurityProfile::Restricted)
            .authorize(
                ExternalOperation::CargoVerification,
                ExecutionPermission::Granted,
                &verified_backend_capabilities(),
            )
            .unwrap();
        let directory = tempfile::tempdir().unwrap();
        fs::write(
            directory.path().join("Cargo.toml"),
            "[package]\nname = \"cancelled-sandbox-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let token = CancellationToken::new();
        token.cancel();
        let request = ExecutionRequest::cargo(
            ExternalOperation::CargoVerification,
            directory.path(),
            &["check"],
            5,
            1024,
        )
        .unwrap()
        .with_cancellation(token);

        assert_eq!(
            broker.execute(&decision, request).unwrap_err(),
            ExecutionError::Cancelled
        );
        assert!(!executed.load(Ordering::SeqCst));
        assert!(requests.lock().unwrap().is_empty());
    }

    #[test]
    fn broker_refuses_isolated_execution_without_a_backend() {
        let broker = ExecutionBroker::with_runner(FakeRunner {
            requests: Arc::new(Mutex::new(Vec::new())),
        });
        let decision = SecurityPolicy::for_profile(SecurityProfile::Restricted)
            .authorize(
                ExternalOperation::CargoVerification,
                ExecutionPermission::Granted,
                &verified_backend_capabilities(),
            )
            .unwrap();
        let directory = tempfile::tempdir().unwrap();
        fs::write(
            directory.path().join("Cargo.toml"),
            r#"[package]
name = "sandbox-fixture"
version = "0.1.0"
edition = "2021"
"#,
        )
        .unwrap();
        let request = ExecutionRequest::cargo(
            ExternalOperation::CargoVerification,
            directory.path(),
            &["check"],
            5,
            1024,
        )
        .unwrap();

        assert_eq!(
            broker.execute(&decision, request).unwrap_err(),
            ExecutionError::SandboxUnavailable
        );
    }

    #[test]
    fn broker_passes_structured_request_to_injected_runner() {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let runner = FakeRunner {
            requests: Arc::clone(&requests),
        };
        let broker = ExecutionBroker::with_runner(runner);
        let decision = SecurityPolicy::for_profile(SecurityProfile::Local)
            .with_network_policy(NetworkPolicy::Allow)
            .authorize(
                ExternalOperation::CargoVerification,
                ExecutionPermission::Granted,
                &BackendCapabilities::none(),
            )
            .unwrap();
        let directory = tempfile::tempdir().unwrap();
        fs::write(
            directory.path().join("Cargo.toml"),
            "[package]\nname = \"broker-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let manifest_path = fs::canonicalize(directory.path().join("Cargo.toml")).unwrap();
        let request = ExecutionRequest::cargo(
            ExternalOperation::CargoVerification,
            directory.path(),
            &["check", "--locked"],
            17,
            4096,
        )
        .unwrap();

        let output = broker.execute(&decision, request).unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"fake output");

        let captured = requests.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].0, manifest_path);
        assert_eq!(
            captured[0].1,
            vec![OsString::from("check"), OsString::from("--locked")]
        );
        assert_eq!(captured[0].2, Duration::from_secs(17));
        assert_eq!(captured[0].3, 4096);
    }

    #[cfg(unix)]
    #[test]
    fn executable_resolution_preserves_rustup_shim_name() {
        use std::os::unix::fs::symlink;

        let project = tempfile::tempdir().unwrap();
        let tools = tempfile::tempdir().unwrap();
        let rustup = tools.path().join("rustup");
        let cargo_shim = tools.path().join("cargo");
        fs::write(&rustup, "rustup shim").unwrap();
        symlink(&rustup, &cargo_shim).unwrap();

        let project_root = fs::canonicalize(project.path()).unwrap();
        assert_eq!(
            resolve_executable("cargo", tools.path().as_os_str(), &project_root).unwrap(),
            cargo_shim
        );
    }

    #[cfg(unix)]
    #[test]
    fn executable_resolution_rejects_symlinks_into_the_project() {
        use std::os::unix::fs::symlink;

        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let project_executable = project.path().join("cargo");
        fs::write(&project_executable, "untrusted").unwrap();
        symlink(&project_executable, outside.path().join("cargo")).unwrap();

        let project_root = fs::canonicalize(project.path()).unwrap();
        assert!(resolve_executable("cargo", outside.path().as_os_str(), &project_root).is_err());
    }

    #[test]
    fn executable_resolution_rejects_relative_paths_and_project_binaries() {
        let project = tempfile::tempdir().unwrap();
        let executable = project.path().join("cargo");
        fs::write(&executable, "untrusted").unwrap();

        assert!(resolve_executable("cargo", OsStr::new("."), project.path()).is_err());
        assert!(resolve_executable("cargo", project.path().as_os_str(), project.path()).is_err());
    }

    #[test]
    fn cargo_arguments_place_manifest_before_rustfmt_separator() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(
            directory.path().join("Cargo.toml"),
            "[package]\nname = \"args-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let request = ExecutionRequest::cargo(
            ExternalOperation::CargoVerification,
            directory.path(),
            &["fmt", "--all", "--", "--check"],
            5,
            1024,
        )
        .unwrap();
        let intent = ExecutionLaunchIntent::from(&request);
        let mut environment = CargoEnvironment::new(directory.path()).unwrap();
        let prepared = environment.prepare_launch(&intent).unwrap();
        let separator = prepared
            .arguments
            .iter()
            .position(|argument| argument == OsStr::new("--"))
            .unwrap();
        let manifest = prepared
            .arguments
            .iter()
            .position(|argument| argument == OsStr::new("--manifest-path"))
            .unwrap();
        assert!(manifest < separator);
        assert_eq!(
            PathBuf::from(prepared.arguments[manifest + 1].clone()),
            fs::canonicalize(directory.path().join("Cargo.toml")).unwrap()
        );
        assert_eq!(
            prepared.environment.get(OsStr::new("CARGO_NET_OFFLINE")),
            Some(&OsString::from("true"))
        );
        assert!(prepared.environment.contains_key(OsStr::new("CARGO_TARGET_DIR")));
    }

    #[test]
    fn cargo_environment_does_not_forward_host_credentials_or_wrappers() {
        let mut environment = CargoEnvironment::new(Path::new(".")).unwrap();
        for forbidden in [
            "CARGO_REGISTRY_TOKEN",
            "CARGO_REGISTRIES_CRATES_IO_TOKEN",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
        ] {
            assert!(!environment.variables.contains_key(OsStr::new(forbidden)));
        }
        assert!(environment.variables.contains_key(OsStr::new("CARGO_HOME")));
        let first_target = environment.target_dir_for(Path::new(".")).unwrap();
        let second_root = tempfile::tempdir().unwrap();
        let second_target = environment.target_dir_for(second_root.path()).unwrap();
        assert_ne!(first_target, second_target);
    }

    #[test]
    fn rustup_override_ancestor_causes_refusal() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(
            directory.path().join("rust-toolchain.toml"),
            "channel = \"stable\"\\n",
        )
        .unwrap();
        let working = directory.path().join("working");
        fs::create_dir(&working).unwrap();

        assert!(ensure_no_rustup_override_ancestors(&working).is_err());
    }

    #[test]
    fn cargo_config_in_a_temp_directory_ancestor_causes_refusal() {
        let directory = tempfile::tempdir().unwrap();
        let cargo_config = directory.path().join(".cargo");
        fs::create_dir(&cargo_config).unwrap();
        fs::write(cargo_config.join("config.toml"), "[build]\\n").unwrap();
        let working = directory.path().join("working");
        fs::create_dir(&working).unwrap();

        assert!(matches!(
            ensure_no_cargo_config_ancestors(&working),
            Err(ExecutionError::Environment { .. })
        ));
    }

    #[test]
    fn active_toolchain_parser_uses_rustup_cli_output() {
        assert_eq!(
            parse_active_toolchain("stable-x86_64-unknown-linux-gnu (default)\n").unwrap(),
            OsString::from("stable-x86_64-unknown-linux-gnu")
        );
        assert!(parse_active_toolchain("").is_err());
        assert!(parse_active_toolchain("stable (overridden by '/tmp')").is_err());
    }

    #[test]
    fn executable_resolution_uses_only_the_supplied_path() {
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("cargo");
        fs::write(&executable, "fake").unwrap();

        let project = tempfile::tempdir().unwrap();
        let resolved =
            resolve_executable("cargo", directory.path().as_os_str(), project.path()).unwrap();
        assert_eq!(
            fs::canonicalize(resolved).unwrap(),
            fs::canonicalize(executable).unwrap()
        );
    }
}
