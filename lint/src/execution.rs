//! Central process-execution boundary for Primo Lint.
//!
//! The broker is a control point, not a sandbox. The current system runner
//! inherits the host environment; policy and environment hardening are separate
//! follow-up work. No analyzer should create a process directly.

use crate::security::{ExecutionDecision, ExternalOperation};
use std::{
    ffi::OsString,
    fmt,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExternalProgram {
    Cargo,
}

impl ExternalProgram {
    fn as_str(self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnvironmentPolicy {
    /// Temporary compatibility behavior. Issue #16 replaces this with a
    /// minimal, explicitly constructed environment.
    InheritHost,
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

    fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Debug)]
pub(crate) struct ExecutionRequest {
    operation: ExternalOperation,
    program: ExternalProgram,
    arguments: Vec<OsString>,
    working_directory: PathBuf,
    environment: EnvironmentPolicy,
    timeout: Duration,
    max_output_bytes: usize,
    cancellation: CancellationToken,
}

impl ExecutionRequest {
    pub(crate) fn with_cancellation(mut self, cancellation: CancellationToken) -> Self {
        self.cancellation = cancellation;
        self
    }

    pub(crate) fn cargo(
        working_directory: &Path,
        arguments: &[&str],
        timeout_seconds: u64,
        max_output_bytes: usize,
    ) -> Self {
        Self {
            operation: ExternalOperation::CargoVerification,
            program: ExternalProgram::Cargo,
            arguments: arguments.iter().map(OsString::from).collect(),
            working_directory: working_directory.to_path_buf(),
            environment: EnvironmentPolicy::InheritHost,
            timeout: Duration::from_secs(timeout_seconds),
            max_output_bytes,
            cancellation: CancellationToken::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcessStatus {
    success: bool,
    code: Option<i32>,
    signal: Option<i32>,
}

impl ProcessStatus {
    fn from_exit_status(status: std::process::ExitStatus) -> Self {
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
    Spawn { program: &'static str, message: String },
    Io { stage: &'static str, message: String },
    ReaderPanicked { stream: &'static str },
    TimedOut { seconds: u64 },
    InvalidDecision,
    Cancelled,
}

impl fmt::Display for ExecutionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn { program, message } => {
                write!(formatter, "could not start {program}: {message}")
            }
            Self::Io { stage, message } => write!(formatter, "{stage}: {message}"),
            Self::ReaderPanicked { stream } => {
                write!(formatter, "{stream} reader thread panicked")
            }
            Self::TimedOut { seconds } => {
                write!(formatter, "Cargo command exceeded the {seconds} second execution limit")
            }
            Self::InvalidDecision => {
                formatter.write_str("execution decision does not authorize this request")
            }
            Self::Cancelled => formatter.write_str("external execution was cancelled"),
        }
    }
}

impl std::error::Error for ExecutionError {}

pub(crate) trait ProcessRunner: Send + Sync {
    fn run(&self, request: &ExecutionRequest) -> Result<ExecutionOutput, ExecutionError>;
}

pub(crate) struct ExecutionBroker {
    runner: Box<dyn ProcessRunner>,
}

impl ExecutionBroker {
    pub(crate) fn system() -> Self {
        Self {
            runner: Box::new(SystemProcessRunner),
        }
    }

    #[cfg(test)]
    fn with_runner(runner: impl ProcessRunner + 'static) -> Self {
        Self {
            runner: Box::new(runner),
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
        self.runner.run(&request)
    }
}

struct SystemProcessRunner;

impl ProcessRunner for SystemProcessRunner {
    fn run(&self, request: &ExecutionRequest) -> Result<ExecutionOutput, ExecutionError> {
        if request.cancellation.is_cancelled() {
            return Err(ExecutionError::Cancelled);
        }
        let program = request.program.as_str();
        let mut command = Command::new(program);
        command
            .args(&request.arguments)
            .current_dir(&request.working_directory)
            .stdin(Stdio::inherit())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let _environment_policy = request.environment;

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }

        let mut child = command.spawn().map_err(|error| ExecutionError::Spawn {
            program,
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
        let stdout_limit = request.max_output_bytes;
        let stderr_limit = request.max_output_bytes;
        let stdout_reader = thread::spawn(move || read_bounded(stdout, stdout_limit));
        let stderr_reader = thread::spawn(move || read_bounded(stderr, stderr_limit));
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

fn read_bounded<R: Read>(
    mut reader: R,
    limit: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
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

fn terminate_process_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        // Cargo is placed in a new process group. This targets descendants that
        // remain in that group; it is not a guarantee against detached children.
        let process_group = -(child.id() as i32);
        // SAFETY: the negative PID targets the process group created for this child.
        unsafe {
            libc::kill(process_group, libc::SIGKILL);
        }
        let _ = child.kill();
    }

    #[cfg(windows)]
    {
        // This is best-effort tree termination, not a Job Object guarantee.
        if let Some(system_root) = std::env::var_os("SystemRoot") {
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
        BackendCapabilities, ExecutionPermission, SecurityPolicy, SecurityProfile,
    };
    use std::sync::{Arc, Mutex};

    struct FakeRunner {
        requests: Arc<Mutex<Vec<(PathBuf, Vec<OsString>, Duration, usize)>>>,
    }

    impl ProcessRunner for FakeRunner {
        fn run(&self, request: &ExecutionRequest) -> Result<ExecutionOutput, ExecutionError> {
            self.requests.lock().unwrap().push((
                request.working_directory.clone(),
                request.arguments.clone(),
                request.timeout,
                request.max_output_bytes,
            ));
            Ok(ExecutionOutput {
                status: ProcessStatus { success: true, code: Some(0), signal: None },
                stdout: b"fake output".to_vec(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
            })
        }
    }


    #[test]
    fn cancelled_request_is_rejected_before_process_creation() {
        let token = CancellationToken::new();
        token.cancel();
        let decision = SecurityPolicy::for_profile(SecurityProfile::Local)
            .with_network_policy(crate::security::NetworkPolicy::Allow)
            .authorize(
                ExternalOperation::CargoVerification,
                ExecutionPermission::Granted,
                &BackendCapabilities::none(),
            )
            .unwrap();
        let request = ExecutionRequest::cargo(Path::new("."), &["check"], 1, 128)
            .with_cancellation(token);
        let result = ExecutionBroker::system().execute(&decision, request);
        assert_eq!(result.unwrap_err(), ExecutionError::Cancelled);
    }

    #[test]
    fn broker_passes_structured_request_to_injected_runner() {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let runner = FakeRunner { requests: Arc::clone(&requests) };
        let broker = ExecutionBroker::with_runner(runner);
        let decision = SecurityPolicy::for_profile(SecurityProfile::Local)
            .with_network_policy(crate::security::NetworkPolicy::Allow)
            .authorize(
                ExternalOperation::CargoVerification,
                ExecutionPermission::Granted,
                &BackendCapabilities::none(),
            )
            .unwrap();
        let request = ExecutionRequest::cargo(
            Path::new("/workspace/project"),
            &["check", "--locked"],
            17,
            4096,
        );

        let output = broker.execute(&decision, request).unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"fake output");

        let captured = requests.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].0, PathBuf::from("/workspace/project"));
        assert_eq!(captured[0].1, vec![OsString::from("check"), OsString::from("--locked")]);
        assert_eq!(captured[0].2, Duration::from_secs(17));
        assert_eq!(captured[0].3, 4096);
    }
}
