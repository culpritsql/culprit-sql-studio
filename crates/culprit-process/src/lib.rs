//! Owned child process trees with bounded output capture and process-group teardown.
//!
//! Commands are always spawned directly with an argument vector, never through a shell.
//! Stdout and stderr are bounded while streaming and never logged or placed into error messages.
use culprit_auth::CommandRunner;
use culprit_model::{Error, ErrorCode, Result, t};
#[cfg(windows)]
use process_wrap::tokio::JobObject;
#[cfg(unix)]
use process_wrap::tokio::ProcessGroup;
use process_wrap::tokio::{ChildWrapper, CommandWrap, KillOnDrop};
use std::process::{Output, Stdio};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

/// The most stdout bytes a bounded child process call may return.
pub const MAX_OUTPUT: usize = 2 * 1024 * 1024;
/// The most stderr bytes kept from a bounded child process call.
pub const MAX_STDERR: usize = 16 * 1024;
/// Default wall-clock limit for one cloud CLI call; the process group is killed when it elapses.
pub const TIMEOUT: Duration = Duration::from_secs(15);

/// Child process wrapped in a kill-on-drop process group (Unix) or job object (Windows).
pub struct OwnedChild {
    pub child: Box<dyn ChildWrapper>,
    pub finished: bool,
}

impl OwnedChild {
    pub fn spawn(command: Command) -> std::io::Result<Self> {
        #[cfg(windows)]
        let command = {
            let mut command = command;
            command.creation_flags(0x08000000); // CREATE_NO_WINDOW for desktop launches.
            command
        };
        let mut command = CommandWrap::from(command);
        command.wrap(KillOnDrop);
        #[cfg(unix)]
        command.wrap(ProcessGroup::leader());
        #[cfg(windows)]
        command.wrap(JobObject);
        Ok(Self { child: command.spawn()?, finished: false })
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.child.start_kill();
        }
    }
}

async fn read_bounded(reader: impl tokio::io::AsyncRead + Unpin, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| Error::new(ErrorCode::ConnectionFailed, t!("engine.cloud_cli.unreadable")))?;
    if bytes.len() > limit {
        return Err(Error::new(ErrorCode::QueryFailed, t!("engine.cloud_cli.too_large"))
            .with_hint(t!("engine.cloud_cli.too_large_hint")));
    }
    Ok(bytes)
}

/// Run a child process directly with bounded stdout/stderr and the default timeout.
pub async fn run_output(command: Command) -> Result<Output> {
    run_output_within(command, TIMEOUT).await
}

/// Run a child process directly with bounded stdout/stderr and an explicit timeout.
///
/// Cancellation or timeout kills the owned process tree. Captured stdout/stderr bytes are
/// never logged or copied into error messages.
pub async fn run_output_within(mut command: Command, timeout: Duration) -> Result<Output> {
    tokio::time::timeout(timeout, async {
        command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = OwnedChild::spawn(command).map_err(|error| {
            Error::new(
                if error.kind() == std::io::ErrorKind::NotFound {
                    ErrorCode::NotFound
                } else {
                    ErrorCode::ConnectionFailed
                },
                t!("engine.cloud_cli.start_failed"),
            )
        })?;
        let stdout = child.child.stdout().take().expect("piped stdout");
        let stderr = child.child.stderr().take().expect("piped stderr");
        let result = tokio::try_join!(read_bounded(stdout, MAX_OUTPUT), read_bounded(stderr, MAX_STDERR), async {
            child
                .child
                .wait()
                .await
                .map_err(|_| Error::new(ErrorCode::ConnectionFailed, t!("engine.cloud_cli.stopped")))
        });
        match result {
            Ok((stdout, stderr, status)) => {
                child.finished = true;
                Ok(Output { stdout, stderr, status })
            }
            Err(error) => {
                let _ = child.child.start_kill();
                let _ = child.child.wait().await;
                child.finished = true;
                Err(error)
            }
        }
    })
    .await
    .map_err(|_| {
        Error::new(ErrorCode::Timeout, t!("engine.cloud_cli.timeout")).with_hint(t!("engine.cloud_cli.timeout_hint"))
    })?
}

/// Direct-execution `CommandRunner` that spawns an executable with an explicit argument vector.
pub struct ProgramRunner {
    build: Box<dyn Fn() -> Result<Command> + Send + Sync>,
}

impl ProgramRunner {
    /// Run a fixed executable name directly (resolved by OS executable lookup, never via a shell).
    pub fn program(executable: &'static str) -> Self {
        Self::with_builder(move || Ok(Command::new(executable)))
    }

    /// Run a command constructed by the caller's executable resolver.
    pub fn with_builder(build: impl Fn() -> Result<Command> + Send + Sync + 'static) -> Self {
        Self { build: Box::new(build) }
    }
}

#[async_trait::async_trait]
impl CommandRunner for ProgramRunner {
    async fn output(&self, arguments: &[&str], environment: &[(&str, &str)]) -> Result<Output> {
        let mut command = (self.build)()?;
        command.args(arguments).envs(environment.iter().copied());
        run_output(command).await
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_OUTPUT, MAX_STDERR, ProgramRunner, read_bounded, run_output, run_output_within};
    use culprit_auth::CommandRunner;
    use culprit_model::ErrorCode;
    use std::process::Stdio;
    use std::time::Duration;
    use tokio::process::Command;

    fn test_child(test: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", test, "--nocapture"]);
        command.env("LLVM_PROFILE_FILE", if cfg!(windows) { "NUL" } else { "/dev/null" });
        command
    }

    #[tokio::test]
    async fn output_limits_are_enforced_while_reading() {
        assert_eq!(read_bounded(&b"1234"[..], 4).await.unwrap(), b"1234");
        assert_eq!(read_bounded(&b"12345"[..], 4).await.unwrap_err().code, ErrorCode::QueryFailed);
    }

    #[test]
    fn child_fixture() {
        use std::io::Write;
        match std::env::var("CULPRIT_TEST_PROCESS_CHILD").as_deref() {
            Ok("large") => {
                let _ = std::io::stdout().write_all(&vec![b'x'; MAX_OUTPUT + 1]);
            }
            Ok("large-stderr") => {
                let _ = std::io::stderr().write_all(&b"private-cli-diagnostic".repeat(MAX_STDERR));
            }
            Ok("stdin") => {
                use std::io::Read;
                let mut input = Vec::new();
                std::io::stdin().read_to_end(&mut input).unwrap();
                assert!(input.is_empty());
                println!("CLI stdin reached EOF");
            }
            Ok("wrapper") => {
                let mut command = test_child("tests::child_fixture").into_std();
                command.env("CULPRIT_TEST_PROCESS_CHILD", "wait");
                let _ = command.spawn().unwrap().wait();
            }
            Ok("wait") => {
                let path = std::path::PathBuf::from(std::env::var("CULPRIT_TEST_PROCESS_MARKER").unwrap());
                std::fs::write(path.with_extension("ready"), b"ready").unwrap();
                std::thread::sleep(Duration::from_secs(1));
                std::fs::write(path, b"finished").unwrap();
            }
            Ok("echo-env") => {
                let value = std::env::var("CULPRIT_TEST_LITERAL").unwrap_or_default();
                let _ = writeln!(std::io::stdout(), "LITERAL={value}");
            }
            _ => {}
        }
    }

    fn child(kind: &str) -> Command {
        let mut command = test_child("tests::child_fixture");
        command.env("CULPRIT_TEST_PROCESS_CHILD", kind);
        command
    }

    #[tokio::test]
    async fn a_large_cli_response_is_stopped_before_full_buffering() {
        assert_eq!(run_output(child("large")).await.unwrap_err().code, ErrorCode::QueryFailed);
    }

    #[tokio::test]
    async fn excessive_stderr_is_bounded_without_including_its_contents_in_the_error() {
        let error = run_output(child("large-stderr")).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::QueryFailed);
        assert!(!serde_json::to_string(&error).unwrap().contains("private-cli-diagnostic"));
    }

    #[tokio::test]
    async fn cli_processes_cannot_wait_for_input() {
        let mut command = child("stdin");
        command.stdin(Stdio::piped());
        let output = run_output(command).await.unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert!(String::from_utf8_lossy(&output.stdout).contains("CLI stdin reached EOF"));
    }

    #[tokio::test]
    async fn program_runner_passes_arguments_and_environment_without_a_shell() {
        let runner = ProgramRunner::with_builder(|| Ok(Command::new(std::env::current_exe().unwrap())));
        let metacharacters = "$(echo shell); & | > /dev/null";
        let output = runner
            .output(
                &["--exact", "tests::child_fixture", "--nocapture"],
                &[
                    ("LLVM_PROFILE_FILE", if cfg!(windows) { "NUL" } else { "/dev/null" }),
                    ("CULPRIT_TEST_PROCESS_CHILD", "echo-env"),
                    ("CULPRIT_TEST_LITERAL", metacharacters),
                ],
            )
            .await
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert!(String::from_utf8_lossy(&output.stdout).contains(&format!("LITERAL={metacharacters}")));
    }

    async fn assert_child_stopped(timeout: bool) {
        let path = std::env::temp_dir().join(format!(
            "culprit-process-child-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let ready = path.with_extension("ready");
        let mut command = child("wrapper");
        command.env("CULPRIT_TEST_PROCESS_MARKER", &path);
        let task = tokio::spawn(async move { run_output_within(command, Duration::from_secs(120)).await });
        for _ in 0..500 {
            if ready.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(ready.exists(), "The owned test child did not start");
        if timeout {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(121)).await;
            let error = task.await.unwrap().unwrap_err();
            tokio::time::resume();
            assert_eq!(error.code, ErrorCode::Timeout);
        } else {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        }
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(!path.exists(), "A retired CLI child continued running");
        let _ = std::fs::remove_file(ready);
    }

    #[tokio::test]
    async fn caller_cancellation_kills_the_child() {
        assert_child_stopped(false).await;
    }

    #[tokio::test]
    async fn deadline_kills_the_child() {
        assert_child_stopped(true).await;
    }
}
