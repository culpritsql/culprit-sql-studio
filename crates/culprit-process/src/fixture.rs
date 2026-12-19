//! Test programs use the production child owner, environment policy and output bounds.
mod captured;
mod home;
mod interaction;
mod isolation;

#[cfg(test)]
mod tests;

pub use captured::CapturedChild;
pub use home::{Home, home};
pub use interaction::Interaction;
pub(super) use isolation::TEST_RUNTIME_ENV;

use crate::{BASE_ENV, Command, OwnedChild, command_with_env_sets, run_output_within};
use std::ffi::OsStr;
use std::io;
use std::path::Path;
use std::process::{ExitStatus, Output, Stdio};
use std::time::Duration;

pub const FIXTURE_TIMEOUT: Duration = Duration::from_secs(60);

/// Native test executables and helper binaries need Cargo's dynamic library paths.
fn program(executable: impl AsRef<OsStr>) -> Command {
    command_with_env_sets(executable, &[BASE_ENV, TEST_RUNTIME_ENV])
}

fn suppress_child_profile(command: &mut Command) {
    // Deliberately killed helper processes must not leave truncated coverage data.
    command.env("LLVM_PROFILE_FILE", if cfg!(windows) { "NUL" } else { "/dev/null" });
}

/// Re-enter exactly one test with the normal owned command API. Only explicit
/// overrides travel to the child, including the marker selecting child behavior.
pub fn test_process_command(test: &str) -> Command {
    let mut command = program(std::env::current_exe().expect("resolve the test executable"));
    command.args(["--exact", test, "--nocapture"]);
    suppress_child_profile(&mut command);
    command
}

/// A single-use test launch. Callers cannot retrieve the underlying native command.
pub struct Fixture(Command);

impl Fixture {
    pub fn test(test: &str) -> Self {
        Self(test_process_command(test))
    }

    pub fn program(executable: impl AsRef<OsStr>) -> Self {
        Self(program(executable))
    }

    #[must_use]
    pub fn arg(mut self, arg: impl AsRef<OsStr>) -> Self {
        self.0.arg(arg);
        self
    }

    #[must_use]
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.0.args(args);
        self
    }

    #[must_use]
    pub fn env(mut self, key: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> Self {
        self.0.env(key, value);
        self
    }

    #[must_use]
    pub fn env_remove(mut self, key: impl AsRef<OsStr>) -> Self {
        self.0.env_remove(key);
        self
    }

    #[must_use]
    pub fn current_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.0.current_dir(dir);
        self
    }

    pub fn output(self) -> io::Result<Output> {
        blocking(move |runtime| {
            runtime
                .block_on(run_output_within(self.0, FIXTURE_TIMEOUT))
                .map_err(|error| io::Error::other(error.message))
        })
    }

    /// Exercise the program's real inherited file handles, including redirected I/O failures.
    pub fn status_with_files(mut self, stdout: std::fs::File, stderr: std::fs::File) -> io::Result<ExitStatus> {
        self.0.stdin(Stdio::null()).stdout(stdout).stderr(stderr);
        self.status(OwnedChild::spawn)
    }

    /// The descendant must stay in the fixture parent's process group or Windows job
    /// so the outer process-tree cancellation test can exercise its real owner.
    pub fn run_in_parent_group(mut self) -> io::Result<ExitStatus> {
        self.0.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        self.status(|command| OwnedChild::spawn_with_group(command, |_| {}))
    }

    fn status(self, spawn: fn(Command) -> io::Result<OwnedChild>) -> io::Result<ExitStatus> {
        blocking(move |runtime| {
            runtime.block_on(async move {
                let mut child = spawn(self.0)?;
                let (status, timed_out) = child.wait_for_fixture(FIXTURE_TIMEOUT).await?;
                if timed_out { Err(io::ErrorKind::TimedOut.into()) } else { Ok(status) }
            })
        })
    }
}

impl OwnedChild {
    async fn wait_for_fixture(&mut self, timeout: Duration) -> io::Result<(ExitStatus, bool)> {
        match tokio::time::timeout(timeout, self.wait()).await {
            Ok(Ok(status)) => Ok((status, false)),
            Ok(Err(error)) => {
                self.terminate_and_reap().await?;
                Err(error)
            }
            Err(_) => Ok((self.stop_fixture().await?, true)),
        }
    }

    async fn stop_fixture(&mut self) -> io::Result<ExitStatus> {
        self.terminate_and_reap().await?.ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

/// A synchronous test may itself be running inside a Tokio runtime. Keep its
/// child owner on a separate thread and join it before returning.
fn blocking<T: Send + 'static>(
    operation: impl FnOnce(&tokio::runtime::Runtime) -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    std::thread::Builder::new()
        .name("culprit-fixture".into())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            operation(&runtime)
        })?
        .join()
        .map_err(|_| io::Error::other("fixture owner panicked"))?
}
