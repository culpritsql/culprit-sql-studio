//! Keep diagnostic output available even after a stalled fixture is terminated.
use super::{Home, suppress_child_profile};
use crate::{MAX_OUTPUT, MAX_STDERR, OwnedChild};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::Duration;

/// A child on the caller's Tokio runtime. OwnedChild cancels the group if the test unwinds.
pub struct CapturedChild {
    child: OwnedChild,
    stdout: PathBuf,
    stderr: PathBuf,
}

impl CapturedChild {
    pub fn spawn(home: &Home, args: &[&str], overrides: &[(&str, Option<&OsStr>)]) -> io::Result<Self> {
        let mut command = home.command(std::env::current_exe()?).0;
        command.args(args);
        suppress_child_profile(&mut command);
        for &(name, value) in overrides {
            match value {
                Some(value) => command.env(name, value),
                None => command.env_remove(name),
            };
        }
        let stdout = home.path().join("fixture.stdout");
        let stderr = home.path().join("fixture.stderr");
        // Files cannot block the child at pipe capacity and survive a forced stop.
        command.stdin(Stdio::null()).stdout(File::create_new(&stdout)?).stderr(File::create_new(&stderr)?);
        let child = OwnedChild::spawn(command)?;
        Ok(Self { child, stdout, stderr })
    }

    pub fn exited(&mut self) -> io::Result<bool> {
        Ok(self.child.finished || self.child.child.try_wait()?.is_some())
    }

    pub async fn wait(&mut self, timeout: Duration) -> io::Result<(Output, bool)> {
        let (status, timed_out) = match tokio::time::timeout(timeout, self.child.child.wait()).await {
            Ok(Ok(status)) => {
                self.child.finished = true;
                (status, false)
            }
            Ok(Err(error)) => {
                self.child.terminate_and_reap().await?;
                return Err(error);
            }
            Err(_) => {
                let status = self.child.terminate_and_reap().await?.ok_or(io::ErrorKind::TimedOut)?;
                (status, true)
            }
        };
        Ok((
            Output {
                status,
                stdout: read_file(&self.stdout, MAX_OUTPUT)?,
                stderr: read_file(&self.stderr, MAX_STDERR)?,
            },
            timed_out,
        ))
    }
}

fn read_file(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::other("fixture output exceeded its bound"));
    }
    Ok(bytes)
}
