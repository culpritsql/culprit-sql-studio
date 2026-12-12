use crate::test_home::Home;
use std::{
    ffi::OsStr,
    fs::{self, File},
    io,
    path::PathBuf,
    process::{Child, Output, Stdio},
    time::{Duration, Instant},
};

pub(crate) struct CapturedChild {
    child: Child,
    stdout: PathBuf,
    stderr: PathBuf,
}

impl CapturedChild {
    pub(crate) fn spawn(home: &Home, args: &[&str], overrides: &[(&str, Option<&OsStr>)]) -> io::Result<Self> {
        let mut command = home.command(std::env::current_exe()?);
        command.args(args);
        for &(name, value) in overrides {
            match value {
                Some(value) => command.env(name, value),
                None => command.env_remove(name),
            };
        }
        let stdout = home.0.join("fixture.stdout");
        let stderr = home.0.join("fixture.stderr");
        // Files keep the child independent of pipe capacity and make output available after kill.
        let child = command
            .stdin(Stdio::null())
            .stdout(File::create_new(&stdout)?)
            .stderr(File::create_new(&stderr)?)
            .spawn()?;
        Ok(Self { child, stdout, stderr })
    }

    pub(crate) fn exited(&mut self) -> io::Result<bool> {
        Ok(self.child.try_wait()?.is_some())
    }

    pub(crate) fn wait(&mut self, timeout: Duration) -> io::Result<(Output, bool)> {
        let deadline = Instant::now() + timeout;
        let (status, timed_out) = loop {
            if let Some(status) = self.child.try_wait()? {
                break (status, false);
            }
            if Instant::now() >= deadline {
                // It may already have exited since try_wait, so always reap even if kill fails.
                let _ = self.child.kill();
                break (self.child.wait()?, true);
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        Ok((Output { status, stdout: fs::read(&self.stdout)?, stderr: fs::read(&self.stderr)? }, timed_out))
    }
}

impl Drop for CapturedChild {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
