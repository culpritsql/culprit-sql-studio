//! An exclusively-created temporary workspace with an isolated keychain policy.
use super::{Fixture, isolation::workspace_environment, test_process_command};
use crate::Command;
use std::{
    ffi::OsStr,
    fs::{self, DirBuilder},
    io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

pub struct Home(PathBuf);

impl Home {
    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn command(&self, program: impl AsRef<OsStr>) -> Fixture {
        Fixture(self.isolate(super::program(program)))
    }

    pub fn test_process_command(&self, test: &str) -> Command {
        self.isolate(test_process_command(test))
    }

    fn isolate(&self, mut command: Command) -> Command {
        command.envs(workspace_environment(self.path()));
        command
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn home(tag: &str) -> Home {
    create_home(tag).expect("create a private test workspace")
}

fn create_home(tag: &str) -> io::Result<Home> {
    if tag.contains(['/', '\\']) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid fixture tag"));
    }
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let root = std::env::temp_dir().canonicalize()?;
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let mut builder = DirBuilder::new();
    builder.recursive(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    // Never delete or adopt an existing entry, even if a writer guesses the candidate name.
    for _ in 0..128 {
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = root.join(format!("culprit-{tag}-{}-{timestamp:x}-{serial:x}", std::process::id()));
        match builder.create(&path) {
            Ok(()) => return Ok(Home(path)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other("could not allocate a unique test workspace"))
}
