//! Test-only launcher shared by the Rust fixtures and the development runner.
#[allow(clippy::disallowed_types, reason = "test fixture spawns a child process")]
use std::process::Command;
use std::{
    ffi::OsStr,
    fs::{self, DirBuilder},
    io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) struct Home(pub(crate) PathBuf);

impl Home {
    #[allow(clippy::disallowed_types, reason = "test fixture spawns a child process")]
    pub(crate) fn command(&self, program: impl AsRef<OsStr>) -> Command {
        isolated_command(program, &self.0)
    }
}

#[allow(clippy::disallowed_types, reason = "test fixture spawns a child process")]
pub(crate) fn isolated_command(program: impl AsRef<OsStr>, home: &Path) -> Command {
    let mut command = Command::new(program);
    command.env("CULPRIT_HOME", home).env("CULPRIT_KEYCHAIN", "off");
    command
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn home(tag: &str) -> Home {
    create_home(tag).expect("create a private test workspace")
}

fn create_home(tag: &str) -> io::Result<Home> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let root = std::env::temp_dir().canonicalize()?;
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let mut builder = DirBuilder::new();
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
