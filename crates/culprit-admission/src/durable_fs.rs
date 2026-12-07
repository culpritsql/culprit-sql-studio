//! Exclusive private artifacts; data reaches disk before a directory entry is published.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::Path,
};

pub fn create_directory(path: &Path) -> io::Result<()> {
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = builder;
        builder.mode(0o700);
        builder
    };
    builder.create(path)?;
    let parent = path.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    sync_directory(parent)?;
    sync_directory(path)?;
    Ok(())
}
pub fn create_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}
pub fn regular_file(path: &Path) -> io::Result<File> {
    if !fs::symlink_metadata(path)?.file_type().is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    File::open(path)
}
pub fn sync_directory(path: &Path) -> io::Result<bool> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()?;
        Ok(true)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(false)
    }
}
pub fn publish(path: &Path, bytes: &[u8]) -> io::Result<()> {
    replace_file(path, bytes)?.sync_parent()
}

/// The rename has taken effect. Sync the parent directory to make the new entry durable.
#[must_use = "sync the parent directory to finish publication"]
pub struct ReplacedFile<'a> {
    parent: &'a Path,
}

impl ReplacedFile<'_> {
    pub fn sync_parent(self) -> io::Result<()> {
        sync_directory(self.parent).map(|_| ())
    }
}

pub fn replace_file<'a>(path: &'a Path, bytes: &[u8]) -> io::Result<ReplacedFile<'a>> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?.to_string_lossy();
    let temporary = path.with_file_name(format!(".{name}.new"));
    let mut file = create_file(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temporary, path)?;
    Ok(ReplacedFile { parent })
}
pub fn random_id() -> culprit_model::Result<String> {
    let mut random = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random)
        .map_err(|_| culprit_model::Error::internal(culprit_model::t!("collection.random_failed")))?;
    Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}

pub struct LimitedBuffer {
    bytes: Vec<u8>,
    limit: usize,
    exceeded: bool,
}
impl LimitedBuffer {
    pub fn new(limit: usize) -> Self {
        Self { bytes: vec![], limit, exceeded: false }
    }
    pub fn exceeded(&self) -> bool {
        self.exceeded
    }
    pub fn len(&self) -> usize {
        self.bytes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}
impl Write for LimitedBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit.saturating_sub(self.bytes.len()) {
            self.exceeded = true;
            return Err(io::ErrorKind::WriteZero.into());
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
pub fn json_bytes(value: &impl serde::Serialize, limit: usize) -> io::Result<Vec<u8>> {
    let mut buffer = LimitedBuffer::new(limit);
    serde_json::to_writer_pretty(&mut buffer, value).map_err(|_| io::ErrorKind::InvalidData)?;
    buffer.write_all(b"\n")?;
    Ok(buffer.into_bytes())
}

pub enum OwnershipError {
    InvalidFile,
    Contended,
    Io(io::Error),
}
pub struct ExclusiveFile {
    file: File,
}
impl Drop for ExclusiveFile {
    fn drop(&mut self) {
        // A pre-exec descriptor copy can survive this handle. Unlock explicitly; if it fails, OS cleanup on final
        // closure remains the fallback and a replacement owner must still obtain the lock before doing any work.
        let _ = self.file.unlock();
    }
}
/// One ownership primitive, with enough structure for each journal to report its own policy failure.
pub fn own_file(path: &Path) -> Result<ExclusiveFile, OwnershipError> {
    let metadata = fs::symlink_metadata(path).map_err(OwnershipError::Io)?;
    if !metadata.file_type().is_file() {
        return Err(OwnershipError::InvalidFile);
    }
    let file = OpenOptions::new().read(true).write(true).open(path).map_err(OwnershipError::Io)?;
    match file.try_lock() {
        Ok(()) => Ok(ExclusiveFile { file }),
        Err(fs::TryLockError::WouldBlock) => Err(OwnershipError::Contended),
        Err(fs::TryLockError::Error(error)) => Err(OwnershipError::Io(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ending_ownership_releases_the_lock_even_when_a_descriptor_was_duplicated() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("owner.lock");
        create_file(&path).unwrap();
        let owner = own_file(&path).ok().expect("owner");
        let inherited = owner.file.try_clone().unwrap();
        drop(owner);
        let replacement = own_file(&path);
        assert!(replacement.is_ok(), "a duplicated pre-exec descriptor must not extend ownership");
        drop(inherited);
        assert!(matches!(own_file(&path), Err(OwnershipError::Contended)));
        drop(replacement);
        assert!(own_file(&path).is_ok());
    }

    #[cfg(unix)]
    fn make_fifo(path: &Path) {
        use std::os::unix::ffi::OsStrExt;
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0, "mkfifo: {}", io::Error::last_os_error());
    }

    #[cfg(unix)]
    fn call_nonblocking<T: Send + 'static>(fifo: &Path, f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        match rx.recv_timeout(std::time::Duration::from_secs(2)) {
            Ok(val) => {
                let _ = handle.join();
                val
            }
            Err(_) => {
                let _ = OpenOptions::new().read(true).write(true).open(fifo);
                let _ = handle.join();
                panic!("operation blocked on FIFO {}", fifo.display());
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn durable_fs_refuses_symlinks_fifos_and_permissive_locks_and_uses_unique_temp_on_replace() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("state.json");
        fs::write(&target, b"old").unwrap();

        // Pre-planted symlink at predictable `.state.json.new` must not break replace_file or be followed.
        let victim = dir.path().join("victim.txt");
        fs::write(&victim, b"CANARY_VICTIM").unwrap();
        let predictable = dir.path().join(".state.json.new");
        symlink(&victim, &predictable).unwrap();
        replace_file(&target, b"new-content").unwrap().sync_parent().unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new-content");
        assert_eq!(fs::read(&victim).unwrap(), b"CANARY_VICTIM", "replace_file must never touch symlink target");
        assert!(fs::symlink_metadata(&predictable).unwrap().file_type().is_symlink());
        assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);

        // regular_file refuses symlinks and FIFOs without blocking.
        let link = dir.path().join("state.link");
        symlink(&target, &link).unwrap();
        assert!(regular_file(&link).is_err(), "regular_file must refuse symlink");

        let fifo = dir.path().join("state.fifo");
        make_fifo(&fifo);
        let fifo_clone = fifo.clone();
        assert!(
            call_nonblocking(&fifo, move || regular_file(&fifo_clone)).is_err(),
            "regular_file must refuse FIFO without blocking"
        );

        // own_file refuses symlinks, FIFOs, and group/world-readable lock files.
        let lock_link = dir.path().join("lock.link");
        let lock_real = dir.path().join("lock.real");
        create_file(&lock_real).unwrap();
        symlink(&lock_real, &lock_link).unwrap();
        assert!(own_file(&lock_link).is_err(), "own_file must refuse symlink");

        let fifo_lock = fifo.clone();
        assert!(
            call_nonblocking(&fifo, move || own_file(&fifo_lock)).is_err(),
            "own_file must refuse FIFO without blocking"
        );

        let permissive_lock = dir.path().join("permissive.lock");
        fs::write(&permissive_lock, b"").unwrap();
        fs::set_permissions(&permissive_lock, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(own_file(&permissive_lock).is_err(), "own_file must refuse 0o644 lock file");
    }
}
