//! Exclusive private artifacts; data reaches disk before a directory entry is published.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};

mod directory;
pub use directory::UserDirectory;

#[cfg(feature = "test-support")]
static SKIPS_THE_DISK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A test that writes thousands of files doesn't survive a power cut, but it ends in seconds.
#[cfg(feature = "test-support")]
pub fn skip_the_disk() {
    SKIPS_THE_DISK.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Whether this test program asked not to wait for the disk.
#[cfg(feature = "test-support")]
pub fn skips_the_disk() -> bool {
    SKIPS_THE_DISK.load(std::sync::atomic::Ordering::Relaxed)
}

/// Returns when the disk has the file, so that it survives a power cut.
pub fn sync(file: &File) -> io::Result<()> {
    #[cfg(feature = "test-support")]
    if skips_the_disk() {
        return Ok(());
    }
    file.sync_all()
}

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

#[cfg(unix)]
fn apply_no_follow(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
}

#[cfg(windows)]
fn apply_no_follow(options: &mut OpenOptions) {
    use std::os::windows::fs::OpenOptionsExt;
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
}

#[cfg(not(any(unix, windows)))]
fn apply_no_follow(_options: &mut OpenOptions) {}

fn verify_regular_descriptor(file: &File) -> io::Result<fs::Metadata> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    Ok(metadata)
}

#[cfg(unix)]
fn effective_user() -> libc::uid_t {
    // SAFETY: geteuid takes no arguments and accesses no caller-controlled memory.
    unsafe { libc::geteuid() }
}

#[cfg(unix)]
fn verify_private_metadata(metadata: &fs::Metadata) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if metadata.uid() != effective_user() || metadata.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[cfg(unix)]
fn private_directory(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
}

#[cfg(unix)]
fn restrict_owned_directory(dir: File, owner: libc::uid_t) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let metadata = dir.metadata()?;
    if metadata.uid() != owner {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if metadata.mode() & 0o777 != 0o700 {
        dir.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Create missing directories privately. Only change the leaf after verifying its owner on the open descriptor.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().recursive(true).mode(0o700).create(path)?;
        restrict_owned_directory(private_directory(path)?, effective_user())
    }
    #[cfg(not(unix))]
    fs::create_dir_all(path)
}

/// Tighten a pre-existing, owned directory without following a symlink or changing a missing path.
pub fn tighten_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    match private_directory(path) {
        Ok(dir) => restrict_owned_directory(dir, effective_user()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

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
    apply_no_follow(&mut options);
    options.open(path)
}

#[cfg(windows)]
fn is_non_regular_entry(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    fs::symlink_metadata(path)
        .is_ok_and(|meta| !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

/// Open a regular file without following symlinks or blocking on FIFOs/special files.
pub fn open_regular(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    apply_no_follow(&mut options);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) => {
            // Windows returns ERROR_ACCESS_DENIED when opening a directory without FILE_FLAG_BACKUP_SEMANTICS.
            #[cfg(windows)]
            if error.kind() == io::ErrorKind::PermissionDenied && is_non_regular_entry(path) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            return Err(error);
        }
    };
    verify_regular_descriptor(&file)?;
    Ok(file)
}

/// Open a private (`0o600`, current-user-owned) regular file inside a private non-symlinked parent directory.
pub fn open_private_regular(path: &Path) -> io::Result<File> {
    directory::PrivateEntry::Read.open(path)
}

/// Open or create a private regular lock file under a pinned directory.
pub fn open_private_lock(path: &Path) -> io::Result<File> {
    directory::PrivateEntry::Lock.open(path)
}

/// Read a regular file (refusing symlinks and FIFOs) up to `max_bytes`.
pub fn read_regular_bounded(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    read_regular_file_bounded(open_regular(path)?, max_bytes)
}

fn read_regular_file_bounded(file: File, max_bytes: u64) -> io::Result<Vec<u8>> {
    if file.metadata()?.len() > max_bytes {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    read_bounded(file, max_bytes)
}

/// Read at most one byte past the budget to detect both oversized streams and growing files.
pub fn read_bounded(reader: impl Read, max_bytes: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(max_bytes.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    Ok(bytes)
}

/// Read a UTF-8 regular file (refusing symlinks and FIFOs) up to `max_bytes`.
pub fn read_regular_string_bounded(path: &Path, max_bytes: u64) -> io::Result<String> {
    let bytes = read_regular_bounded(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|_| io::ErrorKind::InvalidData.into())
}

pub fn regular_file(path: &Path) -> io::Result<File> {
    open_regular(path)
}
pub fn sync_directory(path: &Path) -> io::Result<bool> {
    #[cfg(unix)]
    {
        sync(&File::open(path)?)?;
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
    replace_file_with_mode(path, bytes, 0o600)
}

/// A file the user asked to write. A new file is created at `0o666` (`0o600` when `private`) with no
/// mode override, so the process umask applies. An existing regular file keeps its mode and is never
/// widened; `private` also caps that mode at `0o600`.
pub fn replace_user_file<'a>(path: &'a Path, bytes: &[u8], private: bool) -> io::Result<ReplacedFile<'a>> {
    write_replaced(path, bytes, user_replacement_mode(fs::symlink_metadata(path), private)?)
}

struct ReplacementMode {
    open_mode: u32,
    /// `Some` forces the descriptor to this mode. `None` leaves the mode `open` applied, so umask stands.
    chmod: Option<u32>,
}

fn user_replacement_mode(metadata: io::Result<fs::Metadata>, private: bool) -> io::Result<ReplacementMode> {
    match metadata {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Ok(ReplacementMode { open_mode: if private { 0o600 } else { 0o666 }, chmod: None })
        }
        Err(error) => Err(error),
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => Err(io::ErrorKind::InvalidInput.into()),
        Ok(meta) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let kept = meta.permissions().mode() & 0o777;
                let mode = if private { kept & 0o600 } else { kept };
                Ok(ReplacementMode { open_mode: mode, chmod: Some(mode) })
            }
            #[cfg(not(unix))]
            {
                let _ = (meta, private);
                Ok(ReplacementMode { open_mode: 0o600, chmod: None })
            }
        }
    }
}

/// Atomically write `bytes` through a randomized, exclusively created sibling temp file (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`),
/// applying `unix_mode` on the file descriptor (never by path) and syncing before rename. Any failure cleans up the temp file.
pub fn replace_file_with_mode<'a>(path: &'a Path, bytes: &[u8], unix_mode: u32) -> io::Result<ReplacedFile<'a>> {
    write_replaced(path, bytes, ReplacementMode { open_mode: unix_mode, chmod: Some(unix_mode) })
}

fn parent_of(path: &Path) -> &Path {
    path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."))
}

fn open_temp(path: &Path, mode: &ReplacementMode) -> io::Result<(std::path::PathBuf, File)> {
    create_temp(path, |temporary| {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(mode.open_mode);
        }
        #[cfg(not(unix))]
        let _ = mode.open_mode;
        apply_no_follow(&mut options);
        options.open(temporary)
    })
}

fn create_temp(path: &Path, create: impl Fn(&Path) -> io::Result<File>) -> io::Result<(std::path::PathBuf, File)> {
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?.to_string_lossy();
    let mut last_error = None;
    for _ in 0..16 {
        let suffix = random_id().map_err(|_| io::Error::other("random_id failed"))?;
        let temporary = path.with_file_name(format!(".{name}.{suffix}.tmp"));
        match create(&temporary) {
            Ok(file) => return Ok((temporary, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => last_error = Some(error),
            Err(error) => return Err(error),
        }
    }
    Err(last_error.unwrap_or_else(|| io::Error::from(io::ErrorKind::AlreadyExists)))
}

fn fill_temp(file: &mut File, bytes: &[u8], mode: &ReplacementMode) -> io::Result<()> {
    #[cfg(unix)]
    if let Some(exact) = mode.chmod {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(exact))?;
    }
    #[cfg(not(unix))]
    let _ = mode.chmod;
    file.write_all(bytes)?;
    sync(file)?;
    Ok(())
}

fn write_replaced<'a>(path: &'a Path, bytes: &[u8], mode: ReplacementMode) -> io::Result<ReplacedFile<'a>> {
    let parent: &'a Path = parent_of(path);
    publish_temp(open_temp(path, &mode)?, bytes, &mode, |temp| fs::rename(temp, path), |temp| fs::remove_file(temp))?;
    Ok(ReplacedFile { parent })
}

fn publish_temp(
    (temporary, mut file): (std::path::PathBuf, File),
    bytes: &[u8],
    mode: &ReplacementMode,
    rename: impl FnOnce(&Path) -> io::Result<()>,
    remove: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let written = fill_temp(&mut file, bytes, mode);
    drop(file);
    let result = written.and_then(|()| rename(&temporary));
    if result.is_err() {
        let _ = remove(&temporary);
    }
    result
}

/// Publish `bytes` only when `path` is absent. A hard link from a private temp keeps the create atomic;
/// any other link error falls back to an exclusive create. `AlreadyExists` means the target is present.
pub fn create_new_file<'a>(path: &'a Path, bytes: &[u8], hard_link: bool) -> io::Result<ReplacedFile<'a>> {
    let parent: &'a Path = parent_of(path);
    if !hard_link {
        exclusive_write(path, bytes)?;
        return Ok(ReplacedFile { parent });
    }
    let mode = ReplacementMode { open_mode: 0o600, chmod: Some(0o600) };
    let (temporary, mut file) = open_temp(path, &mode)?;
    let written = fill_temp(&mut file, bytes, &mode);
    drop(file);
    if let Err(error) = written {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    match fs::hard_link(&temporary, path) {
        Ok(()) => {
            let _ = fs::remove_file(&temporary);
            Ok(ReplacedFile { parent })
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&temporary);
            Err(error)
        }
        Err(_) => {
            let _ = fs::remove_file(&temporary);
            exclusive_write(path, bytes)?;
            Ok(ReplacedFile { parent })
        }
    }
}

fn exclusive_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = create_file(path)?;
    let result = (|| {
        file.write_all(bytes)?;
        sync(&file)
    })();
    drop(file);
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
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
/// A file lock that ends with this handle. Every lock Culprit takes is one of these: a plain `File` keeps its lock for
/// as long as a child process that is just starting holds a copy of the descriptor.
#[must_use = "dropping it releases the lock"]
pub struct FileLock {
    file: File,
}
#[allow(clippy::disallowed_methods, reason = "the one owner of file locks")]
impl FileLock {
    /// Nothing when another handle holds the lock.
    pub fn try_exclusive(file: File) -> io::Result<Option<Self>> {
        Self::taken(file.try_lock(), file)
    }
    /// Nothing when another handle holds the lock exclusively.
    pub fn try_shared(file: File) -> io::Result<Option<Self>> {
        Self::taken(file.try_lock_shared(), file)
    }
    fn taken(result: Result<(), fs::TryLockError>, file: File) -> io::Result<Option<Self>> {
        match result {
            Ok(()) => Ok(Some(Self { file })),
            Err(fs::TryLockError::WouldBlock) => Ok(None),
            Err(fs::TryLockError::Error(error)) => Err(error),
        }
    }
}
impl Drop for FileLock {
    fn drop(&mut self) {
        // A pre-exec descriptor copy can survive this handle. Unlock explicitly; if it fails, OS cleanup on final
        // closure remains the fallback and a replacement owner must still obtain the lock before doing any work.
        let _ = self.file.unlock();
    }
}
/// One ownership primitive, with enough structure for each journal to report its own policy failure.
pub fn own_file(path: &Path) -> Result<FileLock, OwnershipError> {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    apply_no_follow(&mut options);
    let file = options.open(path).map_err(|error| {
        #[cfg(unix)]
        if matches!(error.raw_os_error(), Some(libc::ELOOP | libc::EISDIR)) {
            return OwnershipError::InvalidFile;
        }
        #[cfg(windows)]
        if error.kind() == io::ErrorKind::PermissionDenied && is_non_regular_entry(path) {
            return OwnershipError::InvalidFile;
        }
        if error.kind() == io::ErrorKind::IsADirectory {
            return OwnershipError::InvalidFile;
        }
        OwnershipError::Io(error)
    })?;
    let metadata = file.metadata().map_err(OwnershipError::Io)?;
    if !metadata.is_file() {
        return Err(OwnershipError::InvalidFile);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(OwnershipError::InvalidFile);
        }
    }
    #[cfg(unix)]
    if verify_private_metadata(&metadata).is_err() {
        return Err(OwnershipError::InvalidFile);
    }
    FileLock::try_exclusive(file).map_err(OwnershipError::Io)?.ok_or(OwnershipError::Contended)
}

/// Exercise the same pipe and timeout on every caller of the bounded regular-file reader.
#[cfg(all(unix, any(test, feature = "test-support")))]
pub mod test_support {
    use super::*;

    pub fn make_fifo(path: &Path) {
        use std::os::unix::ffi::OsStrExt;
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: c_path is a live NUL-terminated pathname for this test.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0, "mkfifo: {}", io::Error::last_os_error());
    }

    pub fn call_nonblocking<T: Send + 'static>(fifo: &Path, f: impl FnOnce() -> T + Send + 'static) -> T {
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
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::test_support::{call_nonblocking, make_fifo};
    use super::*;
    #[test]
    fn failed_publication_removes_its_sibling_and_preserves_the_original_target() {
        let project = tempfile::tempdir().unwrap();
        let target = project.path().join("existing");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("original"), b"keep").unwrap();
        assert!(replace_file(&target, b"replacement").is_err());
        assert_eq!(fs::read(target.join("original")).unwrap(), b"keep");
        assert_eq!(fs::read_dir(project.path()).unwrap().count(), 1);
    }

    #[test]
    fn bounded_intake_refuses_a_long_stream_after_one_byte_of_lookahead() {
        let mut bytes = b"abcdef".as_slice();
        assert_eq!(read_bounded(&mut bytes, 3).unwrap_err().kind(), io::ErrorKind::FileTooLarge);
        assert_eq!(bytes, b"ef");
        assert_eq!(read_bounded(bytes, 2).unwrap(), b"ef");
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("input");
        fs::write(&file, b"abc").unwrap();
        assert_eq!(read_regular_bounded(&file, 2).unwrap_err().kind(), io::ErrorKind::FileTooLarge);
        assert_eq!(read_regular_bounded(&file, 3).unwrap(), b"abc");
        let shape = open_regular(directory.path()).unwrap_err();
        assert_eq!(shape.kind(), io::ErrorKind::InvalidData);
        assert_eq!(shape.raw_os_error(), None);
        assert!(matches!(own_file(directory.path()), Err(OwnershipError::InvalidFile)));
    }

    #[test]
    fn ending_ownership_releases_the_lock_even_when_a_descriptor_was_duplicated() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("owner.lock");
        create_file(&path).unwrap();
        let shared = || FileLock::try_shared(File::open(&path).unwrap()).unwrap().expect("a reader");
        let owner = || own_file(&path).ok().expect("owner");
        for lock in [&owner as &dyn Fn() -> FileLock, &shared] {
            let lock = lock();
            let inherited = lock.file.try_clone().unwrap();
            assert!(matches!(own_file(&path), Err(OwnershipError::Contended)));
            drop(lock);
            assert!(own_file(&path).is_ok(), "a duplicated pre-exec descriptor must not extend ownership");
            drop(inherited);
        }
        let replacement = own_file(&path);
        assert!(matches!(own_file(&path), Err(OwnershipError::Contended)));
        drop(replacement);
        assert!(own_file(&path).is_ok());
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

    #[cfg(unix)]
    fn process_fs_lock() -> &'static std::sync::Mutex<()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        &LOCK
    }

    #[cfg(unix)]
    #[test]
    fn a_requested_file_honors_umask_and_never_widens_an_existing_mode() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = process_fs_lock().lock().unwrap();
        let previous_umask = unsafe { libc::umask(0o077) };
        struct RestoreUmask(libc::mode_t);
        impl Drop for RestoreUmask {
            fn drop(&mut self) {
                unsafe { libc::umask(self.0) };
            }
        }
        let _restore_umask = RestoreUmask(previous_umask);

        let directory = tempfile::tempdir().unwrap();
        let created = directory.path().join("notes.md");
        replace_user_file(&created, b"notes", false).unwrap().sync_parent().unwrap();
        let created_mode = fs::metadata(&created).unwrap().permissions().mode() & 0o777;
        assert_eq!(created_mode, 0o600, "umask 077 applies to a new requested file");

        let existing = directory.path().join("secret.md");
        fs::write(&existing, b"old").unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o600)).unwrap();
        replace_user_file(&existing, b"new", false).unwrap().sync_parent().unwrap();
        assert_eq!(fs::read(&existing).unwrap(), b"new");
        let kept = fs::metadata(&existing).unwrap().permissions().mode() & 0o777;
        assert_eq!(kept, 0o600, "replacing a 0600 file must not widen it");

        let tighter = directory.path().join("tighter.md");
        fs::write(&tighter, b"old").unwrap();
        fs::set_permissions(&tighter, fs::Permissions::from_mode(0o400)).unwrap();
        replace_user_file(&tighter, b"new", true).unwrap().sync_parent().unwrap();
        assert_eq!(fs::read(&tighter).unwrap(), b"new");
        let capped = fs::metadata(&tighter).unwrap().permissions().mode() & 0o777;
        assert_eq!(capped, 0o400, "a private replace must not widen a stricter mode");
    }

    #[cfg(unix)]
    #[test]
    fn publish_of_a_bare_filename_syncs_the_current_directory() {
        let _guard = process_fs_lock().lock().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let previous = std::env::current_dir().unwrap();
        struct RestoreDir(std::path::PathBuf);
        impl Drop for RestoreDir {
            fn drop(&mut self) {
                let _ = std::env::set_current_dir(&self.0);
            }
        }
        let _restore_dir = RestoreDir(previous);
        std::env::set_current_dir(directory.path()).unwrap();
        publish(Path::new("state.json"), b"{}").unwrap();
        assert_eq!(fs::read(directory.path().join("state.json")).unwrap(), b"{}");
    }

    #[cfg(unix)]
    #[test]
    fn create_private_dir_refuses_a_foreign_owner() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let root = tempfile::tempdir().unwrap();
        let owned = root.path().join("owned");
        fs::create_dir(&owned).unwrap();
        fs::set_permissions(&owned, fs::Permissions::from_mode(0o755)).unwrap();
        create_private_dir(&owned).unwrap();
        assert_eq!(fs::metadata(&owned).unwrap().permissions().mode() & 0o777, 0o700);

        let foreign = root.path().join("foreign");
        fs::create_dir(&foreign).unwrap();
        fs::set_permissions(&foreign, fs::Permissions::from_mode(0o755)).unwrap();
        let directory = private_directory(&foreign).unwrap();
        let before = directory.metadata().unwrap();
        let other_user = before.uid().wrapping_add(1);
        let error = restrict_owned_directory(directory, other_user)
            .expect_err("a directory owned by another uid must be refused");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        let after = fs::metadata(&foreign).unwrap();
        assert_eq!(after.mode(), before.mode(), "an unowned directory must be left untouched");
        assert_eq!(after.uid(), before.uid());
    }
}
