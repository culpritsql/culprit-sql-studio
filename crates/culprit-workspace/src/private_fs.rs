//! Connection metadata and reports (which contain query text) are readable by the current user only.

use std::fs;
use std::io;
use std::path::Path;

/// Create `path` and any missing parents, each readable by the current user only (not just the last one: a parent
/// left at the default 0755 lets other local users list connection names).
pub fn create_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new().recursive(true).mode(0o700).create(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(path)?;
    Ok(())
}

/// Make an existing directory Culprit owns readable by the current user only (folders older versions created with
/// the default permissions). Missing directories are left alone.
pub fn tighten(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path)
            && meta.is_dir()
            && meta.permissions().mode() & 0o077 != 0
        {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn every_created_folder_is_private() {
        let root = std::env::temp_dir().join(format!("culprit-private-{}", std::process::id()));
        let leaf = root.join("reports").join("shop");
        super::create_dir(&leaf).unwrap();
        for dir in [&root, &root.join("reports"), &leaf] {
            let mode = std::fs::metadata(dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{}", dir.display());
        }
        std::fs::set_permissions(root.join("reports"), std::fs::Permissions::from_mode(0o755)).unwrap();
        super::tighten(&root.join("reports"));
        assert_eq!(std::fs::metadata(root.join("reports")).unwrap().permissions().mode() & 0o777, 0o700);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tighten_never_follows_symlinks_and_lock_and_open_private_refuse_symlinks_and_permissive_files() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let victim_dir = dir.path().join("victim-dir");
        std::fs::create_dir(&victim_dir).unwrap();
        std::fs::set_permissions(&victim_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let dir_link = dir.path().join("reports-link");
        symlink(&victim_dir, &dir_link).unwrap();

        super::tighten(&dir_link);
        assert_eq!(
            std::fs::metadata(&victim_dir).unwrap().permissions().mode() & 0o777,
            0o755,
            "tighten must NEVER chmod through a symlinked directory"
        );

        // open_private_regular must refuse a symlinked parent directory even if target is 0o700.
        let real_parent = dir.path().join("real-parent");
        super::create_dir(&real_parent).unwrap();
        let secret = real_parent.join("secret.key");
        super::write_atomic(&secret, b"01234567890123456789012345678901").unwrap();
        let parent_link = dir.path().join("parent-link");
        symlink(&real_parent, &parent_link).unwrap();
        assert!(
            super::open_private_regular(&parent_link.join("secret.key")).is_err(),
            "open_private_regular must refuse symlinked parent directory"
        );

        // lock must refuse a symlinked .lock file and a 0o644 .lock file.
        let base = real_parent.join("store");
        let lock_file = real_parent.join("store.lock");
        let lock_victim = dir.path().join("lock-victim");
        std::fs::write(&lock_victim, b"CANARY_LOCK_VICTIM").unwrap();
        symlink(&lock_victim, &lock_file).unwrap();
        assert!(super::lock(&base).is_err(), "lock must refuse symlinked .lock file");
        std::fs::remove_file(&lock_file).unwrap();

        std::fs::write(&lock_file, b"").unwrap();
        std::fs::set_permissions(&lock_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(super::lock(&base).is_err(), "lock must refuse group/world-readable 0o644 .lock file");
    }
}

/// Write through a unique, exclusively created sibling. Concurrent writers cannot truncate a published inode.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_with(path, bytes, |source, target| fs::rename(source, target))
}

pub(crate) fn write_checked(path: &Path, bytes: &[u8], validate: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    write_with(path, bytes, |source, target| {
        validate()?;
        fs::rename(source, target)
    })
}

pub(crate) fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_with(path, bytes, |source, target| match link_new(source, target) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Err(error),
        // Some writable volumes return a permissions error for hard links. An exclusive open
        // still checks the actual create permission and never replaces an existing entry.
        Err(_) => write_exclusive(target, bytes),
    })
}

fn link_new(source: &Path, target: &Path) -> io::Result<()> {
    #[cfg(test)]
    if WITHOUT_HARD_LINKS.get() {
        return Err(io::ErrorKind::Unsupported.into());
    }
    fs::hard_link(source, target)
}

fn write_exclusive(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = private_options().write(true).create_new(true).open(path)?;
    let result = io::Write::write_all(&mut file, bytes);
    drop(file);
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}

#[cfg(test)]
thread_local! {
    pub(crate) static WITHOUT_HARD_LINKS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn write_with(path: &Path, bytes: &[u8], publish: impl FnOnce(&Path, &Path) -> io::Result<()>) -> io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    for _ in 0..128 {
        let mut name = path
            .file_name()
            .ok_or_else(|| io::Error::other(culprit_core::t!("engine.private_fs.no_file_name")))?
            .to_os_string();
        name.push(format!(".{}.{}.tmp", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        let tmp = path.with_file_name(name);
        let mut options = private_options();
        let mut file = match options.write(true).create_new(true).open(&tmp) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let result = (|| {
            io::Write::write_all(&mut file, bytes)?;
            drop(file);
            publish(&tmp, path)
        })();
        let _ = fs::remove_file(&tmp);
        return result;
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, culprit_core::t!("engine.private_fs.no_unique_temp")))
}

pub(crate) fn create_empty_file(path: &Path) -> io::Result<()> {
    private_options().write(true).create_new(true).open(path).map(drop)
}

/// Refuse links, reparse points, pipes and other non-regular objects before reading them.
pub(crate) fn open_regular(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x00200000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
    }
    Ok(file)
}

pub(crate) fn open_private_regular(path: &Path) -> io::Result<fs::File> {
    let file = open_regular(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no arguments or memory access supplied by the caller.
        let owner = unsafe { libc::geteuid() };
        let metadata = file.metadata()?;
        if metadata.uid() != owner || metadata.mode() & 0o077 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let directory = fs::metadata(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
        if directory.uid() != owner || directory.mode() & 0o077 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(file)
}

fn private_options() -> fs::OpenOptions {
    #[cfg(unix)]
    let mut options = fs::OpenOptions::new();
    #[cfg(not(unix))]
    let options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

#[cfg(test)]
thread_local! {
    pub(crate) static TEST_LOCK_WATCHDOG: std::cell::Cell<Option<std::time::Duration>> = const { std::cell::Cell::new(None) };
}

/// Hold this file while reading and updating a store. Keep the lock file: deleting it could split concurrent locks
/// across two inodes. Readers need no lock because publication is atomic.
pub fn lock(path: &Path) -> io::Result<fs::File> {
    use std::time::{Duration, Instant};
    let file = open_lock(path)?;
    let wait = Duration::from_secs(5);
    #[cfg(test)]
    let wait = TEST_LOCK_WATCHDOG.get().unwrap_or(wait);
    let deadline = Instant::now() + wait;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(fs::TryLockError::WouldBlock) => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, culprit_core::t!("engine.private_fs.locked")));
            }
            Err(fs::TryLockError::Error(e)) => return Err(e),
        }
    }
}

pub fn try_lock(path: &Path) -> io::Result<Option<fs::File>> {
    let file = open_lock(path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(error)) => Err(error),
    }
}

fn open_lock(path: &Path) -> io::Result<fs::File> {
    if let Some(parent) = path.parent() {
        create_dir(parent)?;
    }
    let mut name = path
        .file_name()
        .ok_or_else(|| io::Error::other(culprit_core::t!("engine.private_fs.no_file_name")))?
        .to_os_string();
    name.push(".lock");
    private_options().read(true).write(true).create(true).truncate(false).open(path.with_file_name(name))
}

#[cfg(test)]
mod concurrent_tests {
    use super::*;
    use std::sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    };

    #[test]
    fn concurrent_writers_publish_only_complete_files() {
        let root = std::env::temp_dir().join(format!("culprit-atomic-{}", std::process::id()));
        create_dir(&root).unwrap();
        let path = root.join("state.json");
        let done = Arc::new(AtomicBool::new(false));
        let reader = {
            let (path, done) = (path.clone(), done.clone());
            std::thread::spawn(move || {
                while !done.load(Ordering::Acquire) {
                    if let Ok(data) = fs::read(&path) {
                        assert_eq!(data.len(), 128 * 1024);
                        assert!(data.iter().all(|b| *b == data[0]));
                    }
                }
            })
        };
        let barrier = Arc::new(Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let (path, barrier) = (path.clone(), barrier.clone());
                std::thread::spawn(move || {
                    let data = vec![b'A' + i; 128 * 1024];
                    barrier.wait();
                    for _ in 0..20 {
                        write_atomic(&path, &data).unwrap();
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        done.store(true, Ordering::Release);
        reader.join().unwrap();
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1, "temporary files are removed");
        fs::remove_dir_all(root).unwrap();
    }
}
