//! Connection metadata and reports (which contain query text) are readable by the current user only.

use culprit_admission::durable_fs::ReplacedFile;
use std::fs;
use std::io;
use std::path::Path;

/// Private files expose their path only through the local diagnostic channel.
pub(crate) fn io_error(path: &Path, cause: io::Error) -> culprit_model::error::Error {
    culprit_model::error::Error::file(culprit_model::error::ErrorCode::Internal, path, &cause)
}

/// Create `path` and any missing parents, each readable by the current user only (not just the last one: a parent
/// left at the default 0755 lets other local users list connection names).
pub fn create_dir(path: &Path) -> io::Result<()> {
    culprit_admission::durable_fs::create_private_dir(path)
}

/// Make an existing directory Culprit owns readable by the current user only, via its opened descriptor (never following
/// symlinks). Missing directories are left alone; symlinks and non-directories return an error.
pub fn tighten_checked(path: &Path) -> io::Result<()> {
    culprit_admission::durable_fs::tighten_private_dir(path)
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
        super::tighten_checked(&root.join("reports")).unwrap();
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

        assert!(super::tighten_checked(&dir_link).is_err());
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

    /// A fresh process whose `filename.{pid}.{0..127}.tmp` names are already taken must still publish.
    /// The old writer walks that exact sequence and then gives up, without syncing the parent.
    #[tokio::test]
    async fn atomic_write_ignores_pid_temp_names() {
        const TEST: &str = "private_fs::tests::atomic_write_ignores_pid_temp_names";
        if std::env::var_os("CULPRIT_M4_WRITER").is_some() {
            let dir = std::path::PathBuf::from(std::env::var_os("CULPRIT_M4_DIR").expect("dir"));
            let atomic = dir.join("state.json");
            let created = dir.join("fresh.json");
            let checked = dir.join("checked.json");
            block_pid_temps(&atomic);
            block_pid_temps(&created);
            block_pid_temps(&checked);
            super::write_atomic(&atomic, b"atomic")
                .unwrap_or_else(|error| panic!("write_atomic used a predictable temp name: {error}"));
            super::write_new(&created, b"created")
                .unwrap_or_else(|error| panic!("write_new used a predictable temp name: {error}"));
            super::replace_checked(&checked, b"checked", || Ok(()))
                .and_then(|entry| entry.sync_parent())
                .unwrap_or_else(|error| panic!("replace_checked used a predictable temp name: {error}"));
            assert_eq!(std::fs::read(&atomic).unwrap(), b"atomic");
            assert_eq!(std::fs::read(&created).unwrap(), b"created");
            assert_eq!(std::fs::read(&checked).unwrap(), b"checked");
            let pid = std::process::id();
            assert!(dir.join(format!("state.json.{pid}.0.tmp")).is_file());
            assert!(dir.join(format!("fresh.json.{pid}.0.tmp")).is_file());
            assert!(dir.join(format!("checked.json.{pid}.0.tmp")).is_file());
            println!("CULPRIT_M4_OK");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let mut command = culprit_process::command(std::env::current_exe().expect("test binary"), &[]);
        command
            .arg("--exact")
            .arg(TEST)
            .arg("--nocapture")
            .env("CULPRIT_M4_WRITER", "1")
            .env("CULPRIT_M4_DIR", dir.path());
        let output = culprit_process::run_output(command).await.expect("rerun writer");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success() && stdout.contains("CULPRIT_M4_OK"), "stdout:\n{stdout}\nstderr:\n{stderr}");
    }

    fn block_pid_temps(path: &std::path::Path) {
        let pid = std::process::id();
        let stem = path.file_name().expect("file name").to_os_string();
        for n in 0..128 {
            let mut name = stem.clone();
            name.push(format!(".{pid}.{n}.tmp"));
            std::fs::write(path.with_file_name(name), b"blocked").unwrap();
        }
    }
}

/// Write through the shared durable temp file and sync the parent. Concurrent writers cannot truncate a published inode.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    replace(path, bytes)?.sync_parent()
}

fn replace<'a>(path: &'a Path, bytes: &[u8]) -> io::Result<ReplacedFile<'a>> {
    match culprit_admission::durable_fs::replace_file(path, bytes) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            Err(io::Error::new(io::ErrorKind::AlreadyExists, culprit_model::t!("engine.private_fs.no_unique_temp")))
        }
        result => result,
    }
}

pub(crate) fn replace_checked<'a>(
    path: &'a Path,
    bytes: &[u8],
    validate: impl FnOnce() -> io::Result<()>,
) -> io::Result<ReplacedFile<'a>> {
    validate()?;
    replace(path, bytes)
}

pub(crate) fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    publish_new(path, bytes)?.sync_parent()
}

pub(crate) fn publish_new<'a>(path: &'a Path, bytes: &[u8]) -> io::Result<ReplacedFile<'a>> {
    // A permissions error from hard links falls back inside `create_new_file` to an exclusive create, which still
    // refuses to replace an existing entry.
    culprit_admission::durable_fs::create_new_file(path, bytes, hard_links_allowed())
}

fn hard_links_allowed() -> bool {
    #[cfg(test)]
    {
        !WITHOUT_HARD_LINKS.get()
    }
    #[cfg(not(test))]
    {
        true
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static WITHOUT_HARD_LINKS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(crate) fn create_empty_file(path: &Path) -> io::Result<()> {
    culprit_admission::durable_fs::create_file(path).map(drop)
}

/// Refuse links, reparse points, pipes and other non-regular objects before reading them.
pub(crate) fn open_regular(path: &Path) -> io::Result<fs::File> {
    culprit_admission::durable_fs::open_regular(path)
}

pub(crate) fn open_private_regular(path: &Path) -> io::Result<fs::File> {
    culprit_admission::durable_fs::open_private_regular(path)
}

pub(crate) fn read_regular_bounded(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    culprit_admission::durable_fs::read_regular_bounded(path, max_bytes)
}

pub(crate) fn read_regular_string_bounded(path: &Path, max_bytes: u64) -> io::Result<String> {
    culprit_admission::durable_fs::read_regular_string_bounded(path, max_bytes)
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
                return Err(io::Error::new(io::ErrorKind::TimedOut, culprit_model::t!("engine.private_fs.locked")));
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
        .ok_or_else(|| io::Error::other(culprit_model::t!("engine.private_fs.no_file_name")))?
        .to_os_string();
    name.push(".lock");
    culprit_admission::durable_fs::open_private_lock(&path.with_file_name(name))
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
