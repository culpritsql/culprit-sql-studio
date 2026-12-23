//! Directory-scoped user files. Open every project-owned component without following a link.
//! Keep the parent pinned from preflight through publication, even if an ancestor is renamed.
use std::fs::File;
use std::io;
use std::path::{Component, Path};
#[cfg(any(unix, windows))]
use std::sync::Arc;

#[cfg(unix)]
use rustix::fs::{AtFlags, Mode, OFlags, mkdirat, openat, renameat, unlinkat};

/// A directory chosen by the caller, or a child rooted in the original opened directory.
#[derive(Clone)]
pub struct UserDirectory {
    #[cfg(unix)]
    handle: Arc<File>,
    #[cfg(not(unix))]
    path: std::path::PathBuf,
    #[cfg(windows)]
    guards: Vec<Arc<File>>,
}

impl UserDirectory {
    pub fn open(path: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        {
            Ok(Self { handle: Arc::new(super::private_directory(path)?) })
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
            const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
            const FILE_SHARE_READ: u32 = 1;
            const FILE_SHARE_WRITE: u32 = 2;
            // Keep every ancestor open without delete sharing so no component can be moved or deleted,
            // while allowing sibling creation and atomic rename inside the directory.
            let file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | super::FILE_FLAG_OPEN_REPARSE_POINT)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .open(path)?;
            let meta = file.metadata()?;
            if !meta.is_dir() || meta.file_attributes() & super::FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            Ok(Self { path: path.to_owned(), guards: vec![Arc::new(file)] })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = path;
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    /// Missing directories are created only after the caller has validated every other input.
    pub fn subdirectory(&self, path: &Path, create_missing: bool) -> io::Result<Self> {
        let components = path.components();
        if !components.clone().all(|part| matches!(part, Component::Normal(_))) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut parent = self.clone();
        for part in components {
            let name = Path::new(part.as_os_str());
            parent = match parent.open_child(name) {
                Err(error) if create_missing && error.kind() == io::ErrorKind::NotFound => {
                    // A concurrent creator must still pass the same descriptor check.
                    if let Err(error) = parent.create_child(name)
                        && error.kind() != io::ErrorKind::AlreadyExists
                    {
                        return Err(error);
                    }
                    parent.open_child(name)?
                }
                result => result?,
            };
        }
        Ok(parent)
    }

    #[cfg(unix)]
    fn open_child(&self, name: &Path) -> io::Result<Self> {
        let child = self.open_entry(name, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())?;
        Ok(Self { handle: Arc::new(child) })
    }

    #[cfg(not(unix))]
    fn open_child(&self, name: &Path) -> io::Result<Self> {
        let mut child = Self::open(&self.path.join(name))?;
        #[cfg(windows)]
        child.guards.extend(self.guards.iter().cloned());
        Ok(child)
    }

    fn create_child(&self, name: &Path) -> io::Result<()> {
        #[cfg(unix)]
        {
            mkdirat(self.handle.as_ref(), name, Mode::from_raw_mode(0o777))?;
            super::sync(&self.handle)
        }
        #[cfg(not(unix))]
        std::fs::create_dir(self.path.join(name))
    }

    #[cfg(unix)]
    fn open_entry(&self, name: &Path, flags: OFlags, mode: Mode) -> io::Result<File> {
        let flags = flags | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        Ok(File::from(openat(self.handle.as_ref(), name, flags, mode)?))
    }

    #[cfg(unix)]
    fn open_lock(&self, name: &Path) -> io::Result<File> {
        // Simultaneous non-exclusive creates can return ENOENT on macOS. Elect
        // one creator, then open the same entry without ever replacing the lock.
        let create = OFlags::RDWR | OFlags::CREATE | OFlags::EXCL;
        match self.open_entry(name, create, Mode::from_raw_mode(0o600)) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                self.open_entry(name, OFlags::RDWR, Mode::empty())
            }
            result => result,
        }
    }

    #[cfg(unix)]
    fn open_regular(&self, name: &Path) -> io::Result<File> {
        let file = self.open_entry(name, OFlags::RDONLY, Mode::empty())?;
        super::verify_regular_descriptor(&file)?;
        Ok(file)
    }

    #[cfg(windows)]
    fn verify_guards(&self) -> io::Result<()> {
        use std::os::windows::fs::MetadataExt;
        for guard in &self.guards {
            let meta = guard.metadata()?;
            if !meta.is_dir() || meta.file_attributes() & super::FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(io::ErrorKind::InvalidInput.into());
            }
        }
        Ok(())
    }

    pub fn read_regular_string_bounded(&self, name: &str, max_bytes: u64) -> io::Result<String> {
        let name = leaf(name)?;
        #[cfg(unix)]
        let file = self.open_regular(name)?;
        #[cfg(not(unix))]
        let file = {
            #[cfg(windows)]
            self.verify_guards()?;
            let opened = super::open_regular(&self.path.join(name))?;
            #[cfg(windows)]
            self.verify_guards()?;
            opened
        };
        let bytes = super::read_regular_file_bounded(file, max_bytes)?;
        String::from_utf8(bytes).map_err(|_| io::ErrorKind::InvalidData.into())
    }

    pub fn replace_user_file(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let name = leaf(name)?;
        #[cfg(unix)]
        {
            let mode = super::user_replacement_mode(self.open_regular(name).and_then(|file| file.metadata()), false)?;
            let temp = super::create_temp(name, |path| {
                self.open_entry(
                    path,
                    OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
                    Mode::from_raw_mode(mode.open_mode as _),
                )
            })?;
            let dir = self.handle.as_ref();
            super::publish_temp(
                temp,
                bytes,
                &mode,
                |temp| renameat(dir, temp, dir, name).map_err(Into::into),
                |temp| unlinkat(dir, temp, AtFlags::empty()).map_err(Into::into),
            )?;
            super::sync(dir)
        }
        #[cfg(not(unix))]
        {
            #[cfg(windows)]
            self.verify_guards()?;
            let path = self.path.join(name);
            let mode = super::user_replacement_mode(std::fs::symlink_metadata(&path), false)?;
            let temp = super::open_temp(&path, &mode)?;
            #[cfg(windows)]
            if let Err(error) = self.verify_guards() {
                drop(temp.1);
                let _ = std::fs::remove_file(&temp.0);
                return Err(error);
            }
            super::publish_temp(
                temp,
                bytes,
                &mode,
                |temporary| std::fs::rename(temporary, &path),
                |temporary| std::fs::remove_file(temporary),
            )?;
            super::sync_directory(&self.path).map(|_| ())
        }
    }
}

/// The parent that grants access must be the one used for the open. On Unix both
/// operations use a single descriptor. Windows holds its no-reparse guard throughout.
pub(super) enum PrivateEntry {
    Read,
    Lock,
}

impl PrivateEntry {
    pub(super) fn open(self, path: &Path) -> io::Result<File> {
        let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        let parent = UserDirectory::open(super::parent_of(path))?;
        self.open_in(&parent, Path::new(name))
    }

    #[cfg(unix)]
    fn open_in(self, parent: &UserDirectory, name: &Path) -> io::Result<File> {
        let check_parent = || super::verify_private_metadata(&parent.handle.metadata()?);
        let file = match self {
            Self::Read => parent.open_entry(name, OFlags::RDONLY, Mode::empty())?,
            Self::Lock => {
                // A lock may create an entry, so authenticate the directory first.
                check_parent()?;
                parent.open_lock(name)?
            }
        };
        // A missing file stays NotFound during initial workspace setup.
        if matches!(self, Self::Read) {
            check_parent()?;
        }
        let metadata = super::verify_regular_descriptor(&file)?;
        super::verify_private_metadata(&metadata)?;
        Ok(file)
    }

    #[cfg(not(unix))]
    fn open_in(self, parent: &UserDirectory, name: &Path) -> io::Result<File> {
        #[cfg(windows)]
        parent.verify_guards()?;
        let path = parent.path.join(name);
        let file = match self {
            Self::Read => super::open_regular(&path)?,
            Self::Lock => {
                let mut options = std::fs::OpenOptions::new();
                options.read(true).write(true).create(true).truncate(false);
                super::apply_no_follow(&mut options);
                let file = options.open(path)?;
                super::verify_regular_descriptor(&file)?;
                file
            }
        };
        #[cfg(windows)]
        parent.verify_guards()?;
        Ok(file)
    }
}

fn leaf(name: &str) -> io::Result<&Path> {
    let path = Path::new(name);
    if path.file_name().is_none_or(|leaf| leaf != path.as_os_str()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(path)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn swapping_a_parent_cannot_redirect_a_read_or_publish() {
        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = UserDirectory::open(project.path()).unwrap();
        let parent = root.subdirectory(Path::new("one/two"), true).unwrap();
        let inside = project.path().join("one/two");
        fs::write(inside.join("file"), "inside").unwrap();
        fs::write(outside.path().join("file"), "private").unwrap();
        let held = project.path().join("held");
        fs::rename(&inside, &held).unwrap();
        symlink(outside.path(), &inside).unwrap();

        assert!(root.subdirectory(Path::new("one/two"), true).is_err());
        assert_eq!(parent.read_regular_string_bounded("file", 32).unwrap(), "inside");
        parent.replace_user_file("file", b"new").unwrap();
        assert_eq!(fs::read(held.join("file")).unwrap(), b"new");
        assert_eq!(fs::read(outside.path().join("file")).unwrap(), b"private");
        assert_eq!(fs::read_dir(held).unwrap().count(), 1);
    }

    #[test]
    fn concurrent_first_opens_share_one_private_lock_inode() {
        use std::{os::unix::fs::MetadataExt, sync::Barrier, thread};

        const WRITERS: usize = 8;
        let home = tempfile::tempdir().unwrap();
        fs::set_permissions(home.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let lock = home.path().join("accounts.lock");
        let start = Barrier::new(WRITERS);
        let files = thread::scope(|scope| {
            let writers = (0..WRITERS)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        PrivateEntry::Lock.open(&lock)
                    })
                })
                .collect::<Vec<_>>();
            writers.into_iter().map(|worker| worker.join().unwrap().unwrap()).collect::<Vec<_>>()
        });
        let saved = fs::symlink_metadata(&lock).unwrap();
        assert_eq!(saved.mode() & 0o777, 0o600);
        for file in files {
            let opened = file.metadata().unwrap();
            assert_eq!((opened.dev(), opened.ino()), (saved.dev(), saved.ino()));
        }
    }

    #[test]
    fn private_file_and_lock_use_the_directory_that_granted_access() {
        use crate::durable_fs::{create_private_dir, open_private_lock, open_private_regular, publish};
        use std::io::Read;
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let private = home.path().join("private");
        let held = home.path().join("held");
        let outside = home.path().join("other");
        for (dir, value) in [(&private, b"saved"), (&outside, b"other")] {
            create_private_dir(dir).unwrap();
            publish(&dir.join("accounts"), value).unwrap();
        }
        let parent = UserDirectory::open(&private).unwrap();
        fs::rename(&private, &held).unwrap();
        symlink(&outside, &private).unwrap();

        let mut bytes = Vec::new();
        PrivateEntry::Read.open_in(&parent, Path::new("accounts")).unwrap().read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"saved");
        PrivateEntry::Lock.open_in(&parent, Path::new("accounts.lock")).unwrap();
        assert!(held.join("accounts.lock").is_file());
        assert!(open_private_regular(&private.join("accounts")).is_err());
        assert!(open_private_lock(&private.join("accounts.lock")).is_err());

        fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(open_private_regular(&outside.join("accounts")).is_err());
        assert!(open_private_lock(&outside.join("accounts.lock")).is_err());
        assert!(!outside.join("accounts.lock").exists());
    }

    #[test]
    fn no_file_operation_accepts_a_path_or_a_replaced_leaf() {
        let project = tempfile::tempdir().unwrap();
        let root = UserDirectory::open(project.path()).unwrap();
        for name in ["", "..", ".", "one/two", "/outside", "../outside"] {
            assert!(root.read_regular_string_bounded(name, 32).is_err());
            assert!(root.replace_user_file(name, b"no").is_err());
        }
        assert!(root.subdirectory(Path::new("one/../two"), true).is_err());
        assert_eq!(fs::read_dir(project.path()).unwrap().count(), 0);
        let file = project.path().join("file");
        let target = project.path().join("target");
        fs::write(&file, b"original").unwrap();
        assert_eq!(root.read_regular_string_bounded("file", 32).unwrap(), "original");
        fs::rename(&file, &target).unwrap();
        symlink(&target, &file).unwrap();
        assert!(root.replace_user_file("file", b"no").is_err());
        assert_eq!(fs::read(target).unwrap(), b"original");
        assert_eq!(fs::read_dir(project.path()).unwrap().count(), 2);
    }
}

#[cfg(test)]
mod portable_tests {
    use super::*;

    #[test]
    fn user_directory_creates_replaces_and_reads_nested_files() {
        let project = tempfile::tempdir().unwrap();
        let root = UserDirectory::open(project.path()).unwrap();
        for invalid in ["", "..", ".", "one/two", "/outside", "../outside"] {
            assert!(root.read_regular_string_bounded(invalid, 32).is_err());
            assert!(root.replace_user_file(invalid, b"no").is_err());
        }
        let nested = root.subdirectory(Path::new(".claude/skills/culprit"), true).unwrap();
        root.replace_user_file("AGENTS.md", b"first").unwrap();
        nested.replace_user_file("SKILL.md", b"skill-v1").unwrap();
        assert_eq!(root.read_regular_string_bounded("AGENTS.md", 64).unwrap(), "first");
        assert_eq!(nested.read_regular_string_bounded("SKILL.md", 64).unwrap(), "skill-v1");

        root.replace_user_file("AGENTS.md", b"second").unwrap();
        nested.replace_user_file("SKILL.md", b"skill-v2").unwrap();
        assert_eq!(root.read_regular_string_bounded("AGENTS.md", 64).unwrap(), "second");
        assert_eq!(nested.read_regular_string_bounded("SKILL.md", 64).unwrap(), "skill-v2");
    }
}
