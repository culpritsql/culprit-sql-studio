//! The configured mount directory is the trust boundary. Resolve a projected leaf
//! (token -> ..data/token, ..data -> generation) one pinned descriptor at a time.
use rustix::{
    fs::{Mode, OFlags, StatVfsMountFlags, fstatvfs, openat, readlinkat},
    process::geteuid,
};
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Component, Path},
};

const MAX_PROJECTION_LINKS: usize = 2;
const MAX_PROJECTION_COMPONENTS: usize = 3;
const SHARED_WRITE: u32 = 0o022;

pub(super) fn open(path: &Path) -> Option<File> {
    let mount = path.parent()?;
    let root = File::from(rustix::fs::open(mount, flags(true), Mode::empty()).ok()?);
    let mut pending = vec![path.file_name()?.to_owned()];
    let mut links_left = MAX_PROJECTION_LINKS;
    let mut directory = root.try_clone().ok()?;
    while let Some(name) = pending.pop() {
        let leaf = pending.is_empty();
        match openat(&directory, &name, flags(!leaf), Mode::empty()) {
            Ok(handle) => {
                let file = File::from(handle);
                if leaf {
                    return (links_left == MAX_PROJECTION_LINKS || trusted(&file)).then_some(file);
                }
                if !trusted(&file) {
                    return None;
                }
                directory = file;
            }
            Err(_) => {
                links_left = links_left.checked_sub(1)?;
                if !trusted(&directory) {
                    return None;
                }
                let link = readlinkat(&directory, &name, Vec::new()).ok()?;
                let target = Path::new(OsStr::from_bytes(link.as_bytes()));
                let relative = if target.is_absolute() {
                    directory = root.try_clone().ok()?;
                    target.strip_prefix(mount).ok()?
                } else {
                    target
                };
                prepend_target(relative, &mut pending)?;
            }
        }
    }
    None
}

// Queue in reverse so every lookup consumes exactly one name. A parent
// component must never reach openat, even in an absolute same-volume link.
fn prepend_target(relative: &Path, pending: &mut Vec<OsString>) -> Option<()> {
    let before = pending.len();
    for component in relative.components().rev() {
        let Component::Normal(name) = component else { return None };
        if pending.len() >= MAX_PROJECTION_COMPONENTS {
            return None;
        }
        pending.push(name.to_owned());
    }
    (pending.len() > before).then_some(())
}

fn flags(directory: bool) -> OFlags {
    let base = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::NOCTTY;
    if directory { base | OFlags::DIRECTORY } else { base }
}

// Volume projections are mounted read-only. A private projection owned by the
// runtime user (or root) also permits rotation on a writable local filesystem.
fn trusted(file: &File) -> bool {
    if file.metadata().is_ok_and(|metadata| {
        (metadata.uid() == 0 || metadata.uid() == geteuid().as_raw()) && metadata.mode() & SHARED_WRITE == 0
    }) {
        return true;
    }
    fstatvfs(file).is_ok_and(|volume| volume.f_flag.contains(StatVfsMountFlags::RDONLY))
}
