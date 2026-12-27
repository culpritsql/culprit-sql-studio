//! Sample collector-owned files without opening SQLite or traversing an archive.
use super::sources::FLEET_STATE;
use culprit_collector::{
    health::{JournalBytes, LocalResources},
    journal_open::{CAPTURE_JOURNAL_FILENAME, DELIVERY_JOURNAL_FILENAME, SCHEDULE_JOURNAL_FILENAME},
};
use std::{fs, io, path::Path};

const MAX_SCRATCH_ENTRIES: usize = 256;

pub(super) async fn sample(root: &Path) -> LocalResources {
    let root = root.to_owned();
    tokio::task::spawn_blocking(move || measure(&root)).await.unwrap_or_default()
}

fn measure(root: &Path) -> LocalResources {
    let mut resources = LocalResources::default();
    #[cfg(target_os = "linux")]
    {
        let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
        let io = fs::read_to_string("/proc/self/io").unwrap_or_default();
        process(&mut resources, &status, &io);
    }
    if directory(root) {
        resources.outbox = journal(&root.join("outbox"), CAPTURE_JOURNAL_FILENAME);
        resources.delivery = journal(&root.join("delivery"), DELIVERY_JOURNAL_FILENAME);
        resources.archive = journal(&root.join("archive"), DELIVERY_JOURNAL_FILENAME);
        resources.fleet = journal(&root.join(FLEET_STATE), SCHEDULE_JOURNAL_FILENAME);
        resources.scratch_bytes = scratch(&root.join("scratch"));
    }
    resources
}

#[cfg(any(target_os = "linux", test))]
fn process(resources: &mut LocalResources, status: &str, io: &str) {
    fn number(text: &str, key: &str, unit: Option<&str>) -> Option<u64> {
        let mut words = text.lines().find_map(|line| line.strip_prefix(key))?.split_whitespace();
        let value = words.next()?.parse().ok()?;
        (words.next() == unit).then_some(value)
    }
    let bytes = |key| number(status, key, Some("kB"))?.checked_mul(1024);
    resources.resident_bytes = bytes("VmRSS:");
    resources.peak_resident_bytes = bytes("VmHWM:");
    resources.anonymous_bytes = bytes("RssAnon:");
    resources.written_bytes = number(io, "write_bytes:", None);
    resources.cancelled_write_bytes = number(io, "cancelled_write_bytes:", None);
}

fn directory(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|entry| entry.is_dir())
}

fn journal(directory_path: &Path, name: &str) -> JournalBytes {
    if !directory(directory_path) {
        return JournalBytes::default();
    }
    let database = directory_path.join(name).symlink_metadata().ok().filter(|entry| entry.is_file());
    let Some(database) = database else { return JournalBytes::default() };
    let wal = match directory_path.join(format!("{name}-wal")).symlink_metadata() {
        Ok(entry) if entry.is_file() => Some(entry.len()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Some(0),
        _ => None,
    };
    JournalBytes { database: Some(database.len()), wal }
}

fn scratch(path: &Path) -> Option<u64> {
    if !directory(path) {
        return None;
    }
    let mut total = 0u64;
    for (index, entry) in fs::read_dir(path).ok()?.enumerate() {
        if index == MAX_SCRATCH_ENTRIES {
            return None;
        }
        let metadata = entry.ok()?.metadata().ok()?;
        if !metadata.is_file() {
            return None;
        }
        total = total.checked_add(metadata.len())?;
    }
    Some(total)
}

#[cfg(test)]
mod tests;
