//! Physical storage evidence admitted in one measured population.

use culprit_model::{
    FileKind,
    resources::{FileIo, FileIoContext, FileReference, IoAccounting, StorageIdentities},
};

pub const STORAGE_MIN_OPERATIONS: f64 = 1_000.0;

/// Names the files that one finding is about: the data, temporary or log files of a database or of the server, as one
/// replica sees them, and for a log whether it's written or flushed. Which files these are, how the server counts them
/// and since when is evidence. That can change while the problem stays.
pub fn storage_subject(file: &FileIo, identities: StorageIdentities<'_>) -> Option<String> {
    let FileReference { kind, context, database, scope, write_operation, .. } = file.reference();
    let write_operation = write_operation.filter(|_| kind == FileKind::Log);
    let context = FileIoContext { replica_id: context.replica_id, ..FileIoContext::STORAGE };
    let unnamed =
        FileReference { name: String::new(), kind, context, database, scope, stats_reset: None, write_operation };
    identities.key(&unnamed)
}

/// The subject of a finding about each of these files, with the position of the file's row in a saved capture.
pub fn storage_rows<'f>(database: &str, files: impl IntoIterator<Item = (usize, &'f FileIo)>) -> Vec<(String, usize)> {
    let identities = StorageIdentities::new(database);
    files.into_iter().filter_map(|(row, file)| Some((storage_subject(file, identities)?, row))).collect()
}

/// The storage check assesses data reads and log writes, never cache pages or non-durable/bookkeeping activity.
pub fn timed_storage_operation(file: &FileIo) -> bool {
    let (accounting, operations, time) = match file.kind {
        FileKind::Data | FileKind::Temp => (file.context.read, file.reads, file.read_ms),
        FileKind::Log => (file.context.write, file.writes, file.write_ms),
        FileKind::Other => return false,
    };
    file.context.is_valid()
        && accounting == IoAccounting::StorageOperation
        && operations.is_finite()
        && operations > 0.0
        && time.is_some_and(|time| time.is_finite() && time >= 0.0)
}

/// How well the timings of all files let somebody judge the storage.
#[derive(Debug, PartialEq)]
pub enum StorageCoverage<'a> {
    Timed,
    Untimed,
    /// Files whose speed nobody can judge, and whether there are others that were judged.
    Incomplete {
        files: Vec<&'a FileIo>,
        others_timed: bool,
    },
}

pub fn timing_coverage<'a>(files: impl IntoIterator<Item = &'a FileIo>, source_empty: bool) -> StorageCoverage<'a> {
    let mut incomplete = Vec::new();
    let mut populations: Vec<(&FileIo, f64, f64)> = Vec::new();
    // Nobody judges how fast a file of another kind is.
    for file in files.into_iter().filter(|file| file.kind != FileKind::Other) {
        let (operations, time, accounting) = if file.kind == FileKind::Log {
            (file.writes, file.write_ms, file.context.write)
        } else {
            (file.reads, file.read_ms, file.context.read)
        };
        if !file.context.is_valid()
            || !operations.is_finite()
            || operations < 0.0
            || time.is_some_and(|time| !time.is_finite() || time < 0.0 || (operations == 0.0 && time > 0.0))
        {
            incomplete.push(file);
            continue;
        }
        // A native zero-operation row does not dilute an average. Non-durable logs are explicitly outside the
        // physical storage/commit assessment; they remain visible as native I/O elsewhere.
        if operations == 0.0 || (file.kind == FileKind::Log && accounting == IoAccounting::NonDurableLog) {
            continue;
        }
        let Some(time) = time.filter(|_| !source_empty && timed_storage_operation(file)) else {
            incomplete.push(file);
            continue;
        };
        if let Some((_, count, milliseconds)) = populations.iter_mut().find(|(first, _, _)| first.same_population(file))
        {
            *count += operations;
            *milliseconds += time;
        } else {
            populations.push((file, operations, time));
        }
    }
    let (timed, too_few): (Vec<_>, Vec<_>) = populations
        .into_iter()
        .partition(|(_, count, time)| count.is_finite() && time.is_finite() && *count >= STORAGE_MIN_OPERATIONS);
    incomplete.extend(too_few.into_iter().map(|(first, _, _)| first));
    match (incomplete.is_empty(), timed.is_empty()) {
        (true, true) => StorageCoverage::Untimed,
        (true, false) => StorageCoverage::Timed,
        (false, none) => StorageCoverage::Incomplete { files: incomplete, others_timed: !none },
    }
}

#[cfg(test)]
mod tests;
