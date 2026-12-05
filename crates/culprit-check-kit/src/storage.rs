//! Physical storage evidence admitted in one measured population.

use culprit_model::{
    FileKind,
    resources::{FileIo, IoAccounting},
};

pub const STORAGE_MIN_OPERATIONS: f64 = 1_000.0;

pub fn same_storage_population(left: &FileIo, right: &FileIo) -> bool {
    left.kind == right.kind
        && left.context == right.context
        && left.database == right.database
        && left.scope == right.scope
        && left.stats_reset == right.stats_reset
        && left.write_operation == right.write_operation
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageCoverage {
    Timed,
    Untimed,
    Incomplete,
}

pub fn timing_coverage(files: &[FileIo], source_empty: bool) -> StorageCoverage {
    let mut populations: Vec<(&FileIo, f64, f64)> = Vec::new();
    for file in files {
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
            return StorageCoverage::Incomplete;
        }
        // A native zero-operation row does not dilute an average. Non-durable logs are explicitly outside the
        // physical storage/commit assessment; they remain visible as native I/O elsewhere.
        if operations == 0.0 || (file.kind == FileKind::Log && accounting == IoAccounting::NonDurableLog) {
            continue;
        }
        if source_empty || !timed_storage_operation(file) {
            return StorageCoverage::Incomplete;
        }
        let Some(time) = time else {
            return StorageCoverage::Incomplete;
        };
        if let Some((_, count, milliseconds)) =
            populations.iter_mut().find(|(first, _, _)| same_storage_population(first, file))
        {
            *count += operations;
            *milliseconds += time;
        } else {
            populations.push((file, operations, time));
        }
    }
    if populations.is_empty() {
        StorageCoverage::Untimed
    } else if populations
        .iter()
        .any(|(_, count, time)| !count.is_finite() || !time.is_finite() || *count < STORAGE_MIN_OPERATIONS)
    {
        StorageCoverage::Incomplete
    } else {
        StorageCoverage::Timed
    }
}
