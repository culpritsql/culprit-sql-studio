//! The `slow-storage` check: Average read and write latency per database file since startup: sys.dm_io_virtual_file_stats, pg_stat_io (16+, with track_io_timing), performance_schema file I/O.

use super::{CheckInfo, Finding, t};
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_checks::slow_storage::SlowStorageDiagnosis;

pub fn slow_storage_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    SlowStorageDiagnosis::declaration().info(
        engines.roster().engines(),
        t!("check.slow_storage.info.title"),
        t!("check.slow_storage.info.description"),
    )
}

check!(
    SlowStorageCheck: slow_storage_info,
    kit = run,
    evidence = &[Evidence::Pressure { signal: None, timed_files: true, complete: true }],
);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&SlowStorageDiagnosis::bind())
}

#[cfg(test)]
mod tests;
