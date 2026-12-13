//! The `slow-storage` check: Average read and write latency per database file since startup: sys.dm_io_virtual_file_stats, pg_stat_io (16+, with track_io_timing), performance_schema file I/O.

use super::{Category, CheckInfo, Finding, t};
use crate::analysis::evidence::Requirement as Evidence;
const ID: &str = "slow-storage";

pub fn slow_storage_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.slow_storage.info.title"),
        category: Category::Configuration,
        engines: engines.where_supported(|_| true),
        requires: vec![],
        description: t!("check.slow_storage.info.description"),
    }
}

check!(
    SlowStorageCheck: slow_storage_info,
    kit = run,
    evidence = &[Evidence::Pressure { signal: None, timed_files: true, complete: true }],
);

pub(crate) fn bind() -> culprit_checks::slow_storage::SlowStorageDiagnosis {
    culprit_checks::slow_storage::SlowStorageDiagnosis::new(
        culprit_model::CheckId::parse(ID).expect("declared check ID"),
    )
}

fn run(
    source: crate::ResolvedSnapshot<'_>,
    scan: &culprit_check_kit::Scan<'_>,
) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind())
}

#[cfg(test)]
mod tests;
