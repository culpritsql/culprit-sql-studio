//! Supply admitted native allocations to the SQL Server capacity and log-reuse checks.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use crate::analysis::views::mssql::storage::allocations;
use culprit_check_kit::Contributed;
use culprit_check_kit::evidence::requirements::Observation;
use culprit_model::finding::CheckInfo;
use culprit_model::{SnapshotBase, t};
use culprit_mssql::pressure_checks::allocation::AllocationReading;
use culprit_mssql::pressure_checks::storage_capacity::StorageCapacityDiagnosis;
use culprit_mssql::resources::space::allocations::AllocationEvidence;

pub fn storage_capacity_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_mssql::pressure_checks::storage_capacity::DECLARATION.info(
        engines.roster().engines(),
        t!("check.storage_capacity.info.title"),
        t!("check.storage_capacity.info.description"),
    )
}

check!(
    StorageCapacityCheck: storage_capacity_info,
    kit = run,
    evidence = &[Evidence::Observed(
        Observation::Spaces,
        &[
            crate::source_id::LOG_CAPACITY,
            crate::source_id::FILE_CAPACITY,
            crate::source_id::TEMP_CAPACITY,
        ],
    )],
);

pub(crate) fn allocation_readings(
    source: crate::ResolvedSnapshot<'_>,
    base: &SnapshotBase,
) -> Contributed<Vec<AllocationReading>> {
    let readings =
        allocations(source.wire()).unwrap_or_default().into_iter().map(AllocationEvidence::reading).collect();
    Contributed::new(crate::analysis::portable::scan_origin(source, base), readings)
}

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> StorageCapacityDiagnosis {
    StorageCapacityDiagnosis::bind(allocation_readings(source, base))
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.base()))
}

#[cfg(test)]
mod tests;
