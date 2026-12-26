//! Supply admitted native allocations to the SQL Server capacity and log-reuse checks.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use culprit_check_kit::Contributed;

use culprit_model::SnapshotBase;

#[cfg(test)]
use culprit_model::t;
use culprit_mssql::pressure_checks::allocation::AllocationReading;
use culprit_mssql::pressure_checks::storage_capacity::StorageCapacityDiagnosis;
use culprit_mssql::resources::space::allocations::AllocationEvidence;

check!(StorageCapacityCheck: culprit_mssql::pressure_checks::storage_capacity::DECLARATION, kit = run);

pub(crate) fn allocation_readings(
    source: crate::ResolvedSnapshot<'_>,
    base: &SnapshotBase,
) -> Contributed<Vec<AllocationReading>> {
    let scan = source.wire();
    let evidence = AllocationEvidence::from_read(culprit_mssql::facts::scan::storage_read(scan), scan.spaces());
    let readings = evidence.unwrap_or_default().into_iter().map(AllocationEvidence::reading).collect();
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
