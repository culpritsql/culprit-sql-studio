//! Bind the qualified counter window to the SQL Server owner's heap diagnosis.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::TableMeasure;
use culprit_model::finding::CheckInfo;
use culprit_model::{SnapshotBase, t};
use culprit_mssql::heap_table::HeapTableDiagnosis;

pub fn heap_table_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_mssql::heap_table::DECLARATION.info(
        engines.roster().engines(),
        t!("check.heap_table.info.title"),
        t!("check.heap_table.info.description"),
    )
}

check!(
    HeapTableCheck: heap_table_info,
    kit = run,
    evidence = &[Evidence::Tables(TableMeasure::Heap)],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> HeapTableDiagnosis {
    HeapTableDiagnosis::bind(crate::analysis::portable::scan_origin(source, base))
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.base()))
}
