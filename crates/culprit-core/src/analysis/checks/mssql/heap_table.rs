//! Bind the qualified counter window to the SQL Server owner's heap diagnosis.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;

use culprit_model::SnapshotBase;

use culprit_mssql::heap_table::HeapTableDiagnosis;

check!(HeapTableCheck: culprit_mssql::heap_table::DECLARATION, kit = run);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> HeapTableDiagnosis {
    HeapTableDiagnosis::bind(crate::analysis::portable::scan_origin(source, base))
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.base()))
}
