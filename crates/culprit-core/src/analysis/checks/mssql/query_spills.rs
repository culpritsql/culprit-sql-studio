//! Give the check for repeated spills the runtime of the cached statements, if it belongs to the scanned database.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::views::mssql::completed_spills;
use culprit_mssql::query_spills::QuerySpillsDiagnosis;

check!(QuerySpillsCheck: culprit_mssql::query_spills::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    let origin = crate::analysis::portable::scan_origin(context.source, context.base());
    // The section about completed spills says why a read doesn't belong here.
    let read = completed_spills::read_of(context.source.wire()).ok().flatten();
    context.evaluate(&QuerySpillsDiagnosis::bind(origin, read.map(|(read, _)| read)))
}
