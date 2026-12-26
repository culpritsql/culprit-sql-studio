//! Give the check for repeated spills the runtime of the cached statements, if it belongs to the scanned database.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use culprit_mssql::{own_reports::completed_spills, query_spills::QuerySpillsDiagnosis};

check!(QuerySpillsCheck: culprit_mssql::query_spills::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    let origin = crate::analysis::portable::scan_origin(context.source, context.base());
    // The section about completed spills says why a read doesn't belong here.
    let scan = context.source.wire();
    let read = completed_spills::read_of(scan, &scan.server, scan.identity.as_ref()).ok().flatten();
    context.evaluate(&QuerySpillsDiagnosis::bind(origin, read.map(|(read, _)| read)))
}
