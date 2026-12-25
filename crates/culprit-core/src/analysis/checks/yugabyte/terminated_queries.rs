//! Give the check for ended queries the history that the scan has.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use culprit_yugabyte_knowledge::terminated_queries::{DECLARATION, TerminatedQueriesDiagnosis};

check!(TerminatedQueriesCheck: DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    let origin = crate::analysis::portable::scan_origin(context.source, context.base());
    let history = crate::facts::yugabyte::termination_history(context.source.wire());
    context.evaluate(&TerminatedQueriesDiagnosis::bind(origin, history))
}
