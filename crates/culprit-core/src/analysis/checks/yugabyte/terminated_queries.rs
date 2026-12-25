//! Give the check for ended queries the history and the state of the nodes that the scan has.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::facts::yugabyte;
use culprit_yugabyte_knowledge::terminated_queries::{DECLARATION, TerminatedQueriesDiagnosis};

check!(TerminatedQueriesCheck: DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    let origin = crate::analysis::portable::scan_origin(context.source, context.base());
    let scan = context.source.wire();
    let (history, nodes) = (yugabyte::termination_history(scan), yugabyte::node_resources(scan));
    context.evaluate(&TerminatedQueriesDiagnosis::bind(origin, history, nodes))
}
