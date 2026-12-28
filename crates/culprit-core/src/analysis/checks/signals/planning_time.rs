//! Attach native compilation memory to the statement that supplied it.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;

use culprit_check_kit::{Contributed, Scan};
use culprit_checks::planning_time::PlanningTimeDiagnosis;

check!(PlanningTimeCheck: culprit_checks::planning_time::DECLARATION, kit = run);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> PlanningTimeDiagnosis {
    use culprit_model::own_facts::OwnQuery;
    let snapshot = source.wire();
    let memory = scan
        .application_queries()
        .filter_map(|(position, _)| {
            let costs = snapshot.queries().get(position)?.costs.as_ref()?;
            Some((position, costs.native.as_ref().and_then(OwnQuery::compilation_memory)?))
        })
        .collect();
    PlanningTimeDiagnosis::bind(
        Contributed::new(crate::analysis::portable::scan_origin(source, scan.base()), memory),
        crate::own_policies(&source.engine().id()).waits.history.compiling,
    )
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.scan()))
}

#[cfg(test)]
mod tests;
