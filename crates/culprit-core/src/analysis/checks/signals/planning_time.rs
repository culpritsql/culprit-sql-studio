//! Attach native compilation memory to the statement that supplied it.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_check_kit::{Contributed, Scan};
use culprit_checks::planning_time::PlanningTimeDiagnosis;
use culprit_model::finding::CheckInfo;
use culprit_model::t;

pub fn planning_time_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_checks::planning_time::DECLARATION.info(
        engines.roster().engines(),
        t!("check.planning_time.info.title"),
        t!("check.planning_time.info.description"),
    )
}

check!(
    PlanningTimeCheck: planning_time_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::Planning)],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> PlanningTimeDiagnosis {
    let snapshot = source.wire();
    let memory = scan
        .application_queries()
        .filter_map(|(position, _)| {
            let costs = snapshot.queries().get(position)?.costs.as_ref()?;
            Some((position, costs.compile_history.as_ref()?.memory?))
        })
        .collect();
    PlanningTimeDiagnosis::bind(
        Contributed::new(crate::analysis::portable::scan_origin(source, scan.base()), memory),
        crate::native_spec(source.engine()).waits().history,
    )
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.scan()))
}

#[cfg(test)]
mod tests;
