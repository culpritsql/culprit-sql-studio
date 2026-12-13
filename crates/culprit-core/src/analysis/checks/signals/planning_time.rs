//! Attach native compilation memory to the statement that supplied it.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_check_kit::{Contributed, Scan};
use culprit_checks::planning_time::{ComparablePlanningTime, PlanningTimeDiagnosis};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, t};

const ID: &str = "planning-time";

pub fn planning_time_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.planning_time.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|s| s.large_rows_or_log_or_planning),
        requires: vec![],
        description: t!("check.planning_time.info.description"),
    }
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
        CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(crate::analysis::portable::scan_origin(source, scan.base()), memory),
        crate::analysis::support::query_handle_of,
        crate::native_spec(source.engine()).waits().history,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan))
}

pub(crate) fn comparable_planning_time(query: &crate::QueryStat) -> Option<ComparablePlanningTime> {
    let costs = query.costs.as_ref()?;
    culprit_checks::planning_time::comparable_planning_time(
        query.executions,
        query.total_time_ms,
        costs.plan_ms,
        costs.plans,
    )
}

#[cfg(test)]
mod tests;
