//! Project qualified application statements and native compilation memory into the shared planning diagnosis.

use crate::Finding;
use crate::analysis::evidence::{QueryMeasure, Requirement as Evidence};
use culprit_check_kit::{Contributed, Scan};
use culprit_checks::planning_time::{ComparablePlanningTime, PlanningTimeDiagnosis, QueryPlanningInput};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, SnapshotBase, t};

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

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> PlanningTimeDiagnosis {
    let snapshot = source.wire();
    let owner = source.engine();
    let directive = owner.spec().compilation_recheck_directive();
    let inputs = crate::analysis::portable::application_query_positions(source)
        .into_iter()
        .map(|position| {
            let query = &snapshot.queries()[position];
            let memory = query.costs.as_ref().and_then(|costs| costs.compile_history.as_ref()?.memory);
            let has_recompile_directive = directive.is_some_and(|directive| {
                crate::sql::has_compilation_directive(&query.text, owner.grammar(), directive)
            });
            (position, QueryPlanningInput { has_recompile_directive, memory })
        })
        .collect();
    PlanningTimeDiagnosis::bind(
        CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(crate::analysis::portable::scan_origin(source, base), inputs),
        crate::analysis::support::query_handle_of,
        crate::native_spec(owner).interval_history_policy(),
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> crate::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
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
