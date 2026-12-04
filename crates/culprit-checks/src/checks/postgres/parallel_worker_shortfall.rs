use crate::checks::queries::*;
use crate::evidence::{QueryMeasure, Requirement as Evidence};
use culprit_core::EngineAccess;

pub fn parallel_worker_shortfall_info() -> CheckInfo {
    CheckInfo {
        id: culprit_core::CheckId::parse("parallel-worker-shortfall").expect("declared check ID"),
        title: t!("check.worker_shortfall.info.title"),
        category: Category::Queries,
        engines: vec![culprit_core::engine_ids::POSTGRES],
        requires: vec![],
        description: t!("check.worker_shortfall.info.description"),
    }
}
check!(ParallelWorkerShortfallCheck: parallel_worker_shortfall_info, decide = shortfalls, policy = admitted, render = render, case<'s> = Shortfall<'s>, evidence = &[Evidence::Query(QueryMeasure::ParallelWorkers)]);

pub struct Shortfall<'a> {
    comparison: Option<crate::checks::queries::work_comparison::WorkComparison<'a>>,
    query: &'a QueryStat,
    requested: u64,
    launched: u64,
    stopped: bool,
}

fn shortfalls(snapshot: &Snapshot, access: EngineAccess) -> Vec<Shortfall<'_>> {
    app_queries_in(snapshot, access)
        .filter_map(|query| {
            let (requested, launched) = query.costs.as_ref()?.parallel_workers.as_ref()?.counts()?;
            (requested > launched && query.executions > 0.).then(|| Shortfall {
                query,
                requested,
                launched,
                comparison: crate::checks::queries::work_comparison::WorkComparison::workers(query),
                stopped: crate::all_stopped(snapshot, &[query]),
            })
        })
        .collect()
}
fn render(snapshot: &Snapshot, case: Shortfall<'_>) -> Finding {
    let query = case.query;
    let mut result =
        finding("parallel-worker-shortfall", &query.id, Category::Queries, subject(SubjectKind::Query, &query.id));
    result.title = t!("check.worker_shortfall.title", query = capitalize(&query_handle(query)));
    result.summary = t!(
        "check.worker_shortfall.summary",
        requested = culprit_core::format::digits(case.requested.to_string()),
        launched = culprit_core::format::digits(case.launched.to_string())
    );
    result.confidence = Confidence::High;
    if let Some(comparison) = &case.comparison {
        result.summary.push(' ');
        result.summary.push_str(&comparison.describe(&t!("check.work_comparison.workers")));
    }
    result.severity = Severity::Low;
    result.actionability =
        if case.stopped { culprit_core::Actionability::History } else { culprit_core::Actionability::Information };
    result.impact.score = base_score(result.severity);
    result.queries.push(QueryRef { id: query.id.clone(), plan_node: None, note: None });
    if let Some(basis) = crate::support::totals_basis(snapshot, query) {
        result.caveats.push(t!("check.temporary_work.totals_basis", basis = basis));
    }
    result.fix = Some(Fix { summary: t!("check.worker_shortfall.fix"), sql: None, cost: None });
    result.verify.push(t!("check.worker_shortfall.verify"));
    result
}
