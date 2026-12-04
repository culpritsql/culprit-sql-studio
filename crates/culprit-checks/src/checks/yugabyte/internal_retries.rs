//! A cumulative per-statement retry count confirms repeated work, without dating a burst.
use crate::checks::queries::*;
use crate::evidence::{QueryMeasure, Requirement as Evidence};
use culprit_core::statement_work_report::StatementRetryCounts;

const MIN_CALLS: u64 = 10;
const MIN_RETRIES: u64 = 10;
const CALLS_PER_RETRY: u64 = 2;

pub fn internal_retries_info() -> CheckInfo {
    CheckInfo {
        id: culprit_core::CheckId::parse("internal-retries").expect("declared check ID"),
        title: t!("check.internal_retries.info.title"),
        category: Category::Queries,
        engines: vec![culprit_core::engine_ids::YUGABYTE],
        requires: vec![],
        description: t!("check.internal_retries.info.description"),
    }
}
check!(InternalRetriesCheck: internal_retries_info, decide = frequent_retries, policy = admitted, render = render, case<'s> = RetriedStatement<'s>, evidence = &[Evidence::Query(QueryMeasure::InternalRetries)]);

pub struct RetriedStatement<'a> {
    query: &'a QueryStat,
    calls: u64,
    retries: u64,
    reasons: StatementRetryCounts,
    node: String,
}

fn frequent_retries(snapshot: &Snapshot, access: culprit_core::EngineAccess) -> Vec<RetriedStatement<'_>> {
    let native = culprit_core::native_spec(access.resolved().expect("check access is admitted"));
    app_queries_in(snapshot, access)
        .filter_map(|query| {
            let (member, reasons) = native.query_retries(query)?;
            let retries: u64 = reasons.total.as_deref()?.parse().ok()?;
            if query.executions.fract() != 0.0 || !(MIN_CALLS as f64..(1u64 << 53) as f64).contains(&query.executions) {
                return None;
            }
            let calls = query.executions as u64;
            (retries >= MIN_RETRIES && retries >= calls.div_ceil(CALLS_PER_RETRY)).then_some(RetriedStatement {
                query,
                calls,
                retries,
                reasons,
                node: member.native.id,
            })
        })
        .collect()
}

fn render(snapshot: &Snapshot, case: RetriedStatement<'_>) -> Finding {
    let query = case.query;
    let mut found = finding("internal-retries", &query.id, Category::Queries, subject(SubjectKind::Query, &query.id));
    found.title = t!("check.internal_retries.title", query = capitalize(&query_handle(query)));
    let mut summary = vec![t!(
        "check.internal_retries.summary",
        retries = format::digits(case.retries.to_string()),
        calls = format::digits(case.calls.to_string()),
        node = case.node
    )];
    if let Some(count) = case.reasons.conflicts {
        summary.push(t!("check.internal_retries.reasons.conflict", count = format::digits(count)));
    }
    if let Some(count) = case.reasons.read_restarts {
        summary.push(t!("check.internal_retries.reasons.restart", count = format::digits(count)));
    }
    found.summary = summary.join(" ");
    found.severity = Severity::Low;
    found.confidence = Confidence::High;
    found.actionability = if crate::all_stopped(snapshot, &[query]) {
        culprit_core::Actionability::History
    } else {
        culprit_core::Actionability::Information
    };
    found.impact.score = base_score(found.severity);
    found.queries = query_refs(&[query]);
    if let Some(basis) = totals_basis(snapshot, query) {
        found.caveats.push(t!("check.temporary_work.totals_basis", basis = basis));
    }
    found.fix = Some(Fix { summary: t!("check.internal_retries.fix"), sql: None, cost: None });
    found.verify.push(t!("check.internal_retries.verify"));
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::{signals::DocdbStatementMetrics, telemetry::NativeQueryIdentity};

    #[test]
    fn frequent_recorded_retries_require_an_exact_local_query_and_sufficient_attempts_and_calls() {
        let mut query = crate::support::tests::sample();
        query.id = "-42".into();
        query.text = "UPDATE orders SET amount = amount + 1 WHERE id = 1".into();
        query.native_identity = Some(NativeQueryIdentity {
            query_id: query.id.clone(),
            qualifiers: [("database_oid", "16384"), ("node", "0123456789abcdef0123456789abcdef"), ("userid", "10")]
                .map(|(k, v)| (k.into(), v.into()))
                .into(),
        });
        for (calls, total, expected) in [
            (240., Some(culprit_model::Counter::new(1352)), true),
            (240., Some(culprit_model::Counter::new(0)), false),
            (21., Some(culprit_model::Counter::new(10)), false),
            (20., Some(culprit_model::Counter::new(10)), true),
            (9., Some(culprit_model::Counter::new(30)), false),
            (20., None, false),
        ] {
            query.executions = calls;
            query.costs = Some(culprit_core::QueryCosts {
                docdb: Some(DocdbStatementMetrics { retries: total, ..Default::default() }),
                ..Default::default()
            });
            let mut snapshot = crate::waits::snapshot_with(culprit_core::engine_ids::YUGABYTE);
            snapshot.workload.as_mut().unwrap().queries = vec![query.clone()];
            assert_eq!(
                !frequent_retries(&snapshot, crate::signals::test_access(&snapshot)).is_empty(),
                expected,
                "{calls} / {total:?}"
            );
            snapshot.workload.as_mut().unwrap().queries[0].native_identity = None;
            assert!(frequent_retries(&snapshot, crate::signals::test_access(&snapshot)).is_empty());
            snapshot.workload.as_mut().unwrap().queries = vec![query.clone()];
            snapshot.server.engine = culprit_core::engine_ids::POSTGRES;
            assert!(frequent_retries(&snapshot, crate::signals::test_access(&snapshot)).is_empty());
        }
    }
}
