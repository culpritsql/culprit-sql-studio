//! Admit native retry rows before their owner interprets the counters.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_model::finding::CheckInfo;
use culprit_model::t;
use culprit_yugabyte_knowledge::retry_check::InternalRetriesDiagnosis;

pub fn internal_retries_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    InternalRetriesDiagnosis::declaration().info(
        engines.roster().engines(),
        t!("check.internal_retries.info.title"),
        t!("check.internal_retries.info.description"),
    )
}

check!(InternalRetriesCheck: internal_retries_info, kit = run, evidence = &[Evidence::Query(QueryMeasure::InternalRetries)]);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    if context.source.engine().id() != culprit_portable_roster::engine_ids::YUGABYTE {
        return Ok(Vec::new());
    }
    context.evaluate(&crate::engines::yugabyte::retry_diagnosis(context.source, context.scan()))
}

#[cfg(test)]
mod tests {
    use super::{Finding, InternalRetriesDiagnosis, run};
    use culprit_model::identity::NativeQueryIdentity;
    use culprit_yugabyte_knowledge::statement_metrics::DocdbStatementMetrics;

    #[test]
    fn frequent_recorded_retries_require_an_exact_local_query_and_sufficient_attempts_and_calls() {
        let mut query = crate::analysis::support::tests::sample();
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
            query.costs = Some(crate::QueryCosts {
                docdb: Some(DocdbStatementMetrics { retries: total, ..Default::default() }),
                ..Default::default()
            });
            let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::YUGABYTE);
            snapshot.workload.as_mut().unwrap().queries = vec![query.clone()];
            let live = evaluate_retries(&snapshot);
            assert_eq!(!live.is_empty(), expected, "{calls} / {total:?}");
            let roster = culprit_portable_roster::builtin_roster();
            let source = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
            let retained = crate::analysis::portable::analyze_portable_snapshot(
                source,
                culprit_check_kit::Contributions::default(),
                &[],
            )
            .unwrap();
            let owner = InternalRetriesDiagnosis::declaration();
            let retained = retained.into_iter().filter(|finding| finding.check == owner.id).collect::<Vec<_>>();
            assert_eq!(serde_json::to_value(live).unwrap(), serde_json::to_value(retained).unwrap());
            snapshot.workload.as_mut().unwrap().queries[0].native_identity = None;
            assert!(evaluate_retries(&snapshot).is_empty());
            snapshot.workload.as_mut().unwrap().queries = vec![query.clone()];
            snapshot.server.engine = culprit_portable_roster::engine_ids::POSTGRES;
            let roster = culprit_portable_roster::builtin_roster();
            assert!(crate::ResolvedSnapshot::resolve(&snapshot, &roster).is_err());
        }
    }

    fn evaluate_retries(snapshot: &crate::SnapshotDraft) -> Vec<Finding> {
        let roster = culprit_portable_roster::builtin_roster();
        let source = crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
        let prepared = crate::analysis::portable::ScanInputs::new(source).unwrap();
        let slots = culprit_check_kit::Contributions::default();
        run(&crate::analysis::checks::context::CheckContext::new(source, &prepared.scan(&slots).unwrap()).unwrap())
            .unwrap()
    }
}
