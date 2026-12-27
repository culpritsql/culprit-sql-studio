use crate::analysis::checks::test_own_run;
use culprit_model::identity::NativeQueryIdentity;
use culprit_yugabyte_knowledge::{
    retry_check::DECLARATION as INTERNAL_RETRIES, statement_metrics::DocdbStatementMetrics,
};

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
            native: Some(crate::NativeQueryCosts::from(DocdbStatementMetrics { retries: total, ..Default::default() })),
            ..Default::default()
        });
        let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::YUGABYTE);
        snapshot.workload.as_mut().unwrap().queries = vec![query.clone()];
        let live = test_own_run(&INTERNAL_RETRIES, &snapshot);
        assert_eq!(!live.is_empty(), expected, "{calls} / {total:?}");
        let roster = culprit_portable_roster::builtin_roster();
        let source = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
        let retained = crate::analysis::portable::analyze_portable_snapshot(
            source,
            culprit_check_kit::Contributions::default(),
            &[],
        )
        .unwrap();
        let retained =
            retained.listed.into_iter().filter(|finding| finding.check == INTERNAL_RETRIES.id).collect::<Vec<_>>();
        assert_eq!(serde_json::to_value(live).unwrap(), serde_json::to_value(retained).unwrap());
        snapshot.workload.as_mut().unwrap().queries[0].native_identity = None;
        assert!(test_own_run(&INTERNAL_RETRIES, &snapshot).is_empty());
        snapshot.workload.as_mut().unwrap().queries = vec![query.clone()];
        snapshot.server.engine = culprit_portable_roster::engine_ids::POSTGRES;
        let roster = culprit_portable_roster::builtin_roster();
        assert!(crate::ResolvedSnapshot::resolve(&snapshot, &roster).is_err());
    }
}
