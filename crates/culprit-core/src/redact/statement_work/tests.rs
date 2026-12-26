use super::{StatementCounterSnapshot, redact};
use crate::redact::SourceLabels;
use culprit_model::{
    MeasurementScope, coverage::SourceState, error::ErrorDetail, identity::DatabaseIdentity, time::ResetMarker,
};
use culprit_model::{
    coverage::StateSourceCoverage,
    error_detail::CollectionStop,
    identity::NativeQueryIdentity,
    plan::{DefinitionPayload, digest},
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit},
    workload::StatementOrigin,
};
use culprit_protocol::{
    NativeReadContext, ShownStatements, SourcePartition, StatementCounter, StatementCounterBlock,
    StatementCounterSample, query_definitions::QueryDefinition,
};

fn read() -> Box<StatementCounterSnapshot> {
    let point = StatementCounterSample {
        member: None,
        identity: NativeQueryIdentity {
            query_id: "private-query-canary".into(),
            qualifiers: [("schema".into(), "private-qualifier-canary".into())].into(),
        },
        scope: MeasurementScope::Database,
        observed_at: culprit_model::UtcInstant::parse("2020-01-01T12:00:00.123456Z").unwrap(),
        reset: ResetMarker::Unknown,
        totals: vec![StatementCounter {
            key: RuntimeMetricKey::Errors,
            unit: RuntimeMetricUnit::Count,
            total: MeasurementValue::count(9_007_199_254_740_993),
        }],
        distributions: vec![],
    };
    let source = "private-source-canary";
    Box::new(StatementCounterSnapshot {
        source: source.into(),
        context: Some(Box::new(NativeReadContext {
            target: DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::MYSQL,
                "public-database",
                "private-counter-route.invalid",
                3306,
                None,
            )
            .into(),
            partition: SourcePartition::Target,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            database_writable: None,
        })),
        coverage: StateSourceCoverage::collected(source.into(), 1),
        observations: vec![crate::Observation::sample(
            source,
            point.key().unwrap(),
            crate::ObservationBody::StatementCounters(Box::new(point)),
        )],
    })
}

#[test]
fn malformed_native_carriers_cannot_become_valid_through_masking_or_canonical_key_replacement() {
    let roster = culprit_portable_roster::builtin_roster();
    for change in ["empty-query", "contradictory-key", "invalid-member", "count", "source"] {
        let mut original = read();
        assert!(original.is_valid());
        match change {
            "empty-query" => {
                let crate::ObservationBody::StatementCounters(point) = &mut original.observations[0].body else {
                    panic!()
                };
                point.identity.query_id.clear();
                original.observations[0].key = point.key().unwrap();
            }
            "contradictory-key" => original.observations[0].key = digest(b"different-original-key"),
            "invalid-member" => {
                let mut member =
                    culprit_yugabyte_knowledge::statements::node_member("0123456789abcdef0123456789abcdef").unwrap();
                member.namespace.id.clear();
                let context = original.context.as_mut().unwrap();
                context.target = DatabaseIdentity::server(
                    culprit_portable_roster::engine_ids::YUGABYTE,
                    "public-database",
                    "private-counter-route.invalid",
                    5433,
                    None,
                )
                .into();
                context.partition = SourcePartition::InstanceLocal {
                    member: Some(member.clone()),
                    epoch: Some("private-process-canary".into()),
                };
                let crate::ObservationBody::StatementCounters(point) = &mut original.observations[0].body else {
                    panic!()
                };
                point.scope = MeasurementScope::Node;
                point.member = Some(member);
            }
            "count" => original.coverage.records = 0,
            _ => original.source.clear(),
        }
        assert!(!original.is_valid_read(false), "{change}");
        let engine = original.context.as_ref().unwrap().target.engine();
        assert_eq!(
            redact(original.clone(), &mut SourceLabels::for_test(&engine)).unwrap_err().detail,
            Some(ErrorDetail::CollectionStopped(CollectionStop::InvalidPage)),
            "{change}"
        );

        let demo = if engine == culprit_portable_roster::engine_ids::YUGABYTE {
            include_str!("../../../../../fixtures/yugabyte-demo.json")
        } else {
            include_str!("../../../../../fixtures/mysql-demo.json")
        };
        let mut snapshot: Box<crate::SnapshotDraft> = serde_json::from_str(demo).unwrap();
        assert_eq!(snapshot.server.engine, engine);
        snapshot.set_statement_work(Some(original));
        let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
        let unavailable = shared.statement_work().expect("invalid evidence stays explicitly unavailable");
        assert!(unavailable.is_valid());
        assert_eq!(unavailable.coverage.state, SourceState::Unavailable);
        assert_eq!(unavailable.coverage.stopped, Some(CollectionStop::InvalidPage));
        assert!(unavailable.context.is_none() && unavailable.observations.is_empty());
        assert_eq!(unavailable.coverage.records, 0);
        assert!(!unavailable.coverage.complete_scope);
        let body = serde_json::to_string(&shared).unwrap();
        for private in [
            "private-query-canary",
            "private-qualifier-canary",
            "private-counter-route",
            "private-process-canary",
            "0123456789abcdef0123456789abcdef",
        ] {
            assert!(!body.contains(private), "{change}: {private}");
        }
    }
}

#[test]
fn a_genuine_partial_archive_roster_keeps_its_original_counts_and_exact_positive_values() {
    let mut original = read();
    original.coverage.records = 2;
    assert!(original.is_valid_read(false) && !original.is_valid());
    let shared = redact(original, &mut SourceLabels::for_test(&culprit_portable_roster::engine_ids::MYSQL)).unwrap();
    assert_eq!(shared.coverage.records, 2);
    assert_eq!(shared.source, "private-source-canary");
    assert_eq!(shared.coverage.source, shared.source);
    assert_eq!(shared.observations[0].source.as_str(), shared.source);
    assert_eq!(shared.observations.len(), 1);
    assert!(shared.is_valid_read(false) && !shared.is_valid());
    let crate::ObservationBody::StatementCounters(point) = &shared.observations[0].body else { panic!() };
    assert_eq!(point.outcomes(None::<()>).unwrap().errors, Some(culprit_model::Counter::new(9_007_199_254_740_993)));
    assert_eq!(point.reset, ResetMarker::Unknown);
}

#[test]
fn every_statement_of_a_shared_record_is_shared_and_none_can_be_left_out_of_the_check() {
    let share = |second: &str| {
        let mut original = read();
        let row = &mut original.observations[0];
        let crate::ObservationBody::StatementCounters(first) = &row.body else { panic!() };
        let mut other = (**first).clone();
        other.identity.query_id = second.into();
        let samples = vec![(**first).clone(), other];
        let block = StatementCounterBlock { samples, earlier: None };
        row.body = crate::ObservationBody::StatementCounterBlock(Box::new(block));
        redact(original, &mut SourceLabels::for_test(&culprit_portable_roster::engine_ids::MYSQL))
    };
    let shared = share("another-query").unwrap();
    assert!(shared.is_valid());
    assert_eq!(shared.coverage.records, 1, "one record, two statements");
    let read = shared.read(true).unwrap();
    let ids: Vec<_> = read.points().iter().map(|point| point.sample().identity.query_id.as_str()).collect();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1]);
    assert_eq!((read.record(0), read.record(1), read.record(2)), (Some(0), Some(0), None));
    assert!(share("").is_err(), "a statement without an ID");
    assert!(share("private-query-canary").is_err(), "the same statement twice");
}

#[test]
fn the_sql_of_shared_counters_stays_with_its_statement_and_shows_no_value() {
    let engine = culprit_portable_roster::engine_ids::MYSQL;
    let mut original = read();
    let crate::ObservationBody::StatementCounters(point) = &original.observations[0].body else { panic!() };
    let definition = QueryDefinition {
        id: digest(b"definition"),
        origin: StatementOrigin::Application,
        monitoring_template_id: None,
        identity: point.identity.clone(),
        variant_family: None,
        context: Default::default(),
        context_available: false,
        source_text_bytes: None,
        sql: DefinitionPayload::from_redacted_text("SELECT 1 FROM orders WHERE customer = 'Berta'".into()),
    };
    let shown = ShownStatements { scope: MeasurementScope::Database, definitions: vec![definition] };
    let row = crate::ObservationBody::ShownStatements(Box::new(shown));
    original.observations.push(crate::Observation::sample(original.source.clone(), ShownStatements::KEY, row));
    original.coverage.records = 2;
    assert!(original.is_valid());

    let shared = redact(original, &mut SourceLabels::for_test(&engine)).unwrap();
    assert!(shared.is_valid());
    let read = shared.read(true).unwrap();
    let (record, shown) = read.shown().unwrap();
    assert_eq!((record, &shown.definitions[0].identity), (1, &read.points()[0].sample().identity));
    let sql = shown.definitions[0].sql.whole_text().unwrap();
    assert!(sql.starts_with("SELECT") && sql.contains("orders") && !sql.contains("Berta"), "{sql}");
}
