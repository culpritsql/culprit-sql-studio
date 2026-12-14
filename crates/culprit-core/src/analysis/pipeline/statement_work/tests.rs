use crate::SnapshotDraft as Snapshot;
use crate::telemetry::*;
use culprit_model::{DatabaseIdentity, ErrorCode, MeasurementScope};
use culprit_model::{coverage::SourceState, time::ResetMarker};
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::NativeQueryIdentity,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit},
};
use culprit_protocol::{
    CollectionTarget, NativeReadContext, SourcePartition, StatementCounter, StatementCounterSample,
};

fn snapshot() -> Box<Snapshot> {
    let mut snapshot: Box<Snapshot> =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mysql-demo.json")))
            .unwrap();
    let database = DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::MYSQL,
        &snapshot.server.database,
        "fixture.invalid",
        3306,
        None,
    );
    snapshot.bind_identity(database.clone());
    let sample = StatementCounterSample {
        member: None,
        identity: NativeQueryIdentity {
            query_id: "0123456789abcdef0123456789abcdef".into(),
            qualifiers: [("schema".into(), snapshot.server.database.clone())].into(),
        },
        scope: MeasurementScope::Database,
        observed_at: culprit_model::UtcInstant::parse("2020-01-01T12:00:00.123456Z").unwrap(),
        reset: ResetMarker::Unknown,
        totals: vec![
            StatementCounter {
                key: RuntimeMetricKey::Errors,
                unit: RuntimeMetricUnit::Count,
                total: MeasurementValue::count(9_007_199_254_740_993),
            },
            StatementCounter {
                key: RuntimeMetricKey::Warnings,
                unit: RuntimeMetricUnit::Count,
                total: MeasurementValue::count(0),
            },
        ],
        distributions: vec![],
    };
    let source = "native-counter-source";
    snapshot.set_statement_work(Some(Box::new(StatementCounterSnapshot {
        source: source.into(),
        context: Some(Box::new(NativeReadContext {
            target: database.into(),
            partition: SourcePartition::Target,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            database_writable: None,
        })),
        coverage: StateSourceCoverage::observed(source.into(), 1, false),
        observations: vec![crate::Observation::sample(
            source,
            sample.key().unwrap(),
            crate::ObservationBody::StatementCounters(Box::new(sample)),
        )],
    })));
    snapshot
}

#[test]
fn the_scan_report_reuses_the_exact_shared_counter_view_without_adding_an_error_diagnosis() {
    let snapshot = snapshot();
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
    let expected = crate::analysis::statement_work::explain_in(
        snapshot.statement_work().unwrap(),
        true,
        culprit_model::engine_access::EngineAccess::admitted(owner),
    )
    .unwrap();
    let baseline_findings = {
        let mut baseline = snapshot.clone();
        baseline.set_statement_work(None);
        crate::analysis::analyze_admitted(*baseline, &[], &roster, owner)
            .unwrap()
            .findings
            .into_iter()
            .map(|finding| finding.id.clone())
            .collect::<Vec<_>>()
    };
    let report = crate::analysis::analyze_admitted(*snapshot, &[], &roster, owner).unwrap();
    assert_eq!(
        serde_json::to_value(report.sections.statement_work().unwrap()).unwrap(),
        serde_json::to_value(expected).unwrap()
    );
    assert_eq!(
        report.sections.statement_work().unwrap().entries[0].outcomes.warnings,
        Some(culprit_model::Counter::new(0))
    );
    assert_eq!(report.findings.into_iter().map(|finding| finding.id.clone()).collect::<Vec<_>>(), baseline_findings);
}

#[test]
fn another_engine_database_or_endpoint_cannot_supply_this_scans_counter_report() {
    for change in ["engine", "database", "endpoint", "incarnation"] {
        let mut snapshot = snapshot();
        let database_name = snapshot.server.database.clone();
        let context = snapshot.statement_work_mut().unwrap().context.as_mut().unwrap();
        let CollectionTarget::Database(database) = &mut context.target else { panic!() };
        match change {
            "engine" => database.engine = culprit_portable_roster::engine_ids::POSTGRES,
            "database" => database.database = "another_database".into(),
            "endpoint" => {
                *database = DatabaseIdentity::server(
                    culprit_portable_roster::engine_ids::MYSQL,
                    &database_name,
                    "another.invalid",
                    3306,
                    None,
                )
            }
            _ => database.incarnation = Some("another-incarnation".into()),
        }
        let notes = snapshot.notes.len();
        assert!(explain_fixture(&mut snapshot).is_none(), "{change}");
        assert_eq!(snapshot.notes.len(), notes + 1);
    }
}

#[test]
fn unavailable_native_evidence_remains_unavailable_without_borrowing_metadata_or_zero_counts() {
    let mut snapshot = snapshot();
    snapshot.set_statement_work(Some(Box::new(StatementCounterSnapshot::unavailable(
        "native-counter-source",
        ErrorCode::PermissionDenied,
        None,
    ))));
    let report = explain_fixture(&mut snapshot).unwrap();
    assert_eq!(report.source_state, Some(SourceState::Unavailable));
    assert!(report.context.is_none() && report.entries.is_empty());
    snapshot.set_statement_work(None);
    assert!(explain_fixture(&mut snapshot).is_none());
}

fn explain_fixture(snapshot: &mut Snapshot) -> Option<Box<crate::StatementWorkReport>> {
    let access = crate::analysis::test_engine_access(snapshot);
    super::explain(snapshot, access)
}
