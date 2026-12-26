use crate::telemetry::{
    CollectionDescription, DiagnosticEpisode, DiagnosticOriginalCondition, DiagnosticOriginalEvidence,
    DiagnosticOriginalRow, DiagnosticSignal, ExportedRecord, ProviderIncident, SnapshotDataset, SourceObservation,
    StateSnapshotDescription, TelemetryRecord, observe_diagnostic_original,
};
use culprit_model::{CaptureIdentity, CaptureRevision, EngineId, plan::digest};
use culprit_model::{
    MeasurementScope,
    catalog::{NativeCatalogCounters, NativeCatalogDefinition},
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
};
use culprit_model::{NativeIdentity, SourceContinuity, StateSourceCoverage};
use culprit_protocol::{DiagnosticEvidenceRef, SourcePartition};
use std::collections::BTreeMap;

fn capture(
    engine: EngineId,
    schema: &str,
    name: &str,
    value: &str,
    step: &str,
    cycle: Option<&str>,
) -> (CollectionDescription, TelemetryRecord) {
    let (source, physical, object, identity) = match engine {
        ref owner if *owner == culprit_portable_roster::engine_ids::POSTGRES => (
            "postgres-sequences",
            "pg_sequences",
            "sequence",
            NativeIdentity::new("16442").qualified("database_oid", "16384"),
        ),
        ref owner if *owner == culprit_portable_roster::engine_ids::MYSQL => (
            "mysql-information_schema.tables",
            "information_schema.tables",
            "auto-increment",
            NativeIdentity::new(serde_json::to_string(&[name]).unwrap()).qualified("schema", schema),
        ),
        _ => unreachable!(),
    };
    let source = CollectionDescription {
        target: culprit_model::identity::DatabaseIdentity::server(engine.clone(), "app", "fixture.invalid", 5432, None)
            .into(),
        partition: SourcePartition::Target,
        source: source.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Sequences,
            observed_from: "2020-01-01T00:00:00Z".into(),
            observed_until: "2020-01-01T00:00:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected(physical.into(), 1)],
        }),
    };
    let mut properties: BTreeMap<String, String> = [
        ("name", name),
        ("step", step),
        ("current_value", value),
        ("max_value", "100"),
        ("min_value", "-100"),
        ("column_type", "bigint unsigned"),
    ]
    .map(|(k, v)| (k.into(), v.into()))
    .into();
    if let Some(cycle) = cycle {
        properties.insert("cycle".into(), cycle.into());
    }
    let counters = if engine == culprit_portable_roster::engine_ids::MYSQL {
        vec![NativeCounterSample::gauge(
            "next_value",
            value.parse().unwrap(),
            CounterUnit::Count,
            MeasurementScope::Database,
            physical,
            "next_value",
        )]
    } else {
        vec![]
    };
    let catalog = NativeCatalogDefinition {
        identity: identity.clone(),
        object_type: object.into(),
        properties,
        definition: None,
        predicate: None,
        digests: Default::default(),
    };
    let point = NativeCatalogCounters {
        catalog,
        counters: NativeCounterSet {
            identity,
            scope: MeasurementScope::Database,
            counters,
            properties: BTreeMap::from([("native_source".into(), physical.into())]),
            ratios: vec![],
            ratio_gaps: vec![],
        },
    };
    assert!(point.is_valid());
    let row = TelemetryRecord::Operational(crate::Observation::sample(
        physical,
        point.catalog.key().unwrap(),
        crate::ObservationBody::CatalogCounters(Box::new(point)),
    ));
    (source, row)
}

fn assert_capacity(source: &CollectionDescription, row: &TelemetryRecord, expected: Option<u16>) {
    let found = DiagnosticOriginalCondition::from_record(source, row);
    let Some(steps) = expected else {
        assert_eq!(found, None);
        return;
    };
    let Some(DiagnosticOriginalCondition::Provider { incident }) = found else { panic!("missing capacity incident") };
    let wire = serde_json::to_value(&incident).unwrap();
    let mut expected_wire = match source.target.engine() {
        ref owner if *owner == culprit_portable_roster::engine_ids::POSTGRES => {
            serde_json::json!({"kind": "sequence-boundary", "sequence": "public.invoice_id"})
        }
        ref owner if *owner == culprit_portable_roster::engine_ids::MYSQL => {
            serde_json::json!({"kind": "auto-increment-boundary", "column": "app.invoice.id"})
        }
        _ => unreachable!(),
    };
    if steps > 0 {
        expected_wire["remaining_steps"] = steps.into();
    }
    assert_eq!(wire, expected_wire);
    let reopened: ProviderIncident = serde_json::from_value(wire).unwrap();
    assert!(reopened.matches_point(source, row));
}

#[test]
fn postgres_capacity_uses_the_effective_bound_and_direction_of_a_noncycling_sequence() {
    for (value, step, cycle, expected) in [
        ("79", "1", Some("false"), None),
        ("80", "1", Some("false"), Some(20)),
        ("99", "1", Some("false"), Some(1)),
        ("100", "1", Some("false"), Some(0)),
        ("-97", "-2", Some("false"), Some(1)),
        ("-99", "-2", Some("f"), Some(0)),
        ("-100", "-1", Some("f"), Some(0)),
        ("100", "1", Some("true"), None),
        ("100", "1", None, None),
        ("99", "0", Some("false"), None),
    ] {
        let (source, row) =
            capture(culprit_portable_roster::engine_ids::POSTGRES, "app", "public.invoice_id", value, step, cycle);
        assert_capacity(&source, &row, expected);
    }
}

#[test]
fn allocator_incidents_require_few_remaining_native_steps_and_the_selected_schema() {
    for (schema, value, step, expected) in [
        ("app", u64::MAX, "1", Some(0)),
        ("app", u64::MAX - 1, "1", Some(1)),
        ("app", u64::MAX - 30_001, "3", Some(10_000)),
        ("app", u64::MAX - 30_003, "3", None),
        ("app", u64::MAX, "0", None),
        ("other", u64::MAX, "1", None),
    ] {
        let (source, row) = capture(
            culprit_portable_roster::engine_ids::MYSQL,
            schema,
            "app.invoice.id",
            &value.to_string(),
            step,
            None,
        );
        assert_capacity(&source, &row, expected);
    }
}

/// The incident that one row opens, and what the capture with this row says.
fn opened_by(source: &CollectionDescription, row: &TelemetryRecord) -> (DiagnosticEpisode, DiagnosticOriginalEvidence) {
    let roster = culprit_portable_roster::builtin_roster();
    let engine = crate::test_support::engine(&roster, &source.target.engine());
    let revision = CaptureRevision { outbox_id: "outbox".into(), owner_epoch: "1".into(), sequence: "1".into() };
    let capture = CaptureIdentity { observation_id: "sequences".into(), revision: Some(revision) };
    let row = ExportedRecord::new_in(source, &capture, row.clone(), engine).unwrap();
    let reference = DiagnosticEvidenceRef::from_export(source, &digest(b"sequences"), &row, 0).unwrap();
    let (input, rows) =
        (reference.capture_ref(), [DiagnosticOriginalRow { reference: &reference, record: &row.record }]);
    let update = observe_diagnostic_original(source, &input, &rows, None, &[], "2020-01-01T00:00:02Z").unwrap();
    let [revision] = update.revisions.as_slice() else { panic!("one incident") };
    (revision.episode.clone(), DiagnosticOriginalEvidence::new(source, &input, &rows).unwrap())
}

/// Each number that somebody takes makes the count smaller, so a row with another count belongs to the same incident.
#[test]
fn a_warning_says_what_its_first_row_said_and_holds_for_rows_with_other_counts() {
    let sequence =
        |name, value| capture(culprit_portable_roster::engine_ids::POSTGRES, "app", name, value, "1", Some("f"));
    let warning = |source: &CollectionDescription, row: &TelemetryRecord| {
        let Some(DiagnosticOriginalCondition::Provider { incident }) =
            DiagnosticOriginalCondition::from_record(source, row)
        else {
            panic!("missing early warning")
        };
        incident
    };
    let (source, row) = sequence("public.invoice_id", "98");
    let incident = warning(&source, &row);
    let (_, later) = sequence("public.invoice_id", "99");
    let (_, other) = sequence("public.order_id", "98");
    assert_eq!(
        warning(&source, &later).native().title().render(),
        "From the allocation high-water mark for public.invoice_id, only 1 step remains before the effective sequence limit."
    );
    assert!(incident.matches_point(&source, &later));
    assert!(!incident.matches_point(&source, &other));

    let (episode, evidence) = opened_by(&source, &row);
    assert!(evidence.starts_episode(&episode).unwrap());
    let DiagnosticSignal::OriginalObservation { native_key, .. } = &episode.signal else { panic!("an original") };
    let condition = DiagnosticOriginalCondition::Provider { incident: warning(&source, &later) };
    let mut forged = episode.clone();
    forged.signal = DiagnosticSignal::OriginalObservation { condition, native_key: native_key.clone() };
    assert!(!evidence.starts_episode(&forged).unwrap(), "its first row counted 2 steps, not 1");
}

#[test]
fn a_warning_about_a_column_counts_its_steps() {
    let (source, row) = capture(
        culprit_portable_roster::engine_ids::MYSQL,
        "app",
        "app.invoice.id",
        &(u64::MAX - 27).to_string(),
        "3",
        None,
    );
    let Some(DiagnosticOriginalCondition::Provider { incident }) =
        DiagnosticOriginalCondition::from_record(&source, &row)
    else {
        panic!("missing early warning")
    };
    assert_eq!(
        incident.native().title().render(),
        "At the captured increment, only 9 steps remain from the next AUTO_INCREMENT value for app.invoice.id to the column limit."
    );
}
