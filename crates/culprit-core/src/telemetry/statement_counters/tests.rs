use super::StatementCounterSnapshot;
use crate::telemetry::{CollectionDescription, SnapshotDataset, SourceObservation};
use crate::telemetry::{
    ExportedRecord, PagedSnapshotDescription, SnapshotCaptureHeader, SourceCompletion, StateSnapshotDescription,
    TelemetryRecord,
};
use culprit_model::runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit};
use culprit_model::{CaptureIdentity, NativeIdentity, SourceContinuity};
use culprit_model::{MeasurementScope, coverage::SourceState, identity::DatabaseIdentity, time::ResetMarker};
use culprit_model::{NativeQueryIdentity, SharedResourceIdentity, SharedResourceKind, StateSourceCoverage};
use culprit_protocol::{NativeReadContext, SourcePartition};
use culprit_protocol::{StatementCounter, StatementCounterSample};

fn sample(errors: Option<u64>, warnings: Option<u64>) -> StatementCounterSample {
    let mut totals = vec![StatementCounter {
        key: RuntimeMetricKey::Executions,
        unit: RuntimeMetricUnit::Count,
        total: MeasurementValue::count(17),
    }];
    for (key, value) in [(RuntimeMetricKey::Errors, errors), (RuntimeMetricKey::Warnings, warnings)] {
        if let Some(value) = value {
            totals.push(StatementCounter {
                key,
                unit: RuntimeMetricUnit::Count,
                total: MeasurementValue::count(value),
            });
        }
    }
    StatementCounterSample {
        member: None,
        identity: NativeQueryIdentity {
            query_id: "same-digest".into(),
            qualifiers: [("schema".into(), "private-schema-canary".into())].into(),
        },
        scope: MeasurementScope::Database,
        observed_at: culprit_model::UtcInstant::parse("2020-01-01T12:00:00.123456Z").unwrap(),
        reset: ResetMarker::Unknown,
        totals,
        distributions: vec![],
    }
}

fn snapshot(sample: StatementCounterSample) -> StatementCounterSnapshot {
    StatementCounterSnapshot {
        source: "native-counters".into(),
        context: Some(Box::new(NativeReadContext {
            target: DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::MYSQL,
                "private-schema-canary",
                "private-route-canary.invalid",
                3306,
                None,
            )
            .into(),
            partition: SourcePartition::Target,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            database_writable: None,
        })),
        coverage: StateSourceCoverage::observed("native-counters".into(), 1, false),
        observations: vec![crate::Observation::sample(
            "native-counters",
            sample.key().unwrap(),
            crate::ObservationBody::StatementCounters(Box::new(sample)),
        )],
    }
}

#[test]
fn source_declared_error_and_warning_totals_preserve_large_zero_and_missing_values() {
    let point = sample(Some(9_007_199_254_740_993), Some(0));
    assert!(point.is_valid());
    assert_eq!(
        point.outcomes(None::<()>).unwrap(),
        culprit_model::reports::statement_outcomes::StatementOutcomeCounts {
            errors: Some(culprit_model::Counter::new(9_007_199_254_740_993)),
            warnings: Some(culprit_model::Counter::new(0)),
            ..Default::default()
        }
    );
    assert!(point.outcomes(None::<()>).unwrap().is_recorded());
    let missing = sample(None, Some(u64::MAX));
    assert_eq!(missing.outcomes(None::<()>).unwrap().errors, None);
    assert_eq!(missing.outcomes(None::<()>).unwrap().warnings, Some(culprit_model::Counter::new(u64::MAX)));
    assert!(!sample(None, None).outcomes(None::<()>).unwrap().is_recorded());
}

#[test]
fn native_names_do_not_gain_error_meaning_and_invalid_units_or_real_counts_are_refused() {
    let mut opaque = sample(None, None);
    opaque.totals.push(StatementCounter {
        key: RuntimeMetricKey::Native("mysql.errors".into()),
        unit: RuntimeMetricUnit::Count,
        total: MeasurementValue::count(999),
    });
    assert!(!opaque.outcomes(None::<()>).unwrap().is_recorded());
    let mut wire = serde_json::to_value(sample(Some(1), None)).unwrap();
    wire["totals"][1]["total"]["value"] = serde_json::json!("18446744073709551616");
    assert!(serde_json::from_value::<StatementCounterSample>(wire).is_err());
    for (unit, value) in [
        (RuntimeMetricUnit::Bytes, MeasurementValue::count(1)),
        (RuntimeMetricUnit::Count, MeasurementValue::Real(1.0)),
    ] {
        let mut invalid = sample(Some(1), None);
        invalid.totals[1].unit = unit;
        invalid.totals[1].total = value;
        assert!(!invalid.is_valid() && invalid.outcomes(None::<()>).is_err());
    }
}

#[test]
fn schema_and_full_identity_remain_separate_while_counts_never_gain_a_reset_epoch() {
    let left = sample(Some(1), None);
    let mut right = left.clone();
    right.identity.qualifiers.insert("schema".into(), "another-schema".into());
    assert_ne!(left.key().unwrap(), right.key().unwrap());
    assert_eq!(left.reset, ResetMarker::Unknown);
    assert_eq!(left.outcomes(None::<()>).unwrap(), right.outcomes(None::<()>).unwrap());
}

#[test]
fn absent_native_context_cannot_certify_a_healthy_empty_source() {
    let mut input = snapshot(sample(Some(0), None));
    input.context = None;
    assert!(!input.is_valid());
    input.observations.clear();
    input.coverage.records = 0;
    assert!(input.is_valid());
    for state in [SourceState::Collected, SourceState::Empty] {
        input.coverage.state = state;
        input.coverage.complete_scope = true;
        assert!(!input.is_valid());
    }
}

#[test]
fn missing_read_rows_preserve_original_counts_and_each_source_clock_and_namespace_is_checked() {
    let mut input = snapshot(sample(Some(7), None));
    input.observations.clear();
    assert!(input.is_valid_read(false) && !input.is_valid());
    assert_eq!(input.coverage.records, 1);
    let mut input = snapshot(sample(Some(7), None));
    input.observations[0].source = "another-source".into();
    assert!(!input.is_valid());
    input.observations[0].source = input.source.clone().into();
    input.context.as_mut().unwrap().observed_until = "2020-01-01T12:00:00.1Z".into();
    assert!(!input.is_valid());
}

#[test]
fn typed_node_membership_survives_opaque_sharing_without_reparsing_private_native_labels() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut point = sample(Some(9_007_199_254_740_993), Some(0));
    let member = culprit_yugabyte_knowledge::statements::node_member("0123456789abcdef0123456789abcdef").unwrap();
    point.scope = MeasurementScope::Node;
    point.member = Some(member.clone());
    point.identity.qualifiers.insert("node".into(), member.native.id.clone());
    let mut input = snapshot(point);
    let context = input.context.as_mut().unwrap();
    context.target = DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::YUGABYTE,
        "private-database-canary",
        "private-route-canary.invalid",
        5433,
        None,
    )
    .into();
    context.partition =
        SourcePartition::InstanceLocal { member: Some(member), epoch: Some("private-process-canary".into()) };
    assert!(input.is_valid());
    let mut foreign: Box<crate::SnapshotDraft> =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mysql-demo.json")))
            .unwrap();
    foreign.set_statement_work(Some(Box::new(input.clone())));
    assert!(
        matches!(crate::ResolvedSnapshot::resolve(&foreign, &roster), Err(culprit_model::EngineRefusal::InvalidSource)),
        "the node belongs to a different engine"
    );

    let mut data: Box<crate::SnapshotDraft> =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/yugabyte-demo.json")))
            .unwrap();
    let target = input.context.as_ref().unwrap().target.database().unwrap();
    data.server.database.clone_from(&target.database);
    data.identity = Some(target.clone());
    data.set_statement_work(Some(Box::new(input)));
    crate::redact::stamp_snapshot_for_test(&mut data);
    let database_token = data
        .redaction_stamps
        .as_ref()
        .unwrap()
        .lookup()
        .mask(culprit_model::SensitiveKind::DatabaseName, "private-database-canary");
    assert!(culprit_model::RedactionToken::parse(&database_token).is_ok());
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &data)).unwrap();
    let retained = shared.statement_work().unwrap();
    assert!(retained.is_valid());
    let crate::ObservationBody::StatementCounters(point) = &retained.observations[0].body else { panic!() };
    assert_eq!(retained.context.as_ref().unwrap().target.database().unwrap().database, database_token);
    assert!(point.identity.qualifiers["schema"].starts_with("redacted-"));
    assert_eq!(point.outcomes(None::<()>).unwrap().errors, Some(culprit_model::Counter::new(9_007_199_254_740_993)));
    assert_eq!(point.reset, ResetMarker::Unknown);
    let json = serde_json::to_string(retained).unwrap();
    for private in [
        "private-database-canary",
        "private-schema-canary",
        "private-route-canary",
        "private-process-canary",
        "0123456789abcdef0123456789abcdef",
    ] {
        assert!(!json.contains(private));
    }
    assert_eq!(
        serde_json::to_value(&shared).unwrap(),
        serde_json::to_value(
            crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap()
        )
        .unwrap()
    );
}

#[test]
fn export_admission_requires_the_original_typed_member_and_native_point_bounds() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut point = sample(Some(1), Some(0));
    point.scope = MeasurementScope::Node;
    point.member = culprit_yugabyte_knowledge::statements::node_member("0123456789abcdef0123456789abcdef");
    let mut input = snapshot(point);
    let context = input.context.as_mut().unwrap();
    context.target =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::YUGABYTE, "app", "fixture.invalid", 5433, None)
            .into();
    context.partition = SourcePartition::InstanceLocal {
        member: culprit_yugabyte_knowledge::statements::node_member("0123456789abcdef0123456789abcdef"),
        epoch: Some("native-process".into()),
    };
    let source = CollectionDescription {
        target: context.target.clone(),
        source: input.source.clone(),
        partition: context.partition.clone(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::StatementCounters,
            observed_from: context.observed_from.clone(),
            observed_until: context.observed_until.clone(),
            records: 1,
            sources: vec![input.coverage.clone()],
        }),
    };
    let capture = CaptureIdentity { observation_id: "native-counter-capture".into(), revision: None };
    let original = TelemetryRecord::Operational(input.observations[0].clone());
    assert!(
        ExportedRecord::new_in(
            &source,
            &capture,
            original.clone(),
            crate::test_support::engine(&roster, &source.target.engine())
        )
        .is_ok()
    );
    let mut staged = source.clone();
    staged.observation = SourceObservation::paged(PagedSnapshotDescription {
        dataset: SnapshotDataset::StatementCounters,
        observed_from: context.observed_from.clone(),
        sources: vec![input.source.clone()],
    });
    assert!(
        ExportedRecord::new_in(
            &staged,
            &capture,
            original.clone(),
            crate::test_support::engine(&roster, &staged.target.engine())
        )
        .is_ok()
    );
    for change in ["member", "clock"] {
        let mut changed = original.clone();
        let TelemetryRecord::Operational(row) = &mut changed else { panic!() };
        let crate::ObservationBody::StatementCounters(point) = &mut row.body else { panic!() };
        if change == "member" {
            point.member = culprit_yugabyte_knowledge::statements::node_member("11111111111111111111111111111111");
        } else {
            point.observed_at = culprit_model::UtcInstant::parse("2020-01-01T11:59:59Z").unwrap();
        }
        assert!(point.is_valid());
        assert!(!SourceObservation::accepts_statement_counter(&source, point));
        assert!(!SourceObservation::accepts_statement_counter(&staged, point));
        assert!(
            ExportedRecord::new_in(
                &source,
                &capture,
                changed,
                crate::test_support::engine(&roster, &source.target.engine())
            )
            .is_err(),
            "{change}"
        );
    }
}

#[test]
fn a_streamed_point_requires_its_declared_dataset_and_native_lower_bound_before_final_enclosure() {
    let roster = culprit_portable_roster::builtin_roster();
    let input = snapshot(sample(Some(1), Some(0)));
    let context = input.context.as_ref().unwrap();
    let mut source = CollectionDescription {
        target: context.target.clone(),
        partition: context.partition.clone(),
        source: input.source.clone(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::paged(PagedSnapshotDescription {
            dataset: SnapshotDataset::StatementCounters,
            observed_from: context.observed_from.clone(),
            sources: vec![input.source.clone()],
        }),
    };
    let capture = CaptureIdentity { observation_id: "streamed-counter-capture".into(), revision: None };
    let mut row = input.observations[0].clone();
    assert!(
        ExportedRecord::new_in(
            &source,
            &capture,
            TelemetryRecord::Operational(row.clone()),
            crate::test_support::engine(&roster, &source.target.engine())
        )
        .is_ok()
    );
    let crate::ObservationBody::StatementCounters(point) = &mut row.body else { panic!() };
    point.observed_at = culprit_model::UtcInstant::parse("2020-01-01T12:00:02Z").unwrap();
    assert!(
        ExportedRecord::new_in(
            &source,
            &capture,
            TelemetryRecord::Operational(row.clone()),
            crate::test_support::engine(&roster, &source.target.engine())
        )
        .is_ok()
    );
    let completion = StateSnapshotDescription {
        dataset: SnapshotDataset::StatementCounters,
        observed_from: context.observed_from.clone(),
        observed_until: context.observed_until.clone(),
        records: 1,
        sources: vec![input.coverage.clone()],
    };
    let completed = source.completed(SourceCompletion::plain_snapshot(completion)).unwrap().unwrap();
    assert!(
        ExportedRecord::new_in(
            &completed,
            &capture,
            TelemetryRecord::Operational(row.clone()),
            crate::test_support::engine(&roster, &completed.target.engine())
        )
        .is_err()
    );
    let crate::ObservationBody::StatementCounters(point) = &mut row.body else { panic!() };
    point.observed_at = culprit_model::UtcInstant::parse("2020-01-01T11:59:59Z").unwrap();
    assert!(
        ExportedRecord::new_in(
            &source,
            &capture,
            TelemetryRecord::Operational(row.clone()),
            crate::test_support::engine(&roster, &source.target.engine())
        )
        .is_err()
    );
    let SourceObservation::PagedSnapshot { snapshot: header, header: None, scope: None } = &mut source.observation
    else {
        panic!()
    };
    header.dataset = SnapshotDataset::Operational;
    assert!(
        ExportedRecord::new_in(
            &source,
            &capture,
            TelemetryRecord::Operational(input.observations[0].clone()),
            crate::test_support::engine(&roster, &source.target.engine())
        )
        .is_err()
    );
}

#[test]
fn acquired_counter_rows_use_their_native_member_clock_and_preserve_actual_read_role_separately() {
    let roster = culprit_portable_roster::builtin_roster();
    let point = sample(Some(0), None);
    let mut input = snapshot(point);
    let context = input.context.as_mut().unwrap();
    context.partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::MYSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("native-owner"),
            native: NativeIdentity::new("instance"),
        }),
        epoch: Some("native-process".into()),
    };
    context.database_writable = Some(false);
    input.coverage = StateSourceCoverage::collected(input.source.clone(), 1);
    let source = CollectionDescription {
        target: context.target.clone(),
        partition: context.partition.clone(),
        source: input.source.clone(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::snapshot_acquisition(
            StateSnapshotDescription {
                dataset: SnapshotDataset::StatementCounters,
                observed_from: context.observed_from.clone(),
                observed_until: context.observed_until.clone(),
                records: 1,
                sources: vec![input.coverage.clone()],
            },
            context.clone(),
            None,
        ),
    };
    let restored = SourceObservation::statement_counter_snapshot(&source, input.observations.clone()).unwrap();
    assert!(restored.is_valid());
    assert_eq!(restored.context, input.context);

    // Partial retention can omit a point. It cannot turn a non-counter row into that omission.
    let omitted =
        SourceObservation::statement_counter_read::<crate::Observation>(&source, std::iter::empty(), false).unwrap();
    assert!(omitted.points().is_empty());
    assert_eq!(omitted.coverage().records, 1);
    assert!(
        SourceObservation::statement_counter_read::<crate::Observation>(&source, [None].into_iter(), false).is_err()
    );
    assert!(
        SourceObservation::statement_counter_read::<crate::Observation>(&source, std::iter::empty(), true).is_err()
    );
    assert_eq!(source.snapshot_read_context().unwrap().database_writable, None);
    let record = TelemetryRecord::Operational(input.observations[0].clone());
    let capture = CaptureIdentity { observation_id: "native-counter-acquisition".into(), revision: None };
    assert!(
        ExportedRecord::new_in(
            &source,
            &capture,
            record.clone(),
            crate::test_support::engine(&roster, &source.target.engine())
        )
        .is_ok()
    );
    let mut staged = source.clone();
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }),
        ..
    } = staged.observation
    else {
        panic!()
    };
    staged.observation = SourceObservation::paged_acquisition(
        PagedSnapshotDescription {
            dataset: snapshot.dataset,
            observed_from: snapshot.observed_from,
            sources: vec![input.source.clone()],
        },
        execution,
        None,
    );
    assert!(
        ExportedRecord::new_in(
            &staged,
            &capture,
            record.clone(),
            crate::test_support::engine(&roster, &staged.target.engine())
        )
        .is_ok()
    );
    let mut foreign = staged;
    foreign.partition = SourcePartition::Target;
    assert!(
        ExportedRecord::new_in(
            &foreign,
            &capture,
            record.clone(),
            crate::test_support::engine(&roster, &foreign.target.engine())
        )
        .is_err()
    );
    let mut late = source;
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }),
        ..
    } = &mut late.observation
    else {
        panic!()
    };
    snapshot.observed_until = "2020-01-01T12:00:00.1Z".into();
    execution.observed_until.clone_from(&snapshot.observed_until);
    assert!(
        ExportedRecord::new_in(&late, &capture, record, crate::test_support::engine(&roster, &late.target.engine()))
            .is_err()
    );
}
