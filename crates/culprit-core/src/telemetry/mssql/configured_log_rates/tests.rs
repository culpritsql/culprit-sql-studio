use super::super::{CollectionDescription, SnapshotDataset};
use crate::telemetry::{ExportedRecord, SourceObservation, StateSnapshotDescription, TelemetryRecord};
use culprit_model::identity::DatabaseIdentity;
use culprit_model::plan::digest;
use culprit_model::{CaptureIdentity, CaptureRevision, SourceContinuity, StateSourceCoverage};
use culprit_mssql::resources::log_rates::{
    CONFIGURED_LOG_RATES_SOURCE, ConfiguredLogRateLimits, ConfiguredLogRateRead,
};
use culprit_protocol::{CollectionTarget, DiagnosticEvidenceRef, SourcePartition, canonical_time};

fn point() -> ConfiguredLogRateLimits {
    ConfiguredLogRateLimits {
        observed_at: Some(canonical_time("2020-01-01T12:00:00Z").unwrap()),
        database_id: "7".into(),
        database_incarnation: "original-logical-guid".into(),
        workload_group_id: Some("12".into()),
        workload_group_bytes_per_second: Some("9007199254740993".into()),
        resource_pool_bytes_per_second: Some("0".into()),
        instance_bytes_per_second: None,
    }
}

fn source() -> CollectionDescription {
    let mut target =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::MSSQL, "app", "fixture.invalid", 1433, None);
    target.incarnation = Some("original-logical-guid".into());
    CollectionDescription {
        target: target.into(),
        partition: SourcePartition::Target,
        source: "operational-state".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::observed(CONFIGURED_LOG_RATES_SOURCE.into(), 1, false)],
        }),
    }
}

fn observation(point: ConfiguredLogRateLimits) -> crate::Observation {
    crate::Observation::engine_sample(
        CONFIGURED_LOG_RATES_SOURCE,
        point.key().unwrap(),
        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::ConfiguredLogRateLimits(Box::new(point))),
    )
}

#[test]
fn one_original_point_requires_its_exact_native_key_and_an_honest_body_count() {
    let source = source();
    let mut row = observation(point());
    assert!(ConfiguredLogRateRead::from_rows(&source, [&row], true).is_ok());
    assert!(ConfiguredLogRateRead::from_rows(&source, [&row, &row], false).is_err());
    assert!(ConfiguredLogRateRead::from_rows(&source, std::iter::empty::<&crate::Observation>(), true).is_err());
    row.key = "substituted-point".into();
    assert!(ConfiguredLogRateRead::from_rows(&source, [&row], false).is_err());
}

#[test]
fn configured_rate_admission_counts_only_the_singleton_source_inside_a_shared_capture() {
    let capture = CaptureIdentity { observation_id: "limits".into(), revision: None };
    let row = observation(point());
    let record = TelemetryRecord::Operational(row.clone());
    for sibling in [true, false] {
        let mut source = source();
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
        snapshot.records = 2;
        if sibling {
            snapshot.sources.push(StateSourceCoverage::collected("other-native-source".into(), 1));
        } else {
            snapshot.sources[0].records = 2;
        }
        assert!(snapshot.is_valid());
        assert_eq!(ConfiguredLogRateRead::from_rows(&source, [&row], false).is_ok(), sibling);
        assert_eq!(record.validate_retained_native_row(&source).is_ok(), sibling);
        assert_eq!(ExportedRecord::new(&source, &capture, record.clone()).is_ok(), sibling);
    }
}

#[test]
fn exact_native_rates_keep_zero_null_and_distinct_scopes_without_approximation() {
    let original = point();
    assert!(original.is_valid());
    let restored: ConfiguredLogRateLimits = serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();
    assert_eq!(restored, original);
    for invalid in ["-1", "01", "+1", "1.0", "9223372036854775808"] {
        let mut changed = original.clone();
        changed.workload_group_bytes_per_second = Some(invalid.into());
        assert!(!changed.is_valid());
    }
}

#[test]
fn canonical_receipts_reject_foreign_incarnations_clocks_and_changed_native_limits() {
    let roster = culprit_portable_roster::builtin_roster();
    let source = source();
    let original = TelemetryRecord::Operational(observation(point()));
    let capture = CaptureIdentity {
        observation_id: "configured-limits-original".into(),
        revision: Some(CaptureRevision {
            outbox_id: "configured-owner".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let exported = ExportedRecord::new_in(
        &source,
        &capture,
        original,
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
    let reference = DiagnosticEvidenceRef::from_export(&source, &digest(b"original manifest"), &exported, 0).unwrap();
    reference.validate_canonical_record(&source, &exported.record).unwrap();
    let mut changed = exported.record.clone();
    let TelemetryRecord::Operational(row) = &mut changed else { panic!() };
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
        crate::facts::MssqlFact::ConfiguredLogRateLimits(changed_point),
    )) = &mut row.body
    else {
        panic!()
    };
    changed_point.resource_pool_bytes_per_second = Some("1".into());
    assert!(reference.validate_canonical_record(&source, &changed).is_err());
    for (incarnation, at) in
        [("recreated-native-database", "2020-01-01T12:00:00Z"), ("original-logical-guid", "2020-01-01T12:00:02Z")]
    {
        let mut point = point();
        point.database_incarnation = incarnation.into();
        point.observed_at = Some(canonical_time(at).unwrap());
        assert!(ConfiguredLogRateRead::from_rows(&source, [&observation(point)], true).is_err());
    }
}

#[test]
fn same_logical_incarnation_cannot_bind_a_configuration_point_to_a_foreign_owner() {
    let source = source();
    let captured = ConfiguredLogRateRead::from_rows(&source, [&observation(point())], true).unwrap();
    let mut foreign = captured.context.clone();
    let CollectionTarget::Database(database) = &mut foreign.target else { panic!("database context") };
    database.engine = culprit_portable_roster::engine_ids::POSTGRES;
    assert!(foreign.is_valid());
    assert!(!point().matches_context(&foreign));
    assert!(ConfiguredLogRateRead::from_original(foreign, captured.source.clone(), Some(point()), true).is_err());
    let mut wrong_clock = captured;
    wrong_clock.observation.as_mut().unwrap().observed_at = Some("2020-01-01T12:00:02Z".into());
    let roster = culprit_portable_roster::builtin_roster();
    assert!(roster.admit_value(&wrong_clock).is_err());
}

#[test]
fn missing_archived_body_keeps_original_count_and_cannot_be_a_complete_empty_read() {
    let source = source();
    let read = ConfiguredLogRateRead::from_rows(&source, std::iter::empty::<&crate::Observation>(), false).unwrap();
    assert!(read.is_valid_read(false));
    assert!(!read.is_valid_read(true));
    assert_eq!(read.source.records, 1);
    assert!(read.observation.is_none());
    let mut changed = read;
    changed.source = StateSourceCoverage::unavailable(
        CONFIGURED_LOG_RATES_SOURCE.into(),
        culprit_model::error::ErrorCode::PermissionDenied,
        None,
    );
    changed.observation = Some(Box::new(point()));
    assert!(!changed.is_valid_read(false));
}
