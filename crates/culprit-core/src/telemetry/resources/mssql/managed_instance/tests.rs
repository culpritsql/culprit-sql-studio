use super::{
    CapturedManagedInstanceResourceRead, CollectionDescription, MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE,
    SourceObservation, managed_instance_observation,
};
use crate::telemetry::{ExportedRecord, ResourceSampleRecord, TelemetryRecord};
use culprit_model::{
    CaptureIdentity, CaptureRevision, NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceContinuity,
    StateSourceCoverage,
};
use culprit_model::{MeasurementScope, coverage::SourceState};
use culprit_model::{
    plan::digest,
    resources::{ResourceLimitBasis, ResourceStatistic},
};
use culprit_mssql::resources::managed_instance::MssqlManagedInstanceResourceHistory;
use culprit_mssql::resources::managed_instance::MssqlManagedInstanceResourceSample;
use culprit_mssql_portable::reports::catalog::MssqlCatalogAvailability;
use culprit_mssql_portable::reports::managed_instance::MssqlManagedInstanceResourceLayout;
use culprit_protocol::captured_snapshot::CapturedSnapshotPosition;
use culprit_protocol::{
    CollectionStop, CollectionTarget, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext,
    SampleHistoryDescription,
};
use culprit_protocol::{SampleHistoryHeader, SourcePartition};

fn layout() -> MssqlManagedInstanceResourceLayout {
    let value = MssqlCatalogAvailability::Available;
    MssqlManagedInstanceResourceLayout {
        interval: value,
        cpu: value,
        virtual_core_count: value,
        reserved_storage_mb: value,
        storage_space_used_mb: value,
        io_request: value,
        io_bytes_read: value,
        io_bytes_written: value,
        resource_type: value,
        resource_name: value,
        sku: value,
        hardware_generation: value,
    }
}
fn measurement() -> MssqlManagedInstanceResourceSample {
    MssqlManagedInstanceResourceSample {
        started_at: "2020-01-01T06:00:00.000000000Z".into(),
        ended_at: "2020-01-01T06:00:15.000000000Z".into(),
        avg_cpu_percent: Some("12.34".into()),
        virtual_core_count: Some("8".into()),
        reserved_storage_mb: Some("9223372036854775807".into()),
        storage_space_used_mb: Some("9007199254740992.25".into()),
        io_request: Some("9007199254740993".into()),
        io_bytes_read: Some("9223372036854775807".into()),
        io_bytes_written: Some("0".into()),
        resource_type: Some("managed_instance".into()),
        resource_name: Some("private-mi".into()),
        sku: Some("General Purpose".into()),
        hardware_generation: None,
    }
}
fn source() -> CollectionDescription {
    let owner = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("reader-machine"),
        native: NativeIdentity::new("reader-instance"),
    };
    let target = CollectionTarget::Shared(owner.clone());
    CollectionDescription {
        target: target.clone(),
        source: MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE.into(),
        partition: SourcePartition::Target,
        continuity: SourceContinuity::Unverified,
        observation: managed_instance_observation(MssqlManagedInstanceResourceHistory {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T06:01:00Z".into(),
            native_engine_edition: 8,
            observed_at: "2020-01-01T06:10:00Z".into(),
            current_reader: Some(Box::new(NativeReadContext {
                target,
                partition: SourcePartition::InstanceLocal {
                    member: Some(owner),
                    epoch: Some("current-reader-process".into()),
                },
                observed_from: "2020-01-01T06:10:00Z".into(),
                observed_until: "2020-01-01T06:10:00Z".into(),
                database_writable: None,
            })),
            coverage: StateSourceCoverage::collected(MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE.into(), 1),
            native_rows: 1,
            layout: layout(),
        }),
    }
}
fn header(source: &mut CollectionDescription) -> &mut MssqlManagedInstanceResourceHistory {
    let SourceObservation::SampleHistory {
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlManagedInstanceResourcesScope(history))),
        ..
    } = &mut source.observation
    else {
        panic!()
    };
    history
}
#[test]
fn native_interval_totals_and_wide_storage_decimals_are_distinct_from_the_cpu_mean() {
    let row = measurement();
    assert!(row.is_valid());
    assert_eq!(row.io_request.as_deref(), Some("9007199254740993"));
    assert_eq!(row.storage_space_used_mb.as_deref(), Some("9007199254740992.25"));
    assert_eq!(row.cpu_metric().statistic, ResourceStatistic::Mean);
    let record = TelemetryRecord::from(row.clone());
    let mut wire = serde_json::to_value(&record).unwrap();
    assert_eq!(wire["data"]["kind"], "managed-instance");
    assert_eq!(wire["data"]["sample"]["io_bytes_written"], "0");
    assert!(wire["data"]["sample"].get("metrics").is_none());
    let roundtrip: TelemetryRecord = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(roundtrip, record);
    wire["data"]["sample"]["metrics"] = serde_json::json!([]);
    assert!(serde_json::from_value::<TelemetryRecord>(wire).is_err());
    for malformed in ["-1", "01", "1.0", "9223372036854775808"] {
        let mut changed = row.clone();
        changed.io_request = Some(malformed.into());
        assert!(!changed.is_valid(), "{malformed}");
    }
    for malformed in ["12", "12.3", "012.34", "NaN", "-0.01", "1000.00"] {
        let mut changed = row.clone();
        changed.avg_cpu_percent = Some(malformed.into());
        assert!(!changed.is_valid(), "{malformed}");
    }
}

#[test]
fn native_interval_claims_its_owner_after_structural_validation() {
    use culprit_model::roster::ValueAdmissionError;
    let mssql = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let postgres = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let mut row = measurement();
    assert_eq!(mssql.admit_value(&row), Ok(()));
    assert!(matches!(postgres.admit_value(&row), Err(ValueAdmissionError::Refused(_))));
    row.ended_at = row.started_at.clone();
    for roster in [mssql, postgres] {
        assert_eq!(roster.admit_value(&row), Err(ValueAdmissionError::InvalidValue));
    }
}
#[test]
fn optional_layout_and_native_null_do_not_supply_an_observed_zero_or_a_denominator() {
    let mut row = measurement();
    let mut native_layout = layout();
    row.avg_cpu_percent = None;
    row.virtual_core_count = None;
    row.io_bytes_written = None;
    native_layout.io_bytes_written = MssqlCatalogAvailability::Unsupported;
    assert!(row.is_valid());
    assert!(row.fits_layout(&native_layout));
    assert_eq!(row.cpu_metric().value, None);
    row.io_bytes_written = Some("0".into());
    assert!(!row.fits_layout(&native_layout));
    native_layout.io_bytes_written = MssqlCatalogAvailability::Available;
    assert!(row.fits_layout(&native_layout));
    row.avg_cpu_percent = Some("0.00".into());
    assert_eq!(row.cpu_metric().value, Some(0.0));
}
#[test]
fn historical_intervals_never_inherit_current_observer_member_role_or_process() {
    let source = source();
    assert!(source.partition_is_consistent());
    let SourceObservation::SampleHistory {
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlManagedInstanceResourcesScope(history))),
        ..
    } = &source.observation
    else {
        panic!()
    };
    let row = measurement();
    assert!(history.accepts(&row));
    assert_ne!(history.current_reader.as_ref().unwrap().observed_from, row.ended_at);
    let projection: crate::telemetry::ResourceMeasurement = row.analytical_measurement();
    assert!(projection.replica_id.is_none());
    assert!(projection.replica_role.is_none());
    assert_eq!(projection.metrics[0].scope, MeasurementScope::Server);
    assert_eq!(projection.metrics[0].limit_basis, ResourceLimitBasis::InstanceLimit);
    assert_eq!(crate::ResourceSample::from_measurement(projection.clone()).cpu_pct, None);
    let roster = culprit_portable_roster::builtin_roster();
    let capture = CaptureIdentity { observation_id: "mi-portable-refusal".into(), revision: None };
    assert!(
        ExportedRecord::new_in(
            &source,
            &capture,
            TelemetryRecord::from(projection),
            roster.require(&source.target.engine()).unwrap(),
        )
        .is_err()
    );
    let mut invalid_interval = row;
    invalid_interval.started_at = invalid_interval.ended_at.clone();
    assert!(!history.accepts(&invalid_interval));
}
#[test]
fn only_the_original_known_mi_reader_can_bind_the_selected_history_source() {
    let roster = culprit_portable_roster::builtin_roster();
    for mutation in ["engine", "target", "member", "epoch", "clock", "edition", "partition", "source"] {
        let mut changed = source();
        match mutation {
            "engine" => {
                let CollectionTarget::Shared(owner) = &mut changed.target else { panic!() };
                owner.engine = culprit_portable_roster::engine_ids::POSTGRES;
            }
            "target" => {
                let CollectionTarget::Shared(owner) = &mut changed.target else { panic!() };
                owner.native = NativeIdentity::new("other-instance");
            }
            "member" => {
                let SourcePartition::InstanceLocal { member, .. } =
                    &mut header(&mut changed).current_reader.as_mut().unwrap().partition
                else {
                    panic!()
                };
                member.as_mut().unwrap().native = NativeIdentity::new("other-member");
            }
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } =
                    &mut header(&mut changed).current_reader.as_mut().unwrap().partition
                else {
                    panic!()
                };
                *epoch = None;
            }
            "clock" => {
                header(&mut changed).current_reader.as_mut().unwrap().observed_until = "2020-01-01T06:09:58Z".into()
            }
            "edition" => header(&mut changed).native_engine_edition = 3,
            "partition" => changed.partition = header(&mut changed).current_reader.as_ref().unwrap().partition.clone(),
            "source" => changed.source = crate::source_id::RESOURCES.into(),
            _ => unreachable!(),
        };
        assert!(!changed.partition_is_consistent(), "{mutation}");
        let capture = CaptureIdentity { observation_id: "mi-original".into(), revision: None };
        assert!(
            ExportedRecord::new_in(
                &changed,
                &capture,
                TelemetryRecord::from(measurement()),
                crate::test_support::engine(&roster, &changed.target.engine())
            )
            .is_err(),
            "{mutation}"
        );
    }
}
#[test]
fn prefix_lookahead_and_delayed_empty_history_remain_explicitly_partial() {
    let mut source = source();
    let history = header(&mut source);
    history.coverage = StateSourceCoverage::observed(MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE.into(), 1, false);
    history.coverage.stopped = Some(CollectionStop::RowLimit);
    history.native_rows = 2;
    assert!(history.is_valid());
    assert!(history.accepts(&measurement()));
    history.native_rows = 1;
    assert!(!history.is_valid());
    history.coverage = StateSourceCoverage::observed(MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE.into(), 0, false);
    history.native_rows = 0;
    assert!(history.is_valid());
    assert_eq!(history.coverage.state, SourceState::Partial);
    assert!(!history.coverage.complete_scope);
    history.coverage = StateSourceCoverage::collected(MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE.into(), 0);
    assert!(!history.is_valid(), "no delayed source row proves quiet health");
}
#[test]
fn original_receipts_preserve_full_native_rows_and_withdraw_mutated_interval_facts() {
    let roster = culprit_portable_roster::builtin_roster();
    let source = source();
    let capture = CaptureIdentity {
        observation_id: "mi-original".into(),
        revision: Some(CaptureRevision {
            outbox_id: "mi-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let original = ExportedRecord::new_in(
        &source,
        &capture,
        TelemetryRecord::from(measurement()),
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
    let reference =
        DiagnosticEvidenceRef::from_export(&source, &digest(b"original-mi-manifest"), &original, 0).unwrap();
    reference.validate_canonical_record(&source, &original.record).unwrap();
    let mut changed = original.record.clone();
    let TelemetryRecord::ResourceSample(ResourceSampleRecord::ManagedInstance(row)) = &mut changed else { panic!() };
    row.io_bytes_written = Some("1".into());
    assert!(reference.validate_canonical_record(&source, &changed).is_err());
    let mut unrelated = source.clone();
    unrelated.observation = SourceObservation::retained_samples(SampleHistoryDescription {
        from: "2020-01-01T06:00:00Z".into(),
        until: "2020-01-01T06:01:00Z".into(),
        observed_at: "2020-01-01T06:10:00Z".into(),
        available_from: Some("2020-01-01T05:00:00Z".into()),
        available_until: Some("2020-01-01T06:01:00Z".into()),
        expected_samples: 1,
        nominal_period_ms: Some(15_000),
    });
    assert!(
        ExportedRecord::new_in(
            &unrelated,
            &capture,
            original.record,
            crate::test_support::engine(&roster, &unrelated.target.engine())
        )
        .is_err(),
        "the ordinary resource header cannot adopt MI interval facts"
    );
}

fn captured_read() -> CapturedManagedInstanceResourceRead {
    let roster = culprit_portable_roster::builtin_roster();
    let source = source();
    let capture = CaptureIdentity {
        observation_id: "mi-saved-original".into(),
        revision: Some(CaptureRevision {
            outbox_id: "mi-saved-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let row = ExportedRecord::new_in(
        &source,
        &capture,
        TelemetryRecord::from(measurement()),
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
    culprit_protocol::captured_snapshot::VerifiedSnapshotRead::captured(
        source.clone(),
        DiagnosticCaptureRef {
            capture,
            manifest_sha256: digest(b"mi saved manifest"),
            source_scope_id: source.captured_range().unwrap().scope_id,
        },
        vec![CapturedSnapshotPosition::from_export(&row, 0).unwrap()],
        vec![measurement()],
        true,
    )
    .unwrap()
    .into_read()
}
#[test]
fn saved_history_uses_exact_original_receipts_for_native_values_scope_counts_and_positions() {
    let original = captured_read();
    assert!(original.is_valid());
    assert_eq!(original.description.resource_sample_records(), Some(1));
    let encoded = serde_json::to_value(&original).unwrap();
    let restored: CapturedManagedInstanceResourceRead = serde_json::from_value(encoded).unwrap();
    assert!(restored.is_valid());
    assert_eq!(restored, original);
    for label in ["value", "scope", "count", "envelope-count", "ordinal", "digest"] {
        let mut changed = original.clone();
        match label {
            "value" => changed.observations[0].io_request = Some("1".into()),
            "scope" => changed.description.source = "resources".into(),
            "count" => {
                let SourceObservation::SampleHistory {
                    header: SampleHistoryHeader::BoundedSource { coverage, .. },
                    scope:
                        Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlManagedInstanceResourcesScope(
                            history,
                        ))),
                } = &mut changed.description.observation
                else {
                    panic!()
                };
                coverage.records = 2;
                history.coverage.records = 2;
                history.native_rows = 2;
            }
            "envelope-count" => {
                let SourceObservation::SampleHistory {
                    header: SampleHistoryHeader::BoundedSource { coverage, .. },
                    ..
                } = &mut changed.description.observation
                else {
                    panic!()
                };
                coverage.records = 2;
                assert_eq!(changed.description.resource_sample_records(), None);
            }
            "ordinal" => changed.origin.positions[0].row_ordinal = 1,
            "digest" => changed.origin.positions[0].payload_sha256 = digest(b"altered"),
            _ => unreachable!(),
        };
        assert!(!changed.is_valid(), "{label}");
    }
}
#[test]
fn partial_body_keeps_original_metadata_and_no_unauthenticated_native_values() {
    let mut read = captured_read();
    read.observations.clear();
    read.origin.positions.clear();
    read.read_complete = false;
    assert!(read.is_valid());
    let SourceObservation::SampleHistory {
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlManagedInstanceResourcesScope(history))),
        ..
    } = &read.description.observation
    else {
        panic!()
    };
    assert_eq!(history.coverage.records, 1);
    read.read_complete = true;
    assert!(!read.is_valid());
}

#[test]
fn managed_history_admission_and_publication_require_all_native_header_fields() {
    let original = source();
    super::super::assert_history_binding(&original, true);
    for field in ["from", "until", "observed_at", "coverage"] {
        let mut changed = original.clone();
        let SourceObservation::SampleHistory {
            header: SampleHistoryHeader::BoundedSource { from, until, observed_at, coverage },
            ..
        } = &mut changed.observation
        else {
            panic!()
        };
        match field {
            "from" => *from = "2020-01-01T05:59:00Z".into(),
            "until" => *until = "2020-01-01T06:02:00Z".into(),
            "observed_at" => *observed_at = "2020-01-01T06:11:00Z".into(),
            "coverage" => coverage.records += 1,
            _ => unreachable!(),
        }
        super::super::assert_history_binding(&changed, false);
        assert!(changed.resource_sample_records().is_none());
    }
}
