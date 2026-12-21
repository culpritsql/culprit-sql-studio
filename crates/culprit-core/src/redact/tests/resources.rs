use crate::SnapshotDraft;
use crate::redact::stamp_snapshot_for_test;
use crate::{ResourceSample, source_id, telemetry::*};
use culprit_model::{
    CaptureIdentity, CaptureRevision,
    plan::digest,
    resources::{DataIoAccounting, ResourceLimitBasis, ResourceMetricSample, ResourceStatistic, ResourceUnit},
};
use culprit_model::{MeasurementScope, coverage::SourceState};
use culprit_model::{RedactionStamps, RedactionToken, SensitiveKind};
use culprit_mssql::resources::readable_history::MssqlResourceReplicaRole;
use culprit_protocol::DiagnosticCaptureRef;
use culprit_protocol::captured_snapshot::CapturedSnapshotPosition;
use std::collections::BTreeMap;

fn measurement() -> ResourceMeasurement {
    ResourceMeasurement {
        data_io_accounting: DataIoAccounting::DataFiles,
        at: "2020-01-01T06:00:15Z".into(),
        replica_id: Some("private-native-resource-member".into()),
        replica_role: Some(NativeResourceReplicaRole::MssqlDbResourceStats(MssqlResourceReplicaRole::NamedReplica)),
        metrics: vec![ResourceMetricSample {
            key: "cpu".into(),
            unit: ResourceUnit::Percent,
            scope: MeasurementScope::Database,
            statistic: ResourceStatistic::Mean,
            period_ms: Some(15_000),
            limit_basis: ResourceLimitBasis::DatabaseLimit,
            value: Some(0.0),
        }],
    }
}
fn snapshot() -> SnapshotDraft {
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.resources = vec![ResourceSample::from_measurement(measurement())];
    snapshot
}

#[test]
fn sharing_masks_only_genuine_native_member_ids_and_preserves_role_dimensions_and_repeat_stability() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut original = snapshot();
    stamp_snapshot_for_test(&mut original);
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
    let detail = shared.resources[0].measurement.as_ref().unwrap();
    assert!(!serde_json::to_string(&shared).unwrap().contains("private-native-resource-member"));
    assert!(detail.replica_id.as_deref().unwrap().starts_with("redacted-"));
    assert_eq!(detail.replica_role, measurement().replica_role);
    assert_eq!(detail.metrics, measurement().metrics);
    assert!(shared.resources[0].has_consistent_measurement());
    let repeated = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap();
    assert_eq!(repeated.resources[0].measurement, shared.resources[0].measurement);
    let mut unknown = original;
    unknown.resources[0].measurement.as_mut().unwrap().replica_id = None;
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &unknown)).unwrap();
    assert_eq!(shared.resources[0].measurement.as_ref().unwrap().replica_id, None);
}

#[test]
fn malformed_or_mismatched_original_details_cannot_be_repaired_by_masking_or_disappear_as_measured_empty() {
    let roster = culprit_portable_roster::builtin_roster();
    for mutation in ["identity", "clock", "accounting", "chart"] {
        let mut original = snapshot();
        match mutation {
            "identity" => {
                original.resources[0].measurement.as_mut().unwrap().replica_id =
                    Some("private-native-resource-member".repeat(20))
            }
            "clock" => original.resources[0].measurement.as_mut().unwrap().at = "2020-01-01T06:00:30Z".into(),
            "accounting" => original.resources[0].data_io_accounting = DataIoAccounting::ComputeLocalSsd,
            "chart" => original.resources[0].cpu_pct = Some(99.0),
            _ => unreachable!(),
        }
        assert!(!original.resources[0].has_consistent_measurement());
        let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
        assert!(shared.resources.is_empty());
        assert!(
            shared
                .sources
                .iter()
                .any(|source| source.source == source_id::RESOURCES && source.state == SourceState::Unavailable)
        );
        assert!(!serde_json::to_string(&shared).unwrap().contains("private-native-resource-member"));
    }
}

fn all_resource_dimensions() -> ResourceMeasurement {
    use MeasurementScope::{Database, Server};
    use ResourceLimitBasis::{Absolute, DatabaseLimit, InstanceLimit, PoolLimit};
    use ResourceStatistic::{Maximum, Mean, Point};
    use ResourceUnit::{Cores, DatabaseTransactionUnits, Percent};
    let mut native = measurement();
    native.metrics = [
        ("cpu", Database, Percent, Mean, Some(15_000), DatabaseLimit, Some(0.0)),
        ("data-io", Database, Percent, Mean, Some(15_000), DatabaseLimit, Some(20.0)),
        ("log-write", Database, Percent, Mean, Some(15_000), DatabaseLimit, Some(90.0)),
        ("memory", Database, Percent, Mean, Some(15_000), DatabaseLimit, None),
        ("workers", Database, Percent, Maximum, Some(15_000), DatabaseLimit, Some(55.0)),
        ("sessions", Database, Percent, Maximum, Some(15_000), DatabaseLimit, Some(30.0)),
        ("xtp-storage", Database, Percent, Point, None, PoolLimit, Some(0.0)),
        ("cpu", Server, Percent, Mean, Some(60_000), InstanceLimit, Some(70.0)),
        ("memory", Server, Percent, Mean, None, InstanceLimit, Some(40.0)),
        ("dtu-limit", Database, DatabaseTransactionUnits, Point, None, Absolute, None),
        ("cpu-limit", Database, Cores, Point, None, Absolute, Some(10.0)),
    ]
    .into_iter()
    .map(|(key, scope, unit, statistic, period_ms, limit_basis, value)| ResourceMetricSample {
        key: key.into(),
        scope,
        unit,
        statistic,
        period_ms,
        limit_basis,
        value,
    })
    .collect();
    native
}

#[test]
fn sharing_masks_valid_private_metric_keys_and_keeps_all_canonical_dimensions_and_numeric_semantics() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut native = all_resource_dimensions();
    let mut private = native.metrics[6].clone();
    private.key = "private_metric_secret_canary".into();
    private.unit = ResourceUnit::Bytes;
    private.limit_basis = ResourceLimitBasis::Absolute;
    private.value = Some(123.5);
    native.metrics.push(private.clone());
    assert!(native.is_valid(), "the canary is a valid original key, not malformed evidence");
    let mut original = snapshot();
    original.resources = vec![ResourceSample::from_measurement(native.clone())];
    assert!(original.resources[0].has_consistent_measurement());
    stamp_snapshot_for_test(&mut original);
    let expected_key =
        original.redaction_stamps.as_ref().unwrap().lookup().mask(SensitiveKind::MetricName, &private.key);
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
    let point = &shared.resources[0];
    let measurement = point.measurement.as_ref().unwrap();
    assert_eq!(measurement.metrics.len(), 12);
    assert_eq!(&measurement.metrics[..11], &native.metrics[..11]);
    assert_eq!(measurement.replica_role, native.replica_role);
    assert_eq!(measurement.at, native.at);
    assert_eq!(measurement.data_io_accounting, native.data_io_accounting);
    assert_eq!(
        [point.cpu_pct, point.data_io_pct, point.log_write_pct, point.memory_pct, point.workers_pct],
        [Some(0.0), Some(20.0), Some(90.0), None, Some(55.0)]
    );
    private.key = expected_key.clone();
    assert!(expected_key.starts_with("redacted-"));
    assert_eq!(measurement.metrics[11], private);
    assert!(measurement.is_valid() && point.has_consistent_measurement());
    assert!(!serde_json::to_string(&shared).unwrap().contains("private_metric_secret_canary"));
    assert!(serde_json::to_string(&shared).unwrap().contains(&expected_key));
    assert_eq!(
        serde_json::to_value(
            crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap()
        )
        .unwrap(),
        serde_json::to_value(&shared).unwrap()
    );
    assert_eq!(original.resources[0].measurement.as_deref(), Some(&native), "sharing changes only the clone");
}

#[test]
fn private_metric_collisions_and_invalid_original_keys_leave_the_existing_explicit_unavailable_gap() {
    let roster = culprit_portable_roster::builtin_roster();
    for case in ["collision", "invalid-original"] {
        let mut native = all_resource_dimensions();
        let mut private = native.metrics[6].clone();
        private.key = "private_metric_secret_canary".into();
        let mut colliding_stamps = None;
        if case == "collision" {
            native.metrics.push(private.clone());
            private.key = "private_metric_secret_canary_two".into();
            native.metrics.push(private);
            assert!(native.is_valid(), "distinct valid original keys collide only after masking");
            let shared_token = RedactionToken::parse(&format!("redacted-{}", "d".repeat(64))).unwrap();
            colliding_stamps = Some(RedactionStamps::from_entries(BTreeMap::from([
                ((SensitiveKind::MetricName, "private_metric_secret_canary".into()), shared_token.clone()),
                ((SensitiveKind::MetricName, "private_metric_secret_canary_two".into()), shared_token),
            ])));
        } else {
            private.key = "private_metric_secret_canary".repeat(10);
            native.metrics.push(private);
            assert!(!native.is_valid(), "an oversized original must not become valid after shortening");
        }
        let mut original = snapshot();
        original.resources = vec![ResourceSample::from_measurement(native)];
        if let Some(stamps) = colliding_stamps {
            original.redaction_stamps = Some(stamps);
        } else {
            stamp_snapshot_for_test(&mut original);
        }
        assert_eq!(original.resources[0].has_consistent_measurement(), case == "collision");
        let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
        assert!(shared.resources.is_empty(), "{case}: do not overwrite or retain a repaired partial row");
        let gap = shared.sources.iter().find(|source| source.source == source_id::RESOURCES).unwrap();
        assert_eq!(gap.state, SourceState::Unavailable);
        assert_eq!(
            gap.reason.as_ref().and_then(culprit_model::LocalizedText::source).cloned(),
            Some(culprit_model::message!("collection.invalid_source"))
        );
        assert!(!serde_json::to_string(&shared).unwrap().contains("private_metric_secret_canary"));
        assert_eq!(
            serde_json::to_value(
                crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap()
            )
            .unwrap(),
            serde_json::to_value(&shared).unwrap()
        );
    }
}

#[test]
fn sharing_withdraws_the_native_managed_instance_original_and_its_receipt() {
    let roster = culprit_portable_roster::builtin_roster();
    let (source, mut records) = crate::test_support::captures::instance_resources();
    let owner = roster.require(&source.target.engine()).unwrap();
    let capture = CaptureIdentity {
        observation_id: "native-resource-sharing".into(),
        revision: Some(CaptureRevision {
            outbox_id: "resource-archive".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let record = ExportedRecord::new_in(&source, &capture, records.pop().unwrap(), owner).unwrap();
    let TelemetryRecord::ResourceSample(ResourceSampleRecord::ManagedInstance(sample)) = &record.record else {
        panic!()
    };
    let original = culprit_protocol::captured_snapshot::VerifiedSnapshotRead::captured(
        source.clone(),
        DiagnosticCaptureRef {
            capture,
            manifest_sha256: digest(b"resource-sharing-manifest"),
            source_scope_id: source.captured_range().unwrap().scope_id,
        },
        vec![CapturedSnapshotPosition::from_export(&record, 0).unwrap()],
        vec![sample.as_ref().clone()],
        true,
    )
    .unwrap()
    .into_read();
    let mut snapshot = snapshot();
    crate::facts::mssql::set_managed_instance_resources(
        &mut snapshot,
        Some(Box::new(RecordedManagedInstanceResourceRead::Captured { read: Box::new(original) })),
    )
    .unwrap();
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    assert!(matches!(
        crate::facts::mssql::managed_instance_resources(&shared),
        Some(RecordedManagedInstanceResourceRead::Unavailable { .. })
    ));
    let bytes = serde_json::to_string(&shared).unwrap();
    for private in ["private-mi-service-name", "native-resource-sharing", "9007199254740993"] {
        assert!(!bytes.contains(private), "{private}");
    }
}
