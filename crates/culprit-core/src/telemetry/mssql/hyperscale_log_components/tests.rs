use super::{CollectionDescription, HyperscaleLogComponentRead, SnapshotDataset};
use crate::telemetry::NativeDataset;
use crate::telemetry::{ExportedRecord, SourceObservation, StateSnapshotDescription, TelemetryRecord};
use culprit_model::identity::DatabaseIdentity;
use culprit_model::plan::digest;
use culprit_model::{CaptureIdentity, CaptureRevision, SourceContinuity, StateSourceCoverage};
use culprit_mssql::resources::hyperscale_log_components::{HYPERSCALE_LOG_COMPONENTS_SOURCE, HyperscaleLogComponent};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::captured_snapshot::CapturedSnapshotPosition;
use culprit_protocol::{CollectionTarget, DiagnosticCaptureRef, DiagnosticEvidenceRef, SourcePartition};
fn point() -> HyperscaleLogComponent {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/retained/hyperscale_log_component.json"
    )))
    .unwrap()
}
fn source() -> CollectionDescription {
    let mut database =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::MSSQL, "app", "fixture.invalid", 1433, None);
    database.incarnation = Some(point().database_incarnation);
    CollectionDescription {
        target: database.into(),
        partition: SourcePartition::Target,
        source: HYPERSCALE_LOG_COMPONENTS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::HyperscaleLogComponents)),
            observed_from: "2026-11-18T12:00:00Z".into(),
            observed_until: "2026-11-18T12:00:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::observed(HYPERSCALE_LOG_COMPONENTS_SOURCE.into(), 1, false)],
        }),
    }
}
fn row(point: HyperscaleLogComponent) -> crate::Observation {
    crate::Observation::sample(
        HYPERSCALE_LOG_COMPONENTS_SOURCE,
        point.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::HyperscaleLogComponent(Box::new(point)),
        )),
    )
}
#[test]
fn exact_signed_native_values_and_independent_offset_free_report_clock_survive_roundtrip() {
    let original = point();
    assert!(original.is_valid());
    let restored: HyperscaleLogComponent = serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();
    assert_eq!(restored, original);
    for value in ["-1", "01", "+1", "1.0", "9223372036854775808"] {
        let mut changed = point();
        changed.catchup_distance_bytes = value.into();
        assert!(!changed.is_valid());
    }
    let mut changed = point();
    changed.last_reported_time_without_offset = Some("2026-11-18T12:00:00.003Z".into());
    assert!(!changed.is_valid());
    changed.last_reported_time_without_offset = None;
    changed.replica_id = None;
    changed.file_id = Some("1".into());
    changed.role = 255;
    changed.role_desc = None;
    assert!(changed.is_valid());
}
#[test]
fn source_namespace_and_original_receipt_cannot_be_repaired_or_reassigned() {
    let roster = culprit_portable_roster::builtin_roster();
    let source = source();
    let original = TelemetryRecord::Operational(row(point()));
    let exported = ExportedRecord::new_in(
        &source,
        &CaptureIdentity {
            observation_id: "native-hs-components".into(),
            revision: Some(CaptureRevision {
                outbox_id: "owned-components-outbox".into(),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        },
        original,
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
    let reference = DiagnosticEvidenceRef::from_export(&source, &digest(b"original manifest"), &exported, 0).unwrap();
    reference.validate_canonical_record(&source, &exported.record).unwrap();
    let mut changed = exported.record.clone();
    let TelemetryRecord::Operational(row) = &mut changed else { panic!() };
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
        crate::facts::MssqlFact::HyperscaleLogComponent(changed_point),
    )) = &mut row.body
    else {
        panic!()
    };
    changed_point.catchup_distance_bytes = "1".into();
    assert!(reference.validate_canonical_record(&source, &changed).is_err());
    let mut foreign = source.clone();
    let CollectionTarget::Database(database) = &mut foreign.target else { panic!() };
    database.incarnation = Some("foreign".into());
    assert!(exported.record.validate_retained_native_row(&foreign).is_err());
}
#[test]
fn body_completion_native_partial_and_duplicate_component_identity_are_independent() {
    let source = source();
    let read = HyperscaleLogComponentRead::from_source(&source, vec![row(point())], true).unwrap();
    assert!(read.is_valid());
    let mut duplicate = read.clone();
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
        &mut duplicate.description.observation
    else {
        panic!()
    };
    header.records = 2;
    header.sources[0].records = 2;
    let mut second = point();
    second.component_id = second.component_id.to_ascii_uppercase();
    second.role = 1;
    second.last_reported_time_without_offset = None;
    duplicate.observations.push(row(second));
    assert!(!duplicate.is_valid());
    assert!(HyperscaleLogComponentRead::from_source(&source, vec![], false).unwrap().is_valid());
    assert!(HyperscaleLogComponentRead::from_source(&source, vec![], true).is_err());
}
#[test]
fn snapshot_sharing_withholds_private_component_topology_and_keeps_the_explicit_gap() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    let description = source();
    let observation = row(point());
    let identity = CaptureIdentity {
        observation_id: "original-hs-capture".into(),
        revision: Some(CaptureRevision {
            outbox_id: "original-hs-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let reference = DiagnosticCaptureRef {
        capture: identity.clone(),
        manifest_sha256: digest(b"original manifest"),
        source_scope_id: description.captured_range().unwrap().scope_id,
    };
    let exported = ExportedRecord::new_in(
        &description,
        &identity,
        TelemetryRecord::Operational(observation.clone()),
        crate::test_support::engine(&roster, &description.target.engine()),
    )
    .unwrap();
    let position = CapturedSnapshotPosition::from_export(&exported, 0).unwrap();
    crate::facts::mssql::set_hyperscale_log_components(
        &mut snapshot,
        Some(Box::new(
            crate::telemetry::VerifiedOperationalRead::captured(
                description,
                reference,
                vec![position],
                vec![observation],
                true,
            )
            .unwrap()
            .into_read(),
        )),
    )
    .unwrap();
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    let text = serde_json::to_string(&shared).unwrap();
    assert!(crate::facts::mssql::hyperscale_log_components(&shared).is_none());
    assert!(!text.contains("11111111-2222-3333-4444-555555555555"));
    assert!(shared.sources.iter().any(|source| source.source == HYPERSCALE_LOG_COMPONENTS_SOURCE
        && source.state == culprit_model::coverage::SourceState::Unavailable));
    let again = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap();
    assert_eq!(serde_json::to_value(shared).unwrap(), serde_json::to_value(again).unwrap());
}
