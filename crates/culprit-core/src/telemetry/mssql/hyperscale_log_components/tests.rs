use super::{CollectionDescription, HyperscaleLogComponentRead, SnapshotDataset};
use crate::telemetry::NativeDataset;
use crate::telemetry::{ExportedRecord, SourceObservation, StateSnapshotDescription, TelemetryRecord};
use culprit_model::Counter;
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
    changed_point.catchup_distance_bytes = Counter::new(1);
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
fn a_shared_scan_keeps_the_log_components() {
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
        manifest_sha256: digest(b"original manifest").into(),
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
    culprit_mssql::facts::scan::set_saved_section(
        &mut snapshot,
        culprit_mssql_portable::capture::LabelledSection::HyperscaleLogComponents,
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
    fn components(snapshot: &crate::SnapshotDraft) -> Option<&crate::telemetry::CapturedOperationalRead> {
        let section = culprit_mssql_portable::capture::LabelledSection::HyperscaleLogComponents;
        culprit_mssql::facts::scan::saved_section(snapshot, section)
    }
    assert!(components(&snapshot).is_some());
    assert_eq!(components(&crate::test_support::shared(&snapshot)), components(&snapshot));
}
