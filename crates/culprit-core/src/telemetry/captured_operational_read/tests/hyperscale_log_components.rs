use super::{CapturedOperationalRead, CollectionDescription, SourceState, StateSourceCoverage, TelemetryRecord, bind};
use crate::telemetry::NativeDataset;
use crate::telemetry::{SnapshotDataset, SourceObservation, StateSnapshotDescription};
use crate::test_support::captured_labels;
use culprit_model::Counter;
use culprit_model::SourceContinuity;
use culprit_model::plan::digest;
use culprit_mssql::own_reports::MssqlReportKind;
use culprit_mssql::resources::hyperscale_log_components::{HYPERSCALE_LOG_COMPONENTS_SOURCE, HyperscaleLogComponent};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{CollectionTarget, SourcePartition};

pub(super) fn component_read() -> CapturedOperationalRead {
    let point: HyperscaleLogComponent = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/retained/hyperscale_log_component.json"
    )))
    .unwrap();
    let mut database = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::MSSQL,
        "app",
        "fixture.invalid",
        1433,
        None,
    );
    database.incarnation = Some(point.database_incarnation.clone());
    let source = CollectionDescription {
        target: database.into(),
        partition: SourcePartition::Target,
        source: HYPERSCALE_LOG_COMPONENTS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::HyperscaleLogComponents)),
            observed_from: "2026-11-18T12:00:00.000000001Z".into(),
            observed_until: "2026-11-18T12:00:00.000000009Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::observed(HYPERSCALE_LOG_COMPONENTS_SOURCE.into(), 1, false)],
        }),
    };
    let row = crate::Observation::sample(
        HYPERSCALE_LOG_COMPONENTS_SOURCE,
        point.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::HyperscaleLogComponent(Box::new(point)),
        )),
    );
    bind(source, vec![row], true)
}

#[test]
fn component_capture_retains_original_positions_namespace_and_native_unknowns() {
    let original = component_read();
    assert!(original.is_valid());
    assert_eq!(original.source_coverage(HYPERSCALE_LOG_COMPONENTS_SOURCE).unwrap().state, SourceState::Partial);
    assert!(original.read_complete);
    assert_eq!(original.context().unwrap().observed_until, "2026-11-18T12:00:00.000000009Z");
    let references = original.captured_references().unwrap();
    assert_eq!(references.len(), 1);
    assert_eq!(references[0].row_ordinal, 0);
    references[0]
        .validate_canonical_record(
            &original.description,
            &TelemetryRecord::Operational(original.observations[0].clone()),
        )
        .unwrap();
    let copy: CapturedOperationalRead = serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();
    assert_eq!(copy, original);
    let mut omitted = original.clone();
    omitted.observations.clear();
    omitted.origin.positions.clear();
    assert!(!omitted.is_valid());
    omitted.read_complete = false;
    assert!(omitted.is_valid());
    assert_eq!(omitted.source_coverage(HYPERSCALE_LOG_COMPONENTS_SOURCE).unwrap().records, 1);
    assert!(captured_labels(MssqlReportKind::MemoryClerks, &omitted).is_err());
}

#[test]
fn component_scope_role_clock_body_and_original_position_are_never_repaired() {
    for change in ["namespace", "epoch", "clock", "native-clock", "role", "body", "ordinal", "digest", "dataset"] {
        let mut changed = component_read();
        match change {
            "namespace" => {
                let CollectionTarget::Database(database) = &mut changed.description.target else { panic!() };
                database.incarnation = Some("foreign-native-database".into());
            }
            "epoch" => {
                changed.description.partition = SourcePartition::InstanceLocal { member: None, epoch: None };
            }
            "clock" => {
                let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
                    &mut changed.description.observation
                else {
                    panic!()
                };
                header.observed_until = "2026-11-18T12:00:00.000000010Z".into();
            }
            "native-clock" => {
                let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::HyperscaleLogComponent(point),
                )) = &mut changed.observations[0].body
                else {
                    panic!()
                };
                point.last_reported_time_without_offset = None;
            }
            "role" => {
                let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::HyperscaleLogComponent(point),
                )) = &mut changed.observations[0].body
                else {
                    panic!()
                };
                point.role = 255;
            }
            "body" => {
                let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::HyperscaleLogComponent(point),
                )) = &mut changed.observations[0].body
                else {
                    panic!()
                };
                point.catchup_distance_bytes = Counter::new(1);
            }
            "ordinal" => changed.origin.positions[0].row_ordinal = 1,
            "digest" => changed.origin.positions[0].payload_sha256 = digest(b"replacement").into(),
            "dataset" => {
                let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
                    &mut changed.description.observation
                else {
                    panic!()
                };
                header.dataset = SnapshotDataset::Settings;
            }
            _ => unreachable!(),
        }
        assert!(!changed.is_valid(), "{change}");
        assert!(changed.captured_references().is_err(), "{change}");
    }
}
