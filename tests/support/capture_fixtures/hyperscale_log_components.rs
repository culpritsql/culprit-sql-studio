use super::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord};
use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    time::SourceContinuity,
};
use culprit_mssql::resources::hyperscale_log_components::{HYPERSCALE_LOG_COMPONENTS_SOURCE, HyperscaleLogComponent};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::SourcePartition;
/// Controlled native component reports; these fixtures are not native execution/cost qualification.
pub fn hyperscale_log_component_evidence_cases() -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    let point: HyperscaleLogComponent =
        serde_json::from_str(include_str!("../../../fixtures/retained/hyperscale_log_component.json")).unwrap();
    let mut storage = point.clone();
    storage.component_id = "00000002-2222-3333-4444-555555555555".into();
    storage.replica_id = None;
    storage.file_id = Some("1".into());
    storage.role = 1;
    storage.role_desc = None;
    storage.last_reported_time_without_offset = None;
    let mut unknown = point.clone();
    unknown.role = 255;
    unknown.current_max_log_rate_bps = Counter::new(0);
    unknown.catchup_distance_bytes = Counter::new(0);
    [
        (vec![point.clone(), storage], None),
        (vec![unknown], None),
        (vec![], Some(culprit_model::SourceState::Empty)),
        (vec![point], Some(culprit_model::SourceState::Partial)),
        (vec![], Some(culprit_model::SourceState::Unavailable)),
    ]
    .into_iter()
    .map(|(points, state)| {
        let mut database = culprit_model::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "app",
            "fixture.invalid",
            1433,
            None,
        );
        database.incarnation = Some("native-hs-logical-database".into());
        let records = points
            .into_iter()
            .map(|point| {
                TelemetryRecord::Operational(culprit_core::Observation::sample(
                    HYPERSCALE_LOG_COMPONENTS_SOURCE,
                    point.key().unwrap(),
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        crate::capture_fixtures::MssqlFact::HyperscaleLogComponent(Box::new(point)),
                    )),
                ))
            })
            .collect::<Vec<_>>();
        let coverage = match state {
            Some(culprit_model::SourceState::Unavailable) => StateSourceCoverage::unavailable(
                HYPERSCALE_LOG_COMPONENTS_SOURCE.into(),
                culprit_model::ErrorCode::PermissionDenied,
                None,
            ),
            Some(culprit_model::SourceState::Partial) => {
                StateSourceCoverage::observed(HYPERSCALE_LOG_COMPONENTS_SOURCE.into(), records.len() as u32, false)
            }
            _ => StateSourceCoverage::collected(HYPERSCALE_LOG_COMPONENTS_SOURCE.into(), records.len() as u32),
        };
        let source = CollectionDescription {
            target: database.into(),
            partition: SourcePartition::InstanceLocal {
                member: Some(SharedResourceIdentity {
                    engine: culprit_portable_roster::engine_ids::MSSQL,
                    kind: SharedResourceKind::Node,
                    namespace: NativeIdentity::new("native-hs-logical-database")
                        .qualified("kind", "azure-sql-logical-database"),
                    native: NativeIdentity::new("11111111-2222-3333-4444-555555555555")
                        .qualified("kind", "azure-sql-hyperscale-replica"),
                }),
                epoch: Some("same-read-native-process-epoch".into()),
            },
            source: HYPERSCALE_LOG_COMPONENTS_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::HyperscaleLogComponents)),
                observed_from: "2026-11-18T12:00:00.000000001Z".into(),
                observed_until: "2026-11-18T12:00:00.000000009Z".into(),
                records: records.len() as u32,
                sources: vec![coverage],
            }),
        };
        assert!(source.partition_is_consistent());
        (source, records)
    })
    .collect()
}
