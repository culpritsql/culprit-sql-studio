//! A node's status belongs to the read that found it switched on, live and in a saved capture.

use super::*;
use culprit_core::telemetry::{EngineIncident, ProviderIncident};
use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_mysql_knowledge::{
    diagnostic_incident::MysqlDiagnosticIncident,
    galera::{MARIADB_GALERA_FIELDS, MARIADB_GALERA_SOURCE, MariadbGaleraMetadata, MariadbGaleraPoint},
    reads::ReadRow,
};

fn point() -> MariadbGaleraPoint {
    MariadbGaleraPoint {
        observed_from: "2020-01-01T00:00:00Z".into(),
        observed_until: "2020-01-01T00:00:01Z".into(),
        available_variables: MARIADB_GALERA_FIELDS.map(str::to_owned).into(),
        node_name: Some("db-2".into()),
        ready: Some(true),
        connected: Some(true),
        component_status: Some("Primary".into()),
        local_state: Some("4".into()),
        local_state_comment: Some("Synced".into()),
        cluster_size: Some(Counter::new(3)),
        cluster_state_uuid: Some("aaaaaaaa-0000-4000-8000-000000000001".into()),
        local_state_uuid: Some("aaaaaaaa-0000-4000-8000-000000000001".into()),
        node_uuid: Some("bbbbbbbb-0000-4000-8000-000000000002".into()),
        receive_queue: Some(Counter::new(2)),
        send_queue: Some(Counter::new(3)),
        certification_failures: Some(Counter::new(9_007_199_254_740_993)),
        applier_aborts: Some(Counter::new(7)),
        replays: Some(Counter::new(11)),
        local_commits: Some(Counter::new(u64::MAX)),
        paused_fraction: Some("0.125000".into()),
        paused_nanoseconds: Some(Counter::new(123_456_789)),
        pauses_sent: Some(Counter::new(5)),
    }
}

fn source() -> CollectionDescription {
    let instance = SharedResourceIdentity {
        engine: MYSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("mariadb-server-uid"),
        native: NativeIdentity::new("iFL88RG7XPipmQ5HOnA9iLqJw6w="),
    };
    CollectionDescription {
        target: CollectionTarget::Shared(instance.clone()),
        partition: SourcePartition::InstanceLocal { member: Some(instance), epoch: Some("original-process".into()) },
        source: MARIADB_GALERA_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mysql(MysqlDataset::Galera)),
                observed_from: "2020-01-01T00:00:00Z".into(),
                observed_until: "2020-01-01T00:00:01Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(MARIADB_GALERA_SOURCE.into(), 1)],
            },
            EngineFact::Mysql(MysqlFact::GaleraScope {
                metadata: Box::new(MariadbGaleraMetadata {
                    observed_at: "2020-01-01T00:00:00Z".into(),
                    enabled: Some(true),
                }),
            }),
        ),
    }
}

fn row(point: MariadbGaleraPoint) -> TelemetryRecord {
    TelemetryRecord::Operational(Observation::sample(
        MARIADB_GALERA_SOURCE,
        point.key().unwrap(),
        ObservationBody::Engine(EngineFact::Mysql(MysqlFact::MariadbGalera(Box::new(point)))),
    ))
}
#[test]
fn raw_original_refuses_foreign_owner_epoch_clock_configuration_dataset_and_source() {
    for change in [
        "database",
        "member",
        "engine",
        "namespace",
        "epoch",
        "clock",
        "disabled",
        "unknown",
        "dataset",
        "generic",
        "source",
    ] {
        let mut source = source();
        match change {
            "database" => source.target = database(),
            "member" => {
                if let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition {
                    member.native.id = "other".into();
                }
            }
            "engine" => belongs_to_another_engine(&mut source),
            "namespace" => {
                let CollectionTarget::Shared(target) = &mut source.target else { panic!() };
                target.namespace.id = "mysql-server".into();
                let SourcePartition::InstanceLocal { member, .. } = &mut source.partition else { panic!() };
                *member = Some(target.clone());
            }
            "epoch" => {
                if let SourcePartition::InstanceLocal { epoch, .. } = &mut source.partition {
                    *epoch = None;
                }
            }
            "source" => source.source = "status".into(),
            _ => {
                let SourceObservation::Snapshot {
                    snapshot,
                    header: None,
                    scope: Some(EngineFact::Mysql(MysqlFact::GaleraScope { metadata })),
                } = &mut source.observation
                else {
                    panic!()
                };
                match change {
                    "clock" => snapshot.observed_until = snapshot.observed_from.clone(),
                    "disabled" => metadata.enabled = Some(false),
                    "unknown" => metadata.enabled = None,
                    "dataset" => snapshot.dataset = SnapshotDataset::Operational,
                    "generic" => source.observation = SourceObservation::plain_snapshot(snapshot.clone()),
                    _ => unreachable!(),
                }
            }
        }
        is_refused(&source, row(point()), change);
    }
}

#[test]
fn galera_requires_explicit_shared_instance_selection_and_stays_an_unverified_snapshot() {
    let mut request = request(&source());
    assert!(request.validate().is_ok());
    assert!(source().partition_is_consistent());
    request.subject = CollectionSubject::Database;
    assert!(request.validate().is_err());
}

#[test]
fn incident_verdict_requires_an_enabled_member_in_a_non_primary_component() {
    let mut p = point();
    let mut header = source();
    assert!(DiagnosticOriginalCondition::from_record(&header, &row(p.clone())).is_none());
    p.component_status = Some("non-Primary".into());
    assert_eq!(
        DiagnosticOriginalCondition::from_record(&header, &row(p.clone())),
        Some(DiagnosticOriginalCondition::Provider {
            incident: ProviderIncident::Engine(EngineIncident::Mysql(MysqlDiagnosticIncident::GaleraNonPrimary))
        })
    );
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(EngineFact::Mysql(MysqlFact::GaleraScope { metadata, .. })),
        ..
    } = &mut header.observation
    else {
        panic!()
    };
    metadata.enabled = Some(false);
    assert!(DiagnosticOriginalCondition::from_record(&header, &row(p)).is_none());
}
