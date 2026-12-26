//! A statistics row of a group belongs to the read of the statistics, live and in a saved capture.
use super::bind_mysql_frozen;
use culprit_core::facts::{EngineFact, MysqlFact};
use culprit_core::telemetry::{
    CollectionDescription, CollectionRequest, CollectionSelection, NativeDataset, SnapshotDataset, SourceObservation,
    StateSnapshotDescription, TelemetryRecord, group_point_fits_source, group_replication_context,
};
use culprit_model::{Counter, SourceContinuity, StateSourceCoverage};
use culprit_mysql_knowledge::{
    capture_dataset::MysqlCaptureDataset as MysqlDataset,
    frozen_capture::{FrozenCapture, InstanceCapture},
    group_replication::{
        MYSQL_GROUP_MEMBERS_SOURCE, MYSQL_GROUP_REPLICATION_SOURCE, MYSQL_GROUP_STATISTICS_SOURCE,
        MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint, MysqlGroupStatistics,
    },
};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, CollectionTarget, SourcePartition, replication_pressure::ReplicationSource,
};

fn point() -> MysqlGroupReplicationPoint {
    MysqlGroupReplicationPoint::Statistics(Box::new(MysqlGroupStatistics {
        group_id: "group-native".into(),
        member_id: "remote-member".into(),
        channel: "group_replication_applier".into(),
        observed_at: "2020-01-01T00:00:00.5Z".into(),
        view_id: Some("view-original".into()),
        certification_queue: Some(Counter::new(0)),
        checked: Some(Counter::new(u64::MAX)),
        conflicts: Some(Counter::new(9_007_199_254_740_993)),
        rows_validating: None,
        applier_queue: Some(Counter::new(3)),
        remote_applied: None,
        local_proposed: Some(Counter::new(17)),
        local_rollback: Some(Counter::new(1)),
    }))
}

fn source() -> CollectionDescription {
    let member = culprit_mysql_knowledge::instance::resource(
        culprit_mysql_knowledge::reads::Flavor::Mysql,
        "aaaaaaaa-0000-4000-8000-000000000001",
    )
    .unwrap();
    CollectionDescription {
        target: CollectionTarget::Shared(member.clone()),
        partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("original-process".into()) },
        source: MYSQL_GROUP_REPLICATION_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mysql(MysqlDataset::GroupReplication)),
                observed_from: "2020-01-01T00:00:00Z".into(),
                observed_until: "2020-01-01T00:00:01Z".into(),
                records: 1,
                sources: vec![
                    StateSourceCoverage::observed(MYSQL_GROUP_MEMBERS_SOURCE.into(), 0, true),
                    StateSourceCoverage::collected(MYSQL_GROUP_STATISTICS_SOURCE.into(), 1),
                ],
            },
            culprit_core::facts::EngineFact::Mysql(culprit_core::facts::MysqlFact::GroupReplicationScope {
                metadata: Box::new(MysqlGroupReplicationMetadata {
                    observed_at: "2020-01-01T00:00:00Z".into(),
                    group_id: Some("group-native".into()),
                    plugin_status: Some("ACTIVE".into()),
                    members_layout: true,
                    statistics_layout: true,
                }),
            }),
        ),
    }
}

fn row(point: MysqlGroupReplicationPoint) -> TelemetryRecord {
    TelemetryRecord::Operational(culprit_core::Observation::sample(
        point.source(),
        point.key().unwrap(),
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
            culprit_core::facts::MysqlFact::MysqlGroupReplication(Box::new(point)),
        )),
    ))
}

#[test]
fn live_and_replayed_group_statistics_cannot_borrow_a_member_position() {
    let bind = |header: &CollectionDescription| {
        let SourceObservation::Snapshot {
            snapshot,
            scope: Some(EngineFact::Mysql(MysqlFact::GroupReplicationScope { metadata })),
            ..
        } = &header.observation
        else {
            panic!()
        };
        let CollectionTarget::Shared(member) = &header.target else { panic!() };
        let request = CollectionRequest {
            subject: CollectionSubject::Shared { resource: member.clone() },
            selection: CollectionSelection::plain_snapshot(snapshot.dataset),
            budget: CollectionBudget::default(),
        };
        let owner = InstanceCapture {
            member: member.clone(),
            process_epoch: header.partition.native_epoch().unwrap().into(),
            observed_from: snapshot.observed_from.clone(),
            observed_until: snapshot.observed_until.clone(),
        };
        let capture = FrozenCapture::GroupReplication {
            owner,
            metadata: *metadata.clone(),
            points: vec![point()],
            coverage: snapshot.sources.clone(),
        };
        bind_mysql_frozen(capture, &request)
    };
    let mut header = source();
    let live = bind(&header).unwrap();
    assert_eq!(live.description, header);
    assert_eq!(live.records, [row(point())]);
    assert!(!header.replication_samples(&live.records[0]).is_empty());

    let SourceObservation::Snapshot { snapshot, .. } = &mut header.observation else { panic!() };
    snapshot.sources = vec![
        StateSourceCoverage::collected(MYSQL_GROUP_MEMBERS_SOURCE.into(), 1),
        StateSourceCoverage::observed(MYSQL_GROUP_STATISTICS_SOURCE.into(), 0, false),
    ];
    assert!(group_replication_context(&header).is_ok());
    assert!(bind(&header).is_err());
    assert!(!group_point_fits_source(&point(), &header));
    assert!(header.replication_samples(&live.records[0]).is_empty());
}
