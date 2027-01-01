//! A statistics row of a group belongs to the read of the statistics, live and in a saved capture.

use super::*;
use culprit_core::telemetry::ReplicationGauge;
use culprit_model::SharedResourceKind;
use culprit_mysql_knowledge::{
    frozen_capture::{FrozenCapture, InstanceCapture},
    group_replication::{
        MYSQL_GROUP_MEMBERS_SOURCE, MYSQL_GROUP_REPLICATION_SOURCE, MYSQL_GROUP_STATISTICS_SOURCE, MysqlGroupMember,
        MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint, MysqlGroupStatistics,
    },
    reads::ReadRow,
    replication_trends::MysqlReplicationGauge,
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
            EngineFact::Mysql(MysqlFact::GroupReplicationScope {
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
    TelemetryRecord::Operational(Observation::sample(
        point.source(),
        point.key().unwrap(),
        ObservationBody::Engine(EngineFact::Mysql(MysqlFact::MysqlGroupReplication(Box::new(point)))),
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
        bind_mysql_frozen(capture, &request(header))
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
    assert!(bind(&header).is_err());
    let (scope, context) = recorded(&header).unwrap();
    assert!(!scope.accepts_group_point(&context, &point()));
    assert!(header.replication_samples(&live.records[0]).is_empty());
}

#[test]
fn a_stored_group_row_is_the_row_that_was_read() {
    let roster = culprit_portable_roster::builtin_roster();
    let source = source();
    assert_eq!(exported(&source, row(point()), &roster).unwrap().record, row(point()));
    assert_eq!(source.snapshot_read_context().unwrap().database_writable, None);
    assert!(source.target.database().is_none());
}

#[test]
fn recorded_group_gauges_require_the_original_source_key_and_clock() {
    let source = source();
    let record = row(point());
    let samples = source.replication_samples(&record);
    assert_eq!(
        samples.iter().map(|sample| (sample.gauge, sample.value)).collect::<Vec<_>>(),
        [
            (ReplicationGauge::Mysql(MysqlReplicationGauge::CertificationQueue), 0),
            (ReplicationGauge::Mysql(MysqlReplicationGauge::ApplierQueue), 3)
        ]
    );

    let mut wrong_key = record.clone();
    let TelemetryRecord::Operational(point) = &mut wrong_key else { panic!() };
    point.key = "another-member".into();
    assert!(source.replication_samples(&wrong_key).is_empty());

    let mut wrong_source = record.clone();
    let TelemetryRecord::Operational(point) = &mut wrong_source else { panic!() };
    point.source = MYSQL_GROUP_MEMBERS_SOURCE.into();
    assert!(source.replication_samples(&wrong_source).is_empty());

    let mut wrong_clock = source;
    let SourceObservation::Snapshot { snapshot, .. } = &mut wrong_clock.observation else { panic!() };
    snapshot.observed_until = "2020-01-01T00:00:00.1Z".into();
    assert!(wrong_clock.replication_samples(&record).is_empty());
}

#[test]
fn raw_export_refuses_foreign_group_scope_member_epoch_clock_layout_and_native_family() {
    for change in
        ["target", "member", "epoch", "engine", "group", "clock", "plugin", "layout", "dataset", "generic", "source"]
    {
        let mut source = source();
        match change {
            "target" => source.target = database(),
            "member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else {
                    panic!()
                };
                member.native.id = "other-member".into();
            }
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut source.partition else { panic!() };
                *epoch = None;
            }
            "engine" => belongs_to_another_engine(&mut source),
            "source" => source.source = "replication-channels".into(),
            _ => {
                let SourceObservation::Snapshot {
                    snapshot,
                    header: None,
                    scope: Some(EngineFact::Mysql(MysqlFact::GroupReplicationScope { metadata })),
                } = &mut source.observation
                else {
                    panic!()
                };
                match change {
                    "group" => metadata.group_id = Some("foreign-group".into()),
                    "clock" => snapshot.observed_until = snapshot.observed_from.clone(),
                    "plugin" => metadata.plugin_status = None,
                    "layout" => metadata.statistics_layout = false,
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
fn known_shared_instance_selection_is_required_without_database_scope_from_names() {
    let request = request(&source());
    assert!(request.validate().is_ok());
    let mut wrong = request.clone();
    wrong.subject = CollectionSubject::Database;
    assert!(wrong.validate().is_err());
    let mut wrong = request;
    let CollectionSubject::Shared { resource } = &mut wrong.subject else { panic!() };
    resource.kind = SharedResourceKind::Pool;
    assert!(wrong.validate().is_err());
}

#[test]
fn membership_failures_require_a_native_adverse_state_in_the_observed_group() {
    let mut header = source();
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(EngineFact::Mysql(MysqlFact::GroupReplicationScope { .. })),
    } = &mut header.observation
    else {
        panic!()
    };
    snapshot.sources = vec![
        StateSourceCoverage::collected(MYSQL_GROUP_MEMBERS_SOURCE.into(), 1),
        StateSourceCoverage::collected(MYSQL_GROUP_STATISTICS_SOURCE.into(), 0),
    ];
    for (group, state, expected) in [
        ("group-native", "ERROR", true),
        ("group-native", "UNREACHABLE", true),
        ("foreign", "UNREACHABLE", false),
        ("group-native", "RECOVERING", false),
        ("group-native", "ONLINE", false),
        ("foreign", "ERROR", false),
    ] {
        let member = MysqlGroupMember {
            group_id: group.into(),
            member_id: "remote-member".into(),
            address: None,
            channel: "group_replication_applier".into(),
            observed_at: "2020-01-01T00:00:00.5Z".into(),
            state: state.into(),
            role: None,
            version: None,
        };
        let evidence = row(MysqlGroupReplicationPoint::Member(Box::new(member)));
        assert_eq!(
            DiagnosticOriginalCondition::from_record(&header, &evidence).is_some(),
            expected,
            "{state} in {group}"
        );
    }
}
