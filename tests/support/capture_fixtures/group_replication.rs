//! One exact original group/member corpus drives SDK, stores and local consumers without a provider.
use super::{
    CollectionDescription, ExportedRecord, SnapshotDataset, SourceObservation, StateSnapshotDescription,
    TelemetryRecord, replication::reads_a_cluster_member,
};
pub use culprit_core::telemetry::fixture::cases::GroupReplicationCase;
use culprit_core::{ObservationBody, facts::EngineFact, telemetry::NativeDataset};
use culprit_model::Counter;
use culprit_model::{
    CaptureIdentity,
    coverage::StateSourceCoverage,
    error_detail::CollectionStop,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    time::SourceContinuity,
};
use culprit_model::{ErrorCode, SourceState};
use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;
use culprit_mysql_knowledge::facts::MysqlFact;
use culprit_mysql_knowledge::group_replication::{
    MYSQL_GROUP_MEMBERS_SOURCE, MYSQL_GROUP_REPLICATION_SOURCE, MYSQL_GROUP_STATISTICS_SOURCE,
};
use culprit_mysql_knowledge::group_replication::{
    MysqlGroupMember, MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint, MysqlGroupStatistics,
};
use culprit_mysql_knowledge::replication_reports::group_replication::GroupReplicationReport;
use culprit_protocol::declared_reads::ReadRow;
use culprit_protocol::{CollectionTarget, SourcePartition};

const GROUP: &str = "aaaaaaaa-0000-4000-8000-000000000001";

fn member_point(id: &str, host: &str, state: &str, has_role: bool) -> MysqlGroupReplicationPoint {
    MysqlGroupReplicationPoint::Member(Box::new(MysqlGroupMember {
        group_id: GROUP.into(),
        member_id: id.into(),
        address: Some(format!("{host}.example:3306")),
        channel: "group_replication_applier".into(),
        observed_at: "2020-01-01T00:00:00.4Z".into(),
        state: state.into(),
        role: has_role.then(|| "SECONDARY".into()),
        version: Some("8.4.7".into()),
    }))
}

fn sample(point: MysqlGroupReplicationPoint) -> TelemetryRecord {
    TelemetryRecord::Operational(culprit_core::Observation::sample(
        point.source(),
        point.key().unwrap(),
        ObservationBody::Engine(EngineFact::Mysql(MysqlFact::MysqlGroupReplication(Box::new(point)))),
    ))
}

/// The group as one of its servers lists it, with the ID and the state of each member.
pub fn group_members_evidence(members: &[(&str, &str)]) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, own) = group_replication_evidence(GroupReplicationCase::OnlineZero);
    let is_statistics = |row: &TelemetryRecord| matches!(row, TelemetryRecord::Operational(row) if row.source == MYSQL_GROUP_STATISTICS_SOURCE);
    let mut records: Vec<_> = members.iter().map(|(id, state)| sample(member_point(id, id, state, true))).collect();
    records.extend(own.into_iter().filter(is_statistics));
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
    snapshot.records = records.len() as u32;
    let listed = StateSourceCoverage::observed(MYSQL_GROUP_MEMBERS_SOURCE.into(), members.len() as u32, true);
    *snapshot.sources.iter_mut().find(|read| read.source == MYSQL_GROUP_MEMBERS_SOURCE).unwrap() = listed;
    (source, records)
}

/// The same read of a group between two other times.
pub fn group_read_at(
    (mut source, mut records): (CollectionDescription, Vec<TelemetryRecord>),
    [from, until]: [String; 2],
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let SourceObservation::Snapshot {
        snapshot,
        scope: Some(EngineFact::Mysql(MysqlFact::GroupReplicationScope { metadata })),
        ..
    } = &mut source.observation
    else {
        unreachable!()
    };
    (snapshot.observed_from, snapshot.observed_until) = (from, until);
    metadata.observed_at.clone_from(&snapshot.observed_from);
    for record in &mut records {
        let TelemetryRecord::Operational(row) = record else { unreachable!() };
        let ObservationBody::Engine(EngineFact::Mysql(MysqlFact::MysqlGroupReplication(point))) = &mut row.body else {
            unreachable!()
        };
        let observed_at = match point.as_mut() {
            MysqlGroupReplicationPoint::Member(member) => &mut member.observed_at,
            MysqlGroupReplicationPoint::Statistics(statistics) => &mut statistics.observed_at,
        };
        observed_at.clone_from(&metadata.observed_at);
    }
    (source, records)
}

pub fn group_replication_evidence(case: GroupReplicationCase) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let roster = culprit_portable_roster::builtin_roster();
    let member = "bbbbbbbb-0000-4000-8000-000000000002";
    let instance = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MYSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("mysql-server").qualified("server_uuid", member),
        native: NativeIdentity::new(member),
    };
    let mut metadata = MysqlGroupReplicationMetadata {
        observed_at: "2020-01-01T00:00:00Z".into(),
        group_id: Some(GROUP.into()),
        plugin_status: Some("ACTIVE".into()),
        members_layout: true,
        statistics_layout: true,
    };
    if case == GroupReplicationCase::Disabled {
        metadata.plugin_status = None;
        metadata.group_id = None;
    }
    if case == GroupReplicationCase::UnsupportedLayout {
        metadata.members_layout = false;
        metadata.statistics_layout = false;
    }
    let unavailable = matches!(case, GroupReplicationCase::Disabled | GroupReplicationCase::UnsupportedLayout);
    let mut points = Vec::new();
    if !unavailable && !matches!(case, GroupReplicationCase::Empty | GroupReplicationCase::MembersDenied) {
        let state = match case {
            GroupReplicationCase::Recovering => "RECOVERING",
            GroupReplicationCase::MemberError => "ERROR",
            GroupReplicationCase::Unreachable => "UNREACHABLE",
            _ => "ONLINE",
        };
        points.push(member_point(member, "db-1", state, case != GroupReplicationCase::NativeNulls));
    }
    if !unavailable && !matches!(case, GroupReplicationCase::Empty | GroupReplicationCase::StatisticsDenied) {
        let value = |n: u64| {
            if case == GroupReplicationCase::NativeNulls {
                None
            } else if case == GroupReplicationCase::OnlineZero {
                Some(Counter::new(0))
            } else {
                Some(Counter::new(n))
            }
        };
        points.push(MysqlGroupReplicationPoint::Statistics(Box::new(MysqlGroupStatistics {
            group_id: GROUP.into(),
            member_id: member.into(),
            channel: "group_replication_applier".into(),
            observed_at: "2020-01-01T00:00:00.5Z".into(),
            view_id: Some("view-original".into()),
            certification_queue: value(2),
            applier_queue: value(3),
            rows_validating: value(4),
            checked: value(9_007_199_254_740_993),
            conflicts: value(7),
            remote_applied: value(13),
            local_proposed: value(17),
            local_rollback: value(1),
        })));
    }
    let records = points.into_iter().map(sample).collect::<Vec<_>>();
    let sources = [MYSQL_GROUP_MEMBERS_SOURCE, MYSQL_GROUP_STATISTICS_SOURCE]
        .into_iter()
        .map(|name| {
            let denied = (name == MYSQL_GROUP_MEMBERS_SOURCE && case == GroupReplicationCase::MembersDenied)
                || (name == MYSQL_GROUP_STATISTICS_SOURCE && case == GroupReplicationCase::StatisticsDenied);
            if denied || unavailable {
                return StateSourceCoverage::unavailable(
                    name.into(),
                    if denied { ErrorCode::PermissionDenied } else { ErrorCode::Unsupported },
                    None,
                );
            }
            let count = records
                .iter()
                .filter(|record| matches!(record, TelemetryRecord::Operational(row) if row.source == name))
                .count() as u32;
            let mut source = StateSourceCoverage::observed(name.into(), count, case != GroupReplicationCase::Partial);
            if case == GroupReplicationCase::Partial {
                source.state = SourceState::Partial;
                source.stopped = Some(CollectionStop::RowLimit);
            }
            source
        })
        .collect();
    let description = CollectionDescription {
        target: CollectionTarget::Shared(instance.clone()),
        partition: SourcePartition::InstanceLocal {
            member: Some(instance),
            epoch: Some("private-observer-process-canary".into()),
        },
        source: MYSQL_GROUP_REPLICATION_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mysql(MysqlDataset::GroupReplication)),
                observed_from: "2020-01-01T00:00:00Z".into(),
                observed_until: "2020-01-01T00:00:01Z".into(),
                records: records.len() as u32,
                sources,
            },
            culprit_mysql_knowledge::facts::MysqlFact::GroupReplicationScope { metadata: Box::new(metadata) },
        ),
    };
    assert!(reads_a_cluster_member(&description));
    for record in &records {
        assert!(
            ExportedRecord::new_in(
                &description,
                &CaptureIdentity { observation_id: "original".into(), revision: None },
                record.clone(),
                roster.require(&description.target.engine()).unwrap()
            )
            .is_ok()
        );
    }
    (description, records)
}

/// What the engine's rule makes of the evidence by itself, without a capture, an archive or a scan.
pub fn group_replication_report(source: &CollectionDescription, records: &[TelemetryRecord]) -> GroupReplicationReport {
    use culprit_core::{ObservationBody, facts::EngineFact};
    use culprit_mysql_knowledge::{
        facts::MysqlFact,
        replication_reports::{MemberRead, MemberRow, group_replication::explain},
    };
    let SourceObservation::Snapshot {
        snapshot,
        scope: Some(EngineFact::Mysql(MysqlFact::GroupReplicationScope { metadata })),
        ..
    } = &source.observation
    else {
        panic!("a read with the scope of its engine")
    };
    let rows = records.iter().map(|record| {
        let TelemetryRecord::Operational(row) = record else { panic!("only rows of the engine") };
        let ObservationBody::Engine(EngineFact::Mysql(MysqlFact::MysqlGroupReplication(point))) = &row.body else {
            panic!("only rows of the engine")
        };
        MemberRow { source: row.source.as_str(), key: &row.key, point: point.as_ref() }
    });
    explain(MemberRead {
        context: source.snapshot_read_context().unwrap(),
        metadata,
        sources: &snapshot.sources,
        native_rows: snapshot.records,
        observations: &rows.collect::<Vec<_>>(),
        read_complete: true,
    })
    .unwrap()
}
