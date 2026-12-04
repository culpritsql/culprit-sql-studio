//! MySQL and MariaDB replication trend contexts, membership gauges, and member counter readings.
use super::*;

pub(super) mod membership;

pub(super) fn samples(source: &CollectionDescription, row: &crate::Observation) -> Vec<ReplicationGaugeSample> {
    membership::samples(source, row)
}

pub(super) fn engine_trend_context(source: &CollectionDescription) -> Option<NativeReadContext> {
    match &source.observation {
        SourceObservation::Snapshot {
            header: None,
            scope: Some(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::GroupReplicationScope { .. })),
            ..
        } => group_replication_context(source).ok(),
        SourceObservation::Snapshot {
            header: None,
            scope: Some(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::GaleraScope { .. })),
            ..
        } => galera_context(source).ok(),
        _ => None,
    }
}

pub(super) fn supports_channel_trend(engine: crate::EngineId, source_name: &str) -> bool {
    engine == crate::engine_ids::MYSQL && source_name == "mysql-replication-channels"
}

pub(in crate::telemetry::replication_trends) fn member_reading_from_row(
    source: &CollectionDescription,
    observation: &crate::Observation,
) -> Option<(String, String, ReplicationMemberIdentity, ReplicationMemberCounters)> {
    match &observation.body {
        crate::ObservationBody::EngineId(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::MariadbGalera(
            point,
        ))) => {
            let (node, cluster) = membership::galera_member(source, observation, point)?;
            Some((
                point.observed_from.clone(),
                point.observed_until.clone(),
                ReplicationMemberIdentity::Galera { node: node.into(), cluster: cluster.into() },
                ReplicationMemberCounters::Galera {
                    paused_nanoseconds: point.paused_nanoseconds.clone(),
                    certification_failures: point.certification_failures.clone(),
                    applier_aborts: point.applier_aborts.clone(),
                },
            ))
        }
        crate::ObservationBody::EngineId(crate::facts::EngineFact::Mysql(
            crate::facts::MysqlFact::MysqlGroupReplication(point),
        )) => {
            let stats = membership::group_statistics(source, observation, point)?;
            let CollectionTarget::Shared(observer) = &source.target else { return None };
            if observer.native.id != stats.member_id
                || observer.namespace.qualifiers.get("server_uuid") != Some(&stats.member_id)
            {
                return None;
            }
            Some((
                stats.observed_at.clone(),
                stats.observed_at.clone(),
                ReplicationMemberIdentity::MysqlGroup {
                    member: stats.member_id.clone(),
                    group: stats.group_id.clone(),
                    channel: stats.channel.clone(),
                    view: stats.view_id.clone()?,
                },
                ReplicationMemberCounters::MysqlGroup { local_rollbacks: stats.local_rollback.clone()? },
            ))
        }
        _ => None,
    }
}
