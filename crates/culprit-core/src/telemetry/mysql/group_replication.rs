//! Original MySQL Group Replication points. A group view is not a counter-reset epoch.
use super::*;
use crate::telemetry::MysqlDataset;

pub(in crate::telemetry) use culprit_mysql_knowledge::group_replication::mysql_group_point_key;
pub use culprit_mysql_knowledge::group_replication::{
    MYSQL_GROUP_MAX_MEMBERS, MYSQL_GROUP_MEMBERS_SOURCE, MYSQL_GROUP_REPLICATION_SOURCE, MYSQL_GROUP_STATISTICS_SOURCE,
    MysqlGroupMember, MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint, MysqlGroupStatistics,
};

pub(crate) fn group_point_fits_source(point: &MysqlGroupReplicationPoint, source: &CollectionDescription) -> bool {
    let Ok(context) = group_replication_context(source) else { return false };
    let SourceObservation::Snapshot {
        scope: Some(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::GroupReplicationScope { metadata })),
        ..
    } = &source.observation
    else {
        return false;
    };
    point.fits_capture(metadata, &context.observed_from, &context.observed_until)
}

pub fn group_replication_header_is_valid(snapshot: &StateSnapshotDescription) -> bool {
    snapshot.is_valid()
        && snapshot.dataset == SnapshotDataset::Mysql(MysqlDataset::GroupReplication)
        && snapshot.records <= (MYSQL_GROUP_MAX_MEMBERS * 2) as u32
        && snapshot.sources.len() == 2
        && snapshot.sources.iter().all(|row| {
            matches!(row.source.as_str(), MYSQL_GROUP_MEMBERS_SOURCE | MYSQL_GROUP_STATISTICS_SOURCE)
                && row.records <= MYSQL_GROUP_MAX_MEMBERS as u32
        })
        && snapshot.sources[0].source != snapshot.sources[1].source
}
pub fn group_replication_context(source: &CollectionDescription) -> Result<NativeReadContext> {
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::GroupReplicationScope { metadata })),
    } = &source.observation
    else {
        return Err(crate::locate_error!(invalid()));
    };
    let context = NativeReadContext {
        target: source.target.clone(),
        partition: source.partition.clone(),
        observed_from: snapshot.observed_from.clone(),
        observed_until: snapshot.observed_until.clone(),
        database_writable: None,
    };
    if source.source != MYSQL_GROUP_REPLICATION_SOURCE
        || source.continuity != SourceContinuity::Unverified
        || !group_replication_header_is_valid(snapshot)
        || !metadata.is_valid()
        || !context.has_qualified_local_owner()
        || !matches!((&context.target, &context.partition),
            (CollectionTarget::Shared(resource), SourcePartition::InstanceLocal { member: Some(member), .. })
            if resource == member && culprit_mysql_knowledge::instance::identifies(culprit_mysql_knowledge::reads::Flavor::Mysql, member))
        || !ObservationBounds::new(&context.observed_from, &context.observed_until)
            .is_some_and(|bounds| bounds.contains(&metadata.observed_at))
        || snapshot.sources.iter().any(|row| {
            (row.records > 0 || matches!(row.state, crate::SourceState::Collected | crate::SourceState::Empty))
                && !metadata.available(&row.source)
        })
    {
        return Err(crate::locate_error!(invalid()));
    }
    Ok(context)
}
fn invalid() -> crate::Error {
    CollectionStop::InvalidPage.error()
}
#[cfg(test)]
mod tests;
