//! Original MySQL Group Replication points. A group view is not a counter-reset epoch.
use crate::telemetry::MysqlDataset;
use crate::telemetry::{CollectionDescription, SnapshotDataset, StateSnapshotDescription};
use culprit_model::error::Result;
use culprit_mysql_knowledge::replication_trends::ReplicationCaptureScope;
use culprit_protocol::{CollectionStop, NativeReadContext};

pub use culprit_mysql_knowledge::group_replication::{
    MYSQL_GROUP_MAX_MEMBERS, MYSQL_GROUP_MEMBERS_SOURCE, MYSQL_GROUP_REPLICATION_SOURCE, MYSQL_GROUP_STATISTICS_SOURCE,
    MysqlGroupMember, MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint, MysqlGroupStatistics,
};

pub fn group_point_fits_source(point: &MysqlGroupReplicationPoint, source: &CollectionDescription) -> bool {
    let Some(original) = source.replication_original() else { return false };
    let ReplicationCaptureScope::Group(metadata) = original.scope else { return false };
    point.fits_capture(metadata, &original.context.observed_from, &original.context.observed_until)
}

pub fn group_replication_header_is_valid(snapshot: &StateSnapshotDescription) -> bool {
    snapshot.is_valid()
        && snapshot.dataset == SnapshotDataset::Mysql(MysqlDataset::GroupReplication)
        && culprit_mysql_knowledge::group_replication::describes_population(snapshot.records, &snapshot.sources)
}
pub fn group_replication_context(source: &CollectionDescription) -> Result<NativeReadContext> {
    source
        .replication_original()
        .filter(|original| matches!(original.scope, ReplicationCaptureScope::Group(..)))
        .map(|original| original.context)
        .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
}
#[cfg(test)]
mod tests;
