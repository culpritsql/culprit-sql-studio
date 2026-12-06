//! Original MySQL Group Replication points. A group view is not a counter-reset epoch.
use crate::telemetry::MysqlDataset;
use crate::telemetry::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription};
use crate::{Error, Result};
use culprit_model::SourceContinuity;
use culprit_protocol::{CollectionStop, NativeReadContext};

pub use culprit_mysql_knowledge::group_replication::{
    MYSQL_GROUP_MAX_MEMBERS, MYSQL_GROUP_MEMBERS_SOURCE, MYSQL_GROUP_REPLICATION_SOURCE, MYSQL_GROUP_STATISTICS_SOURCE,
    MysqlGroupMember, MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint, MysqlGroupStatistics,
};

pub fn group_point_fits_source(point: &MysqlGroupReplicationPoint, source: &CollectionDescription) -> bool {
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
        && culprit_mysql_knowledge::group_replication::describes_population(snapshot.records, &snapshot.sources)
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
        || !metadata.admits_context(&context, &snapshot.sources)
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
