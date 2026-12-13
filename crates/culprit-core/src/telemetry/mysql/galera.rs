//! One MariaDB node's original Galera status snapshot. Native state UUIDs are not process/reset epochs.
use crate::telemetry::NativeDataset;
use crate::telemetry::{CollectionDescription, SnapshotDataset, StateSnapshotDescription};
use culprit_model::error::Result;
use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;
use culprit_mysql_knowledge::replication_trends::ReplicationCaptureScope;
use culprit_protocol::{CollectionStop, NativeReadContext};

use culprit_mysql_knowledge::galera::MariadbGaleraPoint;

pub fn galera_point_fits_source(point: &MariadbGaleraPoint, source: &CollectionDescription) -> bool {
    let Some(original) = source.replication_original() else { return false };
    let ReplicationCaptureScope::Galera(metadata, coverage) = original.scope else { return false };
    point.matches_capture(&original.context, metadata, coverage)
}

pub fn galera_header_is_valid(snapshot: &StateSnapshotDescription) -> bool {
    snapshot.is_valid()
        && snapshot.dataset == SnapshotDataset::Native(NativeDataset::Mysql(MysqlDataset::Galera))
        && culprit_mysql_knowledge::galera::describes_population(snapshot.records, &snapshot.sources)
}
pub fn galera_context(source: &CollectionDescription) -> Result<NativeReadContext> {
    source
        .replication_original()
        .filter(|original| matches!(original.scope, ReplicationCaptureScope::Galera(..)))
        .map(|original| original.context)
        .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
}
#[cfg(test)]
mod tests;
