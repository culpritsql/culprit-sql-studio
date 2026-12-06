//! One MariaDB node's original Galera status snapshot. Native state UUIDs are not process/reset epochs.
use crate::telemetry::MysqlDataset;
use crate::telemetry::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription};
use crate::{Error, Result};
use culprit_model::SourceContinuity;
use culprit_protocol::{CollectionStop, NativeReadContext};

pub use culprit_mysql_knowledge::galera::{
    MARIADB_GALERA_FIELDS, MARIADB_GALERA_SOURCE, MARIADB_SERVER_UID_NAMESPACE, MariadbGaleraMetadata,
    MariadbGaleraPoint,
};

pub fn galera_point_fits_source(point: &MariadbGaleraPoint, source: &CollectionDescription) -> bool {
    let Ok(context) = galera_context(source) else { return false };
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::GaleraScope { metadata })),
    } = &source.observation
    else {
        return false;
    };
    point.matches_capture(&context, metadata, &snapshot.sources[0])
}

pub fn galera_header_is_valid(snapshot: &StateSnapshotDescription) -> bool {
    snapshot.is_valid()
        && snapshot.dataset == SnapshotDataset::Mysql(MysqlDataset::Galera)
        && culprit_mysql_knowledge::galera::describes_population(snapshot.records, &snapshot.sources)
}
pub fn galera_context(source: &CollectionDescription) -> Result<NativeReadContext> {
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::GaleraScope { metadata })),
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
    if source.source != MARIADB_GALERA_SOURCE
        || source.continuity != SourceContinuity::Unverified
        || !galera_header_is_valid(snapshot)
        || !metadata.admits(&context, &snapshot.sources[0])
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
