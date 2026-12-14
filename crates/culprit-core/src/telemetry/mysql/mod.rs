//! MySQL and MariaDB telemetry observations, replication membership, and metadata lock contexts.

mod galera;
mod group_replication;
mod mariadb_thread_pool;
mod metadata_lock_context;
mod replication_original;

pub use galera::{galera_context, galera_point_fits_source};
pub use group_replication::{group_point_fits_source, group_replication_context};
pub use mariadb_thread_pool::bind_mariadb_thread_group;
pub use metadata_lock_context::MetadataLockContextDescription;
pub use metadata_lock_context::MetadataLockContextReceipt;

use crate::{
    Observation, ObservationBody,
    facts::{EngineFact, MysqlFact},
    telemetry::{CollectionDescription, NativeDataset, SnapshotDataset, SourceObservation},
};
use culprit_mysql_knowledge::{capture_dataset::MysqlCaptureDataset, session_memory::SessionMemorySnapshot, synthesis};

impl CollectionDescription {
    pub(crate) fn mysql_sample_verdict(&self, row: &Observation) -> Option<bool> {
        let SnapshotDataset::Native(NativeDataset::Mysql(dataset)) = self.observation.snapshot_dataset()? else {
            return None;
        };
        let SourceObservation::Snapshot { snapshot, header: None, scope: None } = &self.observation else {
            return Some(false);
        };
        if !row.observed_sample().is_plain() {
            return Some(false);
        }
        Some(match (dataset, &row.body) {
            (
                MysqlCaptureDataset::SessionMemory,
                ObservationBody::Engine(EngineFact::Mysql(MysqlFact::SessionMemory(point))),
            ) => SessionMemorySnapshot::accepts_allocation(&self.target, snapshot, point),
            (MysqlCaptureDataset::RuntimeDistributions, ObservationBody::RuntimeDistribution(point)) => {
                synthesis::accepts_runtime_distribution(&self.target, snapshot, point)
            }
            _ => false,
        })
    }
}

#[cfg(test)]
mod session_memory {
    mod tests;
}
