//! Only the native SQL Server header can supply a wait-counter original, including an empty one.
use super::{CollectionDescription, Result, SnapshotDataset, mssql_pool_current_authority};
use crate::telemetry::{NativeDataset, StateSnapshotDescription, checked_wait_counters};
use culprit_mssql::resources::pool::MssqlPoolCurrentAuthority;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::wait_semantics::WaitCounterObservation;
use culprit_protocol::{CollectionStop, ObservationReadContext};

pub type WaitCounterSnapshot =
    culprit_protocol::wait_semantics::snapshot::WaitCounterSnapshot<MssqlPoolCurrentAuthority>;

impl CollectionDescription {
    pub(super) fn wait_counter_header(&self) -> Option<&StateSnapshotDescription> {
        self.observation.snapshot().filter(|snapshot| {
            self.target.engine() == culprit_portable_roster::engine_ids::MSSQL
                && snapshot.dataset == SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters))
        })
    }

    pub fn wait_counter_snapshot(
        &self,
        observations: Vec<WaitCounterObservation>,
        read_complete: bool,
    ) -> Result<WaitCounterSnapshot> {
        let snapshot = self
            .wait_counter_header()
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        let read = WaitCounterSnapshot {
            context: Some(ObservationReadContext::Native { context: Box::new(self.snapshot_read_context()?) }),
            pool_current: mssql_pool_current_authority(self)?.cloned().map(Box::new),
            sources: snapshot.sources.clone(),
            observations,
            read_complete,
        };
        checked_wait_counters(&read, &self.target.engine())
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        Ok(read)
    }
}

#[cfg(test)]
mod tests;
