//! SQL Server's retained statement-cache counters. Entry identity does not establish continuity after eviction.
use crate::telemetry::NativeDataset;
#[cfg(test)]
export_bindings!(StatementGrantSnapshot,);

use super::{CollectionDescription, Result, SnapshotDataset};
use crate::telemetry::valid_key;
use crate::telemetry::{SourceObservation, StateSnapshotDescription};
use culprit_model::CaptureIdentity;
use culprit_model::plan::digest;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{CollectionStop, SourcePartition, canonical_time};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

impl crate::StatementGrantReference {
    /// The native SQL Server cache owns these handle and generation fields.
    pub(crate) const ENGINE: culprit_model::EngineId = culprit_portable_roster::engine_ids::MSSQL;
}

use culprit_mssql::plan_cache::grants::StatementGrantStatistics;

/// Independent original reads are retained separately, including source coverage and native observation bounds.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
pub struct StatementGrantSnapshot {
    /// Caller-owned read identity, distinct from native member/epoch authority. Archive reads use their capture ID.
    pub capture: CaptureIdentity,
    pub description: CollectionDescription,
    pub observations: Vec<StatementGrantStatistics>,
}

impl StatementGrantSnapshot {
    pub fn is_valid(&self) -> bool {
        self.is_valid_read(true)
    }

    /// A verified archive read can retain fewer decoded rows than its immutable native descriptor. Read gaps are
    /// supplied independently; a complete read still requires exact membership counts.
    pub fn is_valid_read(&self, read_complete: bool) -> bool {
        let Some(snapshot) = self.snapshot() else { return false };
        self.valid_description()
            && culprit_mssql::plan_cache::grants::valid_entries(&self.observations, snapshot.records, read_complete)
    }

    /// Exact read reference. Display language and changing metric values do not determine this key.
    pub fn key(&self) -> Result<String> {
        if !self.valid_description() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let snapshot =
            self.snapshot().ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        let from = canonical_time(&snapshot.observed_from)?;
        let until = canonical_time(&snapshot.observed_until)?;
        self.digest_key(&(
            &self.capture,
            &self.description.target,
            &self.description.partition,
            &self.description.source,
            snapshot.dataset,
            from,
            until,
        ))
    }

    /// An opaque analysis namespace. Unknown members are isolated to this read; this ID itself grants no authority.
    pub fn scope_key(&self) -> Result<String> {
        if !self.valid_description() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        if !self.description.is_partition_qualified() {
            return self.key();
        }
        self.digest_key(&(&self.description.target, &self.description.partition, &self.description.source))
    }

    pub fn entry_key(&self, row: &StatementGrantStatistics) -> Result<String> {
        if !row.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        self.digest_key(&(self.scope_key()?, row.context.database_id, row.context.identity.key()?))
    }

    fn snapshot(&self) -> Option<&StateSnapshotDescription> {
        match &self.description.observation {
            SourceObservation::Snapshot { snapshot, header: None, scope: None }
                if snapshot.dataset == SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::StatementGrants)) =>
            {
                Some(snapshot)
            }
            _ => None,
        }
    }

    fn valid_description(&self) -> bool {
        let Some(snapshot) = self.snapshot() else { return false };
        valid_key(&self.capture.observation_id)
            && self.description.target.is_valid()
            && valid_key(&self.description.source)
            && matches!(self.description.partition, SourcePartition::InstanceLocal { .. })
            && self.description.partition_is_consistent()
            && snapshot.is_valid()
            && snapshot.sources.len() == 1
            && snapshot.sources[0].source == self.description.source
    }

    fn digest_key(&self, value: &impl Serialize) -> Result<String> {
        serde_json::to_vec(value)
            .map(|bytes| digest(&bytes))
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }
}

#[cfg(test)]
mod tests;
