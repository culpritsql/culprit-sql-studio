//! SQL Server's retained statement-cache counters. Entry identity does not establish continuity after eviction.
use crate::telemetry::NativeDataset;
#[cfg(test)]
export_bindings!(StatementGrantSnapshot,);

use super::{CollectionDescription, Result, SnapshotDataset};
use crate::telemetry::valid_key;
use crate::telemetry::{SourceObservation, StateSnapshotDescription};
use culprit_model::plan::digest;
use culprit_model::{CaptureIdentity, StateSourceCoverage};
use culprit_mssql::plan_cache::grants::{RetainedGrantRead, StatementGrantStatistics};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{CollectionStop, SourcePartition, canonical_time};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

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
        self.header().is_ok_and(|(header, _)| {
            culprit_mssql::plan_cache::grants::valid_entries(&self.observations, header.records, read_complete)
        })
    }

    /// Exact read reference. Display language and changing metric values do not determine this key.
    pub fn key(&self) -> Result<String> {
        self.read_key(self.header()?.0)
    }

    fn read_key(&self, snapshot: &StateSnapshotDescription) -> Result<String> {
        let from = canonical_time(&snapshot.observed_from)?;
        let until = canonical_time(&snapshot.observed_until)?;
        Self::digest_key(&(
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
        let (header, _) = self.header()?;
        if self.description.is_partition_qualified() { self.partition_key() } else { self.read_key(header) }
    }

    fn partition_key(&self) -> Result<String> {
        Self::digest_key(&(&self.description.target, &self.description.partition, &self.description.source))
    }

    pub fn entry_key(&self, row: &StatementGrantStatistics) -> Result<String> {
        row.entry_key(&self.scope_key()?)
    }

    /// Keep the native dataset and clock digest here. The SQL Server owner admits its cache entries.
    pub(crate) fn retained_read(&self) -> Result<RetainedGrantRead<'_>> {
        let (header, coverage) = self.header()?;
        let snapshot_key = self.read_key(header)?;
        let qualified = self.description.is_partition_qualified();
        Ok(RetainedGrantRead {
            capture: &self.capture,
            scope_key: if qualified { self.partition_key()? } else { snapshot_key.clone() },
            snapshot_key,
            source_scope_id: self.description.captured_range()?.scope_id,
            qualified,
            coverage,
            observations: &self.observations,
        })
    }

    fn header(&self) -> Result<(&StateSnapshotDescription, &StateSourceCoverage)> {
        let invalid = || culprit_model::locate_error!(CollectionStop::InvalidPage.error());
        let SourceObservation::Snapshot { snapshot, header: None, scope: None } = &self.description.observation else {
            return Err(invalid());
        };
        let [coverage] = snapshot.sources.as_slice() else {
            return Err(invalid());
        };
        if snapshot.dataset != SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::StatementGrants))
            || !valid_key(&self.capture.observation_id)
            || !self.description.target.is_valid()
            || !valid_key(&self.description.source)
            || !matches!(self.description.partition, SourcePartition::InstanceLocal { .. })
            || !self.description.partition_is_consistent()
            || !snapshot.is_valid()
            || coverage.source != self.description.source
        {
            return Err(invalid());
        }
        Ok((snapshot, coverage))
    }

    fn digest_key(value: &impl Serialize) -> Result<String> {
        serde_json::to_vec(value)
            .map(|bytes| digest(&bytes))
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }
}

#[cfg(test)]
mod tests;
