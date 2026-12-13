//! A selected grant read and each of its entries stay in the original cache namespace.
//! Unidentified members can supply partial rows but never continuity across captures.
use super::{RetainedGrantRead, STATEMENT_GRANTS, StatementGrantSnapshot, StatementGrantStatistics, valid_entries};
use crate::plan_cache::runtime::read::{StatementSnapshot, StatementSource, valid_cache_capture};
use culprit_model::{CaptureIdentity, Result, StateSourceCoverage, plan::digest};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{CollectionStop, DatasetFields, RetainedRecord, SourcePartition};
use serde::Serialize;
use std::collections::HashMap;

/// Index the original identity before opening any descriptor. A conflicting copy with a
/// different clock, invalid header or missing rows still makes the same receipt ambiguous.
/// A full report requires every receipt. A diagnosis may use other independent captures.
pub(crate) fn retained_reads<'a, Source: StatementSource + 'a>(
    snapshots: impl IntoIterator<Item = &'a StatementGrantSnapshot<Source>>,
) -> impl Iterator<Item = Result<RetainedGrantRead<'a>>> {
    let mut captures = HashMap::new();
    for snapshot in snapshots {
        captures.entry(&snapshot.capture).and_modify(|slot| *slot = None).or_insert(Some(snapshot));
    }
    captures.into_values().map(|snapshot| {
        snapshot.ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?.retained_read()
    })
}

impl<Source: StatementSource> StatementGrantSnapshot<Source> {
    pub fn is_valid(&self) -> bool {
        self.is_valid_read(true)
    }

    /// Missing archived rows do not change the original declared count.
    pub fn is_valid_read(&self, read_complete: bool) -> bool {
        self.header().is_ok_and(|(_, coverage)| valid_entries(&self.observations, coverage.records, read_complete))
    }

    /// Exact read reference, independent of display language and changing metrics.
    pub fn key(&self) -> Result<String> {
        self.header()?.0.grant_read_key(&self.capture)
    }

    /// Unknown members remain isolated to one read. A scope key cannot grant authority.
    pub fn scope_key(&self) -> Result<String> {
        let (header, _) = self.header()?;
        if header.partition.is_qualified() {
            header.grant_partition_key()
        } else {
            header.grant_read_key(&self.capture)
        }
    }

    pub fn entry_key(&self, row: &StatementGrantStatistics) -> Result<String> {
        row.entry_key(&self.scope_key()?)
    }

    fn retained_read(&self) -> Result<RetainedGrantRead<'_>> {
        let (header, coverage) = self.header()?;
        let snapshot_key = header.grant_read_key(&self.capture)?;
        let qualified = header.partition.is_qualified();
        Ok(RetainedGrantRead {
            capture: &self.capture,
            scope_key: if qualified { header.grant_partition_key()? } else { snapshot_key.clone() },
            snapshot_key,
            source_scope_id: Source::Record::receipt_scope_id(&self.description)?,
            qualified,
            coverage,
            observations: &self.observations,
        })
    }

    fn header(&self) -> Result<(StatementSnapshot<'_, Source::Dataset>, &StateSourceCoverage)> {
        let invalid = || culprit_model::locate_error!(CollectionStop::InvalidPage.error());
        let header = self.description.statement_snapshot().ok_or_else(invalid)?;
        let [coverage] = header.snapshot.sources.as_slice() else { return Err(invalid()) };
        if !valid_cache_capture(&self.capture)
            || !header.plain
            || Source::cache_dataset(&header.snapshot.dataset)
                != Some(DatasetFields::Native(MssqlDataset::StatementGrants))
            || header.source != STATEMENT_GRANTS.id
            || coverage.source != header.source
            || !matches!(header.partition, SourcePartition::InstanceLocal { .. })
            || !header.is_valid()
            || !self.description.partition_is_consistent()
        {
            return Err(invalid());
        }
        Ok((header, coverage))
    }
}

impl<D: Serialize> StatementSnapshot<'_, D> {
    fn grant_read_key(&self, capture: &CaptureIdentity) -> Result<String> {
        let (from, until) = self.canonical_interval()?;
        digest_key(&(capture, self.target, self.partition, self.source, &self.snapshot.dataset, from, until))
    }

    fn grant_partition_key(&self) -> Result<String> {
        digest_key(&(self.target, self.partition, self.source))
    }
}

fn digest_key(value: &impl Serialize) -> Result<String> {
    serde_json::to_vec(value)
        .map(|bytes| digest(&bytes))
        .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
}
