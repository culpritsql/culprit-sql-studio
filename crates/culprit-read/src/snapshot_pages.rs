//! Snapshot accounting spans native batches. Public page boundaries never reset admission limits.
use crate::{ReadBatch, SnapshotBuffer, invalid_source};
use culprit_model::{Result, coverage::StateSourceCoverage, error_detail::CollectionStop};
use culprit_protocol::{
    CollectionBudget, CollectionReadFields, PagedSnapshotDescription, SnapshotRecord, SnapshotScope,
    StateSnapshotDescription,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
struct SourceCount {
    rows: u32,
    incomplete_scope: bool,
}

impl SourceCount {
    fn coverage(&self, scope: SnapshotScope) -> Result<StateSourceCoverage> {
        match scope {
            SnapshotScope::NotApplicable { source } if self.rows == 0 => {
                Ok(StateSourceCoverage::not_applicable(source))
            }
            SnapshotScope::Unavailable { source, error_code } if self.rows == 0 => {
                Ok(StateSourceCoverage::unavailable(source, error_code, None))
            }
            SnapshotScope::Available { source, complete, error_code, unread_counts, part } => {
                let mut coverage = StateSourceCoverage::observed(source, self.rows, complete && !self.incomplete_scope)
                    .with_unread_counts(unread_counts)
                    .with_part(part);
                coverage.error_code = error_code;
                Ok(coverage)
            }
            SnapshotScope::Unavailable { .. } | SnapshotScope::NotApplicable { .. } => Err(invalid_source()),
        }
    }
}

/// A driver can return more rows than fit on one page. No subsequent batch is admitted before the current one drains.
pub struct SnapshotPages<R> {
    budget: CollectionBudget,
    remaining_bytes: usize,
    emitted: u32,
    counts: BTreeMap<String, SourceCount>,
    pending: Option<SnapshotBuffer<R>>,
    native_complete: bool,
}

impl<R> SnapshotPages<R> {
    pub fn new(budget: &CollectionBudget) -> Result<Self> {
        budget.validate()?;
        Ok(Self {
            budget: budget.clone(),
            remaining_bytes: budget.total_bytes as usize,
            emitted: 0,
            counts: BTreeMap::new(),
            pending: None,
            native_complete: false,
        })
    }

    pub fn needs_batch(&self) -> bool {
        self.pending.is_none() && !self.native_complete
    }

    pub fn admit<T>(&mut self, batch: ReadBatch<T>, decode: impl FnMut(T) -> Result<SnapshotRecord<R>>) -> Result<()>
    where
        R: Serialize,
    {
        if !self.needs_batch() || batch.rows.is_empty() && !batch.complete {
            return Err(invalid_source());
        }
        if batch.rows.len() > (self.budget.max_snapshot_rows - self.emitted) as usize {
            return Err(CollectionStop::RowLimit.error());
        }
        let buffer = SnapshotBuffer::measure(batch.rows.into_iter().map(decode), &self.budget, self.remaining_bytes)?;
        self.remaining_bytes -= buffer.payload_bytes();
        self.pending = Some(buffer);
        self.native_complete = batch.complete;
        Ok(())
    }

    pub fn next_page(&mut self) -> Result<CollectionReadFields<R, String>> {
        let batch = self.pending.as_mut().ok_or_else(invalid_source)?.next_batch()?;
        if batch.complete {
            self.pending = None;
        }
        // Admission proved that every row in the batch fits the remaining snapshot count.
        self.emitted += u32::try_from(batch.rows.len()).map_err(|_| invalid_source())?;
        let records = batch
            .rows
            .into_iter()
            .map(|row| {
                let count = self.counts.entry(row.source).or_default();
                count.rows += 1;
                count.incomplete_scope |= !row.complete_scope;
                row.record
            })
            .collect();
        let complete = batch.complete && self.native_complete;
        Ok(CollectionReadFields::Page { records, next_cursor: (!complete).then(|| self.emitted.to_string()) })
    }

    pub fn completion<D: Copy>(
        &self,
        declared: &PagedSnapshotDescription<D>,
        observed_until: String,
        scopes: Vec<SnapshotScope>,
    ) -> Result<StateSnapshotDescription<D>> {
        let names = scopes.iter().map(SnapshotScope::source).collect::<BTreeSet<_>>();
        if !self.native_complete
            || self.pending.is_some()
            || !declared.is_valid()
            || scopes.len() != names.len()
            || names != declared.sources.iter().map(String::as_str).collect()
            || self.counts.keys().any(|source| !names.contains(source.as_str()))
        {
            return Err(invalid_source());
        }
        let sources = scopes
            .into_iter()
            .map(|scope| self.counts.get(scope.source()).unwrap_or(&SourceCount::default()).coverage(scope))
            .collect::<Result<_>>()?;
        Ok(StateSnapshotDescription {
            dataset: declared.dataset,
            observed_from: declared.observed_from.clone(),
            observed_until,
            records: self.emitted,
            sources,
        })
    }
}

#[cfg(test)]
mod tests;
