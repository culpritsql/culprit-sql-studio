//! Snapshot accounting spans native batches. Public page boundaries never reset admission limits.
use crate::{ReadBatch, SnapshotBuffer, invalid_source};
use culprit_model::{
    Result,
    coverage::{SourcePart, StateSourceCoverage},
};
use culprit_protocol::{
    CollectionBudget, CollectionReadFields, PagedSnapshotDescription, SnapshotRecord, SnapshotScope,
    StateSnapshotDescription,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Default)]
struct SourceCount {
    rows: u32,
    incomplete_scope: bool,
    /// At least one row had to wait until the last source has come.
    held: bool,
    /// At least one row didn't fit.
    cut: bool,
}

impl SourceCount {
    fn has_come(&self) -> bool {
        self.rows > 0 || self.held || self.cut
    }

    fn coverage(&self, scope: SnapshotScope) -> Result<StateSourceCoverage> {
        match scope {
            SnapshotScope::NotApplicable { source } if self.rows == 0 => {
                Ok(StateSourceCoverage::not_applicable(source))
            }
            SnapshotScope::Unavailable { source, failure } if self.rows == 0 => {
                Ok(StateSourceCoverage::unavailable(source, failure, None))
            }
            SnapshotScope::Available { source, complete, failure, unread_counts, part } => {
                Ok(StateSourceCoverage::observed(source, self.rows, complete && !self.incomplete_scope)
                    .with_unread_counts(unread_counts)
                    .with_part(part.or(self.cut.then_some(SourcePart::FirstRows)))
                    .with_failure(failure))
            }
            SnapshotScope::Unavailable { .. } | SnapshotScope::NotApplicable { .. } => Err(invalid_source()),
        }
    }
}

/// The rows that a capture keeps. A source with more rows than fit keeps its first ones, and only that source is partial.
/// A capture whose rows all fit keeps all of them, however they are spread over its sources.
struct KeptRows<R> {
    limit: u32,
    kept: u32,
    /// What each source that hasn't come yet can count on, so a long list doesn't push out the ones after it.
    share: u32,
    /// Rows in the place of sources that haven't come yet. What these don't need goes to them at the end.
    held: VecDeque<SnapshotRecord<R>>,
    counts: BTreeMap<String, SourceCount>,
}

impl<R> KeptRows<R> {
    fn new(limit: u32, sources: &[String]) -> Self {
        let share = limit / (2 * sources.len().max(1) as u32);
        let counts = sources.iter().map(|source| (source.clone(), SourceCount::default())).collect();
        Self { limit, kept: 0, share, held: VecDeque::new(), counts }
    }

    /// The row, if it can be sent now. Behind a row that is held or left out, the later ones of its source are too.
    fn place(&mut self, row: SnapshotRecord<R>) -> Option<SnapshotRecord<R>> {
        let waiting = self.counts.iter().filter(|(source, count)| **source != row.source && !count.has_come()).count();
        let reserved = self.share * waiting as u32;
        let count = self.counts.entry(row.source.clone()).or_default();
        if count.cut {
            return None;
        }
        let mut sent = None;
        if count.held || self.kept + reserved >= self.limit {
            count.held = true;
            self.held.push_back(row);
        } else {
            sent = Some(self.keep(row));
        }
        while self.kept as usize + self.held.len() > self.limit as usize {
            let Some(row) = self.held.pop_back() else { break };
            self.counts.entry(row.source).or_default().cut = true;
        }
        sent
    }

    fn keep(&mut self, row: SnapshotRecord<R>) -> SnapshotRecord<R> {
        let count = self.counts.entry(row.source.clone()).or_default();
        count.rows += 1;
        count.incomplete_scope |= !row.complete_scope;
        self.kept += 1;
        row
    }

    /// After the last source: the next row that was held. All of them fit.
    fn release(&mut self) -> Option<SnapshotRecord<R>> {
        let row = self.held.pop_front()?;
        Some(self.keep(row))
    }
}

/// A driver can return more rows than fit on one page. No subsequent batch is admitted before the current one drains.
pub struct SnapshotPages<R> {
    budget: CollectionBudget,
    remaining_bytes: usize,
    emitted: u32,
    rows: KeptRows<R>,
    pending: Option<SnapshotBuffer<R>>,
    native_complete: bool,
}

impl<R> SnapshotPages<R> {
    pub fn new(budget: &CollectionBudget, sources: &[String]) -> Result<Self> {
        budget.validate()?;
        Ok(Self {
            budget: budget.clone(),
            remaining_bytes: budget.total_bytes as usize,
            emitted: 0,
            rows: KeptRows::new(budget.max_snapshot_rows, sources),
            pending: None,
            native_complete: false,
        })
    }

    pub fn needs_batch(&self) -> bool {
        self.pending.is_none() && !self.native_complete
    }

    /// The rows of this batch that fit. If none does, the next batch is needed: another source can follow.
    pub fn admit<T>(&mut self, batch: ReadBatch<T>, decode: impl FnMut(T) -> Result<SnapshotRecord<R>>) -> Result<()>
    where
        R: Serialize,
    {
        if !self.needs_batch() || batch.rows.is_empty() && !batch.complete {
            return Err(invalid_source());
        }
        let mut decoded = batch.rows.into_iter().map(decode);
        let mut rows = std::iter::from_fn(|| {
            let placed = decoded.by_ref().find_map(|row| row.map(|row| self.rows.place(row)).transpose());
            placed.or_else(|| if batch.complete { self.rows.release().map(Ok) } else { None })
        })
        .peekable();
        if batch.complete || rows.peek().is_some() {
            let buffer = SnapshotBuffer::measure(rows, &self.budget, self.remaining_bytes)?;
            self.remaining_bytes -= buffer.payload_bytes();
            self.pending = Some(buffer);
        }
        self.native_complete = batch.complete;
        Ok(())
    }

    pub fn next_page(&mut self) -> Result<CollectionReadFields<R, String>> {
        let batch = self.pending.as_mut().ok_or_else(invalid_source)?.next_batch()?;
        if batch.complete {
            self.pending = None;
        }
        self.emitted += u32::try_from(batch.rows.len()).map_err(|_| invalid_source())?;
        let records = batch.rows.into_iter().map(|row| row.record).collect();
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
            || self.rows.counts.keys().any(|source| !names.contains(source.as_str()))
        {
            return Err(invalid_source());
        }
        let sources = scopes
            .into_iter()
            .map(|scope| self.rows.counts.get(scope.source()).unwrap_or(&SourceCount::default()).coverage(scope))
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
