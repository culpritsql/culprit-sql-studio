//! Snapshot accounting spans native batches. Public page boundaries never reset admission limits.
use crate::{
    ReadBatch, SnapshotBuffer,
    capture_buffer::{Measured, RecordEnvelope},
    invalid_source,
};
use culprit_model::{
    Result,
    coverage::{SourcePart, StateSourceCoverage},
    error_detail::CollectionStop,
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
    /// Why at least one row didn't fit.
    cut: Option<SourcePart>,
}

impl SourceCount {
    fn has_come(&self) -> bool {
        self.rows > 0 || self.held || self.cut.is_some()
    }

    fn coverage(&self, scope: SnapshotScope) -> Result<StateSourceCoverage> {
        match scope {
            SnapshotScope::NotApplicable { source } if self.rows == 0 => {
                Ok(StateSourceCoverage::not_applicable(source))
            }
            SnapshotScope::Unavailable { source, failure } if self.rows == 0 => {
                Ok(StateSourceCoverage::unavailable(source, failure, None))
            }
            SnapshotScope::Available { source, complete, failure, unread_counts, part, unread_texts } => {
                let part = match part {
                    // A row of this very source didn't fit, so it has more.
                    Some(SourcePart::UnknownRest) | None => self.cut.clone().or(part),
                    known => known,
                };
                Ok(StateSourceCoverage::observed(source, self.rows, complete && !self.incomplete_scope)
                    .with_unread_counts(unread_counts)
                    .with_part(part)
                    .with_failure(failure)
                    .with_unread_texts(unread_texts))
            }
            SnapshotScope::Unavailable { .. } | SnapshotScope::NotApplicable { .. } => Err(invalid_source()),
        }
    }
}

/// Rows, and the bytes that they take in the file.
#[derive(Clone, Copy, Default)]
struct Room {
    rows: usize,
    bytes: usize,
}

impl Room {
    fn of<R>(row: &Measured<R>) -> Self {
        Self { rows: 1, bytes: RecordEnvelope::default().around(row.bytes) }
    }

    fn and(self, other: Self) -> Self {
        Self { rows: self.rows + other.rows, bytes: self.bytes.saturating_add(other.bytes) }
    }

    fn without(self, other: Self) -> Self {
        Self { rows: self.rows - other.rows, bytes: self.bytes - other.bytes }
    }

    /// Which of these limits this is over.
    fn over(self, limit: Self) -> Option<SourcePart> {
        if self.rows > limit.rows {
            Some(SourcePart::FirstRows { of: None })
        } else {
            (self.bytes > limit.bytes).then_some(SourcePart::FirstBytes)
        }
    }
}

/// The rows that a capture keeps. A source with more rows than fit keeps its first ones, and only that source is partial.
/// A capture whose rows all fit keeps all of them, however they are spread over its sources.
struct KeptRows<R> {
    limit: Room,
    /// A larger row fits on no page.
    page_bytes: usize,
    kept: Room,
    /// What each source that hasn't come yet can count on, so a long list doesn't push out the ones after it.
    share: Room,
    /// Rows in the place of sources that haven't come yet. What these don't need goes to them at the end.
    held: VecDeque<Measured<SnapshotRecord<R>>>,
    held_room: Room,
    counts: BTreeMap<String, SourceCount>,
}

impl<R> KeptRows<R> {
    fn new(budget: &CollectionBudget, sources: &[String]) -> Self {
        let limit = Room { rows: budget.max_snapshot_rows as usize, bytes: budget.total_bytes as usize };
        let parts = 2 * sources.len().max(1);
        let share = Room { rows: limit.rows / parts, bytes: limit.bytes / parts };
        let counts = sources.iter().map(|source| (source.clone(), SourceCount::default())).collect();
        Self {
            limit,
            page_bytes: budget.page_bytes as usize,
            kept: Room::default(),
            share,
            held: VecDeque::new(),
            held_room: Room::default(),
            counts,
        }
    }

    /// The row, if it can be sent now. Behind a row that is held or left out, the later ones of its source are too.
    fn place(&mut self, row: SnapshotRecord<R>) -> Result<Option<Measured<SnapshotRecord<R>>>>
    where
        R: Serialize,
    {
        let waiting = self.counts.iter().filter(|(source, count)| **source != row.source && !count.has_come()).count();
        let reserved = Room { rows: self.share.rows * waiting, bytes: self.share.bytes * waiting };
        let count = self.counts.entry(row.source.clone()).or_default();
        if count.cut.is_some() {
            return Ok(None);
        }
        let row = Measured::new(row, self.page_bytes)?.filter(|row| Room::of(row).bytes <= self.page_bytes);
        let Some(row) = row else {
            count.cut = Some(SourcePart::FirstBytes);
            return Ok(None);
        };
        let room = Room::of(&row);
        let mut sent = None;
        if count.held || self.kept.and(reserved).and(room).over(self.limit).is_some() {
            count.held = true;
            self.held.push_back(row);
            self.held_room = self.held_room.and(room);
        } else {
            sent = Some(self.keep(row));
        }
        while let Some(part) = self.kept.and(self.held_room).over(self.limit) {
            let Some(row) = self.held.pop_back() else { break };
            self.held_room = self.held_room.without(Room::of(&row));
            self.counts.entry(row.value.source).or_default().cut = Some(part);
        }
        Ok(sent)
    }

    fn keep(&mut self, row: Measured<SnapshotRecord<R>>) -> Measured<SnapshotRecord<R>> {
        let count = self.counts.entry(row.value.source.clone()).or_default();
        count.rows += 1;
        count.incomplete_scope |= !row.value.complete_scope;
        self.kept = self.kept.and(Room::of(&row));
        row
    }

    /// Not even the first row fits. That says nothing about the server, so it's a failure and no empty capture.
    fn has_room_for_nothing(&self) -> bool {
        self.kept.rows == 0 && self.counts.values().any(|count| matches!(count.cut, Some(SourcePart::FirstBytes)))
    }

    /// After the last source: the next row that was held. All of them fit.
    fn release(&mut self) -> Option<Measured<SnapshotRecord<R>>> {
        let row = self.held.pop_front()?;
        self.held_room = self.held_room.without(Room::of(&row));
        Some(self.keep(row))
    }
}

/// A driver can return more rows than fit on one page. No subsequent batch is admitted before the current one drains.
pub struct SnapshotPages<R> {
    budget: CollectionBudget,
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
            emitted: 0,
            rows: KeptRows::new(budget, sources),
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
        let mut rows = VecDeque::new();
        for row in batch.rows.into_iter().map(decode) {
            rows.extend(self.rows.place(row?)?);
        }
        if batch.complete {
            rows.extend(std::iter::from_fn(|| self.rows.release()));
            if self.rows.has_room_for_nothing() {
                return Err(CollectionStop::ByteLimit.error());
            }
        }
        if batch.complete || !rows.is_empty() {
            self.pending = Some(SnapshotBuffer::of(rows, &self.budget));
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
