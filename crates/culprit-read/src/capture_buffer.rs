//! Paging over bounded native records. The driver owns native completion independently of page delivery.
use crate::{ReadBatch, capture::invalid_source};
use culprit_model::{
    Result,
    error_detail::CollectionStop,
    serialization::{JsonSizeError, json_size},
};
use culprit_protocol::{CollectionBudget, CollectionReadFields, SnapshotRecord};
use serde::Serialize;
use std::collections::VecDeque;

/// Bytes reserved for the exported record envelope in addition to the serialized native record.
#[derive(Clone, Copy)]
pub struct RecordEnvelope(usize);

impl RecordEnvelope {
    pub const fn new(bytes: usize) -> Self {
        Self(bytes)
    }

    /// What a record of this size takes in the file.
    pub(crate) const fn around(self, bytes: usize) -> usize {
        bytes.saturating_add(self.0)
    }

    /// Select a prefix before moving any records, and say how many bytes the page has left after it. A malformed record
    /// cannot consume an earlier good row.
    fn page(
        self,
        budget: &CollectionBudget,
        sizes: impl Iterator<Item = std::result::Result<usize, JsonSizeError>>,
    ) -> Result<(usize, usize)> {
        let mut remaining = budget.page_bytes as usize;
        let mut count = 0;
        for size in sizes.take(budget.page_rows as usize) {
            let bytes = match size {
                Ok(bytes) => bytes,
                Err(JsonSizeError::LimitExceeded) => break,
                Err(JsonSizeError::Serialization) => return Err(invalid_source()),
            };
            let Some(left) = remaining.checked_sub(self.0).and_then(|left| left.checked_sub(bytes)) else {
                break;
            };
            remaining = left;
            count += 1;
        }
        Ok((count, remaining))
    }
}

impl Default for RecordEnvelope {
    fn default() -> Self {
        Self(1024)
    }
}

/// A record with the size of its payload. Each one is serialized only once for that.
pub(crate) struct Measured<R> {
    pub(crate) value: R,
    pub(crate) bytes: usize,
}

impl<R: Serialize> Measured<SnapshotRecord<R>> {
    /// `None` for a row that alone is larger than `most`.
    pub(crate) fn new(value: SnapshotRecord<R>, most: usize) -> Result<Option<Self>> {
        match json_size(&value.record, most) {
            Ok(bytes) => Ok(Some(Self { value, bytes })),
            Err(JsonSizeError::LimitExceeded) => Ok(None),
            Err(JsonSizeError::Serialization) => Err(invalid_source()),
        }
    }
}

pub struct SnapshotBuffer<R> {
    rows: VecDeque<Measured<SnapshotRecord<R>>>,
    budget: CollectionBudget,
    payload_bytes: usize,
}

impl<R: Serialize> SnapshotBuffer<R> {
    pub fn new(rows: Vec<SnapshotRecord<R>>, budget: &CollectionBudget) -> Result<Self> {
        budget.validate()?;
        if rows.len() > budget.max_snapshot_rows as usize {
            return Err(CollectionStop::RowLimit.error());
        }
        let mut remaining = budget.total_bytes as usize;
        let mut measured = VecDeque::with_capacity(rows.len());
        for row in rows {
            let row = Measured::new(row, remaining)?.ok_or_else(|| CollectionStop::ByteLimit.error())?;
            remaining -= row.bytes;
            measured.push_back(row);
        }
        Ok(Self::of(measured, budget))
    }
}

impl<R> SnapshotBuffer<R> {
    /// The caller has made sure that these rows fit into the snapshot.
    pub(crate) fn of(rows: VecDeque<Measured<SnapshotRecord<R>>>, budget: &CollectionBudget) -> Self {
        let payload_bytes = rows.iter().map(|row| row.bytes).sum();
        Self { rows, budget: budget.clone(), payload_bytes }
    }

    /// The caller has made sure that these rows fit as well.
    pub(crate) fn extend(&mut self, rows: impl IntoIterator<Item = Measured<SnapshotRecord<R>>>) {
        for row in rows {
            self.payload_bytes += row.bytes;
            self.rows.push_back(row);
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    fn page(&self) -> Result<(usize, usize)> {
        RecordEnvelope::default().page(&self.budget, self.rows.iter().map(|row| Ok(row.bytes)))
    }

    /// Whether no other row fits on the next page.
    pub(crate) fn has_full_page(&self) -> bool {
        self.page().is_ok_and(|(rows, bytes)| {
            rows < self.rows.len() || rows == self.budget.page_rows as usize || bytes < RecordEnvelope::default().0
        })
    }

    /// Sum of native payloads at admission, before reserving each exported record's envelope.
    pub fn payload_bytes(&self) -> usize {
        self.payload_bytes
    }

    pub fn next_batch(&mut self) -> Result<ReadBatch<SnapshotRecord<R>>> {
        let (count, _) = self.page()?;
        if count == 0 && !self.rows.is_empty() {
            return Err(CollectionStop::ByteLimit.error());
        }
        let rows = self.rows.drain(..count).map(|row| row.value).collect();
        Ok(ReadBatch { rows, complete: self.rows.is_empty() })
    }
}

pub struct FrozenStream<R> {
    envelope: RecordEnvelope,
    records: VecDeque<R>,
    /// A page may end before a measured record. Retain its charge for the next page or retry.
    measured: VecDeque<usize>,
    position: usize,
    finished: bool,
}

impl<R> FrozenStream<R> {
    pub fn new(records: Vec<R>) -> Self {
        Self::with_envelope(records, RecordEnvelope::default())
    }

    pub(crate) fn with_envelope(records: Vec<R>, envelope: RecordEnvelope) -> Self {
        Self { envelope, records: records.into(), measured: VecDeque::new(), position: 0, finished: false }
    }

    pub(crate) fn push(&mut self, record: R) {
        self.records.push_back(record);
    }

    pub fn is_drained(&self) -> bool {
        self.finished
    }
}

impl<R: Serialize> FrozenStream<R> {
    pub fn page(&mut self, cursor: Option<&str>, budget: &CollectionBudget) -> Result<CollectionReadFields<R, String>> {
        let expected = (self.position > 0).then(|| self.position.to_string());
        if self.finished || cursor != expected.as_deref() {
            return Err(invalid_source());
        }
        self.next_page(budget)
    }

    pub(crate) fn next_page(&mut self, budget: &CollectionBudget) -> Result<CollectionReadFields<R, String>> {
        budget.validate()?;
        let sizes = self.records.iter().enumerate().map(|(index, record)| {
            if let Some(size) = self.measured.get(index) {
                return Ok(*size);
            }
            let size = json_size(record, budget.page_bytes as usize)?;
            self.measured.push_back(size);
            Ok(size)
        });
        let (count, _) = self.envelope.page(budget, sizes)?;
        if count == 0 && !self.records.is_empty() {
            return Ok(CollectionReadFields::Stopped(CollectionStop::ByteLimit));
        }
        self.measured.drain(..count);
        let records = self.records.drain(..count).collect();
        self.position += count;
        self.finished = self.records.is_empty();
        Ok(CollectionReadFields::Page { records, next_cursor: (!self.finished).then(|| self.position.to_string()) })
    }
}

#[cfg(test)]
mod tests;
