//! Paging over bounded native records. The driver owns native completion independently of page delivery.
use crate::{ReadBatch, capture::invalid_source};
use culprit_model::{
    Result,
    error_detail::CollectionStop,
    serialization::{JsonSizeError, json_size},
};
use culprit_protocol::{CollectionBudget, CollectionReadFields, SnapshotRecord, TelemetryStream};
use serde::Serialize;
use std::collections::VecDeque;

/// Bytes reserved for the exported record envelope in addition to the serialized native record.
#[derive(Clone, Copy)]
pub struct RecordEnvelope(usize);

impl RecordEnvelope {
    pub const fn new(bytes: usize) -> Self {
        Self(bytes)
    }

    /// Select a prefix before moving any records. A malformed record cannot consume an earlier good row.
    fn page_len(
        self,
        budget: &CollectionBudget,
        sizes: impl Iterator<Item = std::result::Result<usize, JsonSizeError>>,
    ) -> Result<usize> {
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
        Ok(count)
    }
}

impl Default for RecordEnvelope {
    fn default() -> Self {
        Self(1024)
    }
}

struct Measured<R> {
    value: R,
    bytes: usize,
}

pub struct SnapshotBuffer<R> {
    rows: VecDeque<Measured<SnapshotRecord<R>>>,
    budget: CollectionBudget,
    payload_bytes: usize,
}

impl<R: Serialize> SnapshotBuffer<R> {
    pub fn new(rows: Vec<SnapshotRecord<R>>, budget: &CollectionBudget) -> Result<Self> {
        budget.validate()?;
        Self::measure(rows.into_iter().map(Ok), budget, budget.total_bytes as usize)
    }

    pub(super) fn measure(
        rows: impl ExactSizeIterator<Item = Result<SnapshotRecord<R>>>,
        budget: &CollectionBudget,
        remaining: usize,
    ) -> Result<Self> {
        if rows.len() > budget.max_snapshot_rows as usize {
            return Err(CollectionStop::RowLimit.error());
        }
        let mut measured = VecDeque::with_capacity(rows.len());
        let mut payload_bytes = 0;
        for row in rows {
            let row = row?;
            let bytes = json_size(&row.record, remaining - payload_bytes).map_err(|error| match error {
                JsonSizeError::LimitExceeded => CollectionStop::ByteLimit.error(),
                JsonSizeError::Serialization => invalid_source(),
            })?;
            payload_bytes += bytes;
            measured.push_back(Measured { value: row, bytes });
        }
        Ok(Self { rows: measured, budget: budget.clone(), payload_bytes })
    }
}

impl<R> SnapshotBuffer<R> {
    /// Sum of native payloads at admission, before reserving each exported record's envelope.
    pub fn payload_bytes(&self) -> usize {
        self.payload_bytes
    }

    pub fn next_batch(&mut self) -> Result<ReadBatch<SnapshotRecord<R>>> {
        let count = RecordEnvelope::default().page_len(&self.budget, self.rows.iter().map(|row| Ok(row.bytes)))?;
        if count == 0 && !self.rows.is_empty() {
            return Err(CollectionStop::ByteLimit.error());
        }
        let rows = self.rows.drain(..count).map(|row| row.value).collect();
        Ok(ReadBatch { rows, complete: self.rows.is_empty() })
    }
}

pub struct FrozenStream<R> {
    envelope: RecordEnvelope,
    stream: TelemetryStream,
    records: VecDeque<R>,
    /// A page may end before a measured record. Retain its charge for the next page or retry.
    measured: VecDeque<usize>,
    position: usize,
    finished: bool,
}

impl<R> FrozenStream<R> {
    pub fn new(stream: TelemetryStream, records: Vec<R>) -> Self {
        Self::with_envelope(stream, records, RecordEnvelope::default())
    }

    pub fn with_envelope(stream: TelemetryStream, records: Vec<R>, envelope: RecordEnvelope) -> Self {
        Self { envelope, stream, records: records.into(), measured: VecDeque::new(), position: 0, finished: false }
    }

    pub fn stream(&self) -> TelemetryStream {
        self.stream
    }

    pub fn push(&mut self, record: R) {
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
        budget.validate()?;
        let sizes = self.records.iter().enumerate().map(|(index, record)| {
            if let Some(size) = self.measured.get(index) {
                return Ok(*size);
            }
            let size = json_size(record, budget.page_bytes as usize)?;
            self.measured.push_back(size);
            Ok(size)
        });
        let count = self.envelope.page_len(budget, sizes)?;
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
