//! Paging over bounded native records. The driver owns native completion independently of page delivery.
use crate::{ReadBatch, capture::invalid_source};
use culprit_model::{ErrorCode, Result, error_detail::CollectionStop};
use culprit_protocol::{CollectionBudget, CollectionReadFields, NativeReadContext, TelemetryStream};
use serde::Serialize;
use std::collections::VecDeque;
/// Bytes reserved for the exported record envelope in addition to the serialized native record.
#[derive(Clone, Copy)]
pub struct RecordEnvelope(usize);

impl RecordEnvelope {
    pub const fn new(bytes: usize) -> Self {
        Self(bytes)
    }

    fn encoded_size(self, record: &impl Serialize) -> Result<usize> {
        serde_json::to_vec(record).map_err(|_| invalid_source())?.len().checked_add(self.0).ok_or_else(invalid_source)
    }
}
impl Default for RecordEnvelope {
    fn default() -> Self {
        Self(1024)
    }
}

pub struct SnapshotBuffer<R> {
    rows: VecDeque<SnapshotRecord<R>>,
    budget: CollectionBudget,
}
impl<R: Serialize> SnapshotBuffer<R> {
    pub fn new(rows: Vec<SnapshotRecord<R>>, budget: &CollectionBudget) -> Result<Self> {
        budget.validate()?;
        if rows.len() > budget.max_snapshot_rows as usize {
            return Err(CollectionStop::RowLimit.error());
        }
        let bytes = rows.iter().try_fold(0usize, |sum, row| {
            serde_json::to_vec(&row.record)
                .ok()
                .and_then(|bytes| sum.checked_add(bytes.len()))
                .ok_or_else(invalid_source)
        })?;
        if bytes > budget.total_bytes as usize {
            return Err(CollectionStop::ByteLimit.error());
        }
        Ok(Self { rows: rows.into(), budget: budget.clone() })
    }
    pub fn next_batch(&mut self) -> Result<ReadBatch<SnapshotRecord<R>>> {
        let mut rows = vec![];
        let mut bytes = 0usize;
        while rows.len() < self.budget.page_rows as usize {
            let Some(next) = self.rows.front() else {
                break;
            };
            let size = RecordEnvelope::default().encoded_size(&next.record)?;
            if bytes + size > self.budget.page_bytes as usize {
                if rows.is_empty() {
                    return Err(CollectionStop::ByteLimit.error());
                }
                break;
            }
            bytes += size;
            rows.push(self.rows.pop_front().ok_or_else(invalid_source)?);
        }
        Ok(ReadBatch { rows, complete: self.rows.is_empty() })
    }
}

pub struct FrozenStream<R> {
    envelope: RecordEnvelope,
    stream: TelemetryStream,
    records: Vec<R>,
    position: usize,
    finished: bool,
}
impl<R: Clone + Serialize> FrozenStream<R> {
    pub fn new(stream: TelemetryStream, records: Vec<R>) -> Self {
        Self::with_envelope(stream, records, RecordEnvelope::default())
    }
    pub fn with_envelope(stream: TelemetryStream, records: Vec<R>, envelope: RecordEnvelope) -> Self {
        Self { envelope, stream, records, position: 0, finished: false }
    }
    pub fn stream(&self) -> TelemetryStream {
        self.stream
    }

    pub fn push(&mut self, record: R) {
        self.records.push(record);
    }

    pub fn is_drained(&self) -> bool {
        self.finished
    }

    pub fn page(&mut self, cursor: Option<&str>, budget: &CollectionBudget) -> Result<CollectionReadFields<R, String>> {
        let expected = (self.position > 0).then(|| self.position.to_string());
        if self.finished || cursor != expected.as_deref() {
            return Err(invalid_source());
        }
        let mut records = Vec::new();
        let mut bytes = 0;
        for record in self.records.iter().skip(self.position).take(budget.page_rows as usize) {
            let size = self.envelope.encoded_size(record)?;
            if size > budget.page_bytes as usize - bytes {
                if records.is_empty() {
                    return Ok(CollectionReadFields::Stopped(CollectionStop::ByteLimit));
                }
                break;
            }
            bytes += size;
            records.push(record.clone());
        }
        self.position += records.len();
        self.finished = self.position == self.records.len();
        Ok(CollectionReadFields::Page { records, next_cursor: (!self.finished).then(|| self.position.to_string()) })
    }
}

#[derive(Clone)]
pub struct SnapshotRecord<R> {
    pub source: String,
    pub record: R,
    pub complete_scope: bool,
}
pub enum SnapshotScope {
    Available { source: String, complete: bool, error_code: Option<ErrorCode> },
    NotApplicable { source: String },
    Unavailable { source: String, error_code: ErrorCode },
}
impl SnapshotScope {
    pub fn complete(source: impl Into<String>) -> Self {
        Self::Available { source: source.into(), complete: true, error_code: None }
    }
    pub fn source(&self) -> &str {
        match self {
            Self::Available { source, .. } | Self::NotApplicable { source } | Self::Unavailable { source, .. } => {
                source
            }
        }
    }
}
pub struct SnapshotRecheck<S> {
    pub unchanged: bool,
    pub observed_until: String,
    /// Final native owner for a declared ordinary acquisition, SourceRead or explicitly supported local catalog.
    /// It never supplies a global data namespace or a historical executor.
    pub execution: Option<Box<NativeReadContext>>,
    pub settings_context: Option<S>,
    pub scopes: Vec<SnapshotScope>,
}

#[cfg(test)]
mod tests {
    use super::{
        CollectionBudget, CollectionReadFields, CollectionStop, FrozenStream, SnapshotBuffer, SnapshotRecord,
        TelemetryStream,
    };

    #[test]
    fn typed_frozen_and_paged_records_use_the_same_encoded_row_charge() {
        let budget = CollectionBudget { page_rows: 1, page_bytes: 1040, ..Default::default() };
        let mut frozen = FrozenStream::new(TelemetryStream::ActivityObservations, vec![1_u32, 2]);
        let record = |record| SnapshotRecord { source: "fixture".into(), record, complete_scope: true };
        let mut paged = SnapshotBuffer::new(vec![record(1_u32), record(2)], &budget).unwrap();
        for (cursor, expected) in [(None, 1_u32), (Some("1"), 2)] {
            let CollectionReadFields::Page { records, next_cursor } = frozen.page(cursor, &budget).unwrap() else {
                panic!("expected a page")
            };
            let batch = paged.next_batch().unwrap();
            assert_eq!(records, [expected]);
            assert_eq!(batch.rows[0].record, expected);
            assert_eq!(batch.complete, next_cursor.is_none());
        }
        assert!(frozen.is_drained());

        let budget = CollectionBudget { page_bytes: 1024, ..budget };
        let mut frozen = FrozenStream::new(TelemetryStream::ActivityObservations, vec![1_u32]);
        assert!(matches!(
            frozen.page(None, &budget).unwrap(),
            CollectionReadFields::Stopped(CollectionStop::ByteLimit)
        ));
        assert!(!frozen.is_drained());
        let mut paged = SnapshotBuffer::new(vec![record(1)], &budget).unwrap();
        assert!(
            matches!(paged.next_batch(), Err(err) if CollectionStop::from_error(&err) == CollectionStop::ByteLimit)
        );
    }
}
