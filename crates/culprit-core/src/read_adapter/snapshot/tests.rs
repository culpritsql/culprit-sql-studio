//! Every provider uses this lifecycle; native fixtures separately prove protocol completion and source semantics.
use super::{
    BuiltinCaptureFiles, CaptureSource, CollectionDescription, CollectionRead, CollectionRequest, CollectionSelection,
    NativeSettingsContext, PagedSnapshotDescription, ReadWorkMetrics, Result, SnapshotDataset, SnapshotRecheck,
    SnapshotRecord, SnapshotSource, SourceCompletion, SourceObservation, TelemetryRecord, invalid_source,
};
use culprit_model::ErrorCode;
use culprit_model::{MeasurementScope, coverage::SourceState, identity::DatabaseIdentity};
use culprit_model::{
    error_detail::CollectionStop,
    identity::NativeIdentity,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    time::SourceContinuity,
};
use culprit_protocol::SnapshotScope;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourcePartition, SourceShutdown, TelemetryStream};
use culprit_read::{NativePagedCapture, PageBinding, ReadBatch, SnapshotBuffer};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

const FROM: &str = "2026-11-01T00:00:00Z";
const UNTIL: &str = "2026-11-01T00:00:01Z";
const STREAM: TelemetryStream = TelemetryStream::OperationalSamples;

struct Row {
    value: u64,
    source: &'static str,
    complete_scope: bool,
}
fn row(value: u64) -> Row {
    Row { value, source: "fixture", complete_scope: true }
}
fn batch(values: &[u64], complete: bool) -> Result<ReadBatch<Row>> {
    Ok(ReadBatch { rows: values.iter().copied().map(row).collect(), complete })
}
struct Reader {
    calls: Arc<Mutex<Vec<&'static str>>>,
    batches: VecDeque<Result<ReadBatch<Row>>>,
    scopes: Vec<SnapshotScope>,
    changed: bool,
    expired: AtomicBool,
    expire_during_recheck: bool,
    block_begin: bool,
    shutdown: SourceShutdown,
}
impl Reader {
    fn new(batches: impl IntoIterator<Item = Result<ReadBatch<Row>>>) -> Self {
        Self {
            calls: Arc::default(),
            batches: batches.into_iter().collect(),
            scopes: vec![SnapshotScope::complete("fixture")],
            changed: false,
            expired: AtomicBool::new(false),
            expire_during_recheck: false,
            block_begin: false,
            shutdown: SourceShutdown::Quiescent,
        }
    }
    fn called(&self, name: &'static str) {
        self.calls.lock().unwrap().push(name);
    }
}
struct CounterBinding;

impl PageBinding<BuiltinCaptureFiles, Reader> for CounterBinding {
    fn description(&self, header: &CollectionDescription) -> Result<CollectionDescription> {
        Ok(header.clone())
    }

    fn record(&self, row: Row, _: &CollectionDescription, _: &CollectionDescription) -> Result<SnapshotRecord> {
        let counters = NativeCounterSet {
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
            identity: NativeIdentity::new(row.value.to_string()),
            scope: MeasurementScope::Database,
            counters: vec![NativeCounterSample::gauge(
                "count",
                row.value,
                CounterUnit::Count,
                MeasurementScope::Database,
                "fixture",
                "count",
            )],
            properties: BTreeMap::new(),
        };
        Ok(SnapshotRecord {
            source: row.source.into(),
            complete_scope: row.complete_scope,
            record: TelemetryRecord::Operational(crate::Observation::sample(
                row.source,
                counters.key()?,
                crate::ObservationBody::CounterSet(Box::new(counters)),
            )),
        })
    }
}

#[async_trait::async_trait]
impl NativePagedCapture for Reader {
    type Header = CollectionDescription;
    type Settings = NativeSettingsContext;
    type Work = ReadWorkMetrics;
    type Row = Row;
    async fn describe(&mut self) -> Result<CollectionDescription> {
        self.called("describe");
        Ok(CollectionDescription {
            partition: culprit_protocol::SourcePartition::Target,
            target: DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::POSTGRES,
                "fixture",
                "fixture.invalid",
                5432,
                None,
            )
            .into(),
            source: "scripted-native-source".into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::paged(PagedSnapshotDescription {
                dataset: SnapshotDataset::Operational,
                observed_from: FROM.into(),
                sources: vec!["fixture".into()],
            }),
        })
    }
    async fn begin(&mut self) -> Result<()> {
        self.called("begin");
        if self.block_begin {
            std::future::pending::<()>().await;
        }
        Ok(())
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<Row>> {
        self.called("next");
        self.batches.pop_front().expect("the script must declare every native batch")
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck> {
        self.called("recheck");
        if self.expire_during_recheck {
            self.expired.store(true, Ordering::Release);
        }
        Ok(SnapshotRecheck {
            settings_context: None,
            execution: None,
            unchanged: !self.changed,
            observed_until: UNTIL.into(),
            scopes: std::mem::take(&mut self.scopes),
        })
    }
    fn check_lifetime(&self) -> Result<()> {
        if self.expired.load(Ordering::Acquire) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }
    fn query_count(&self) -> u32 {
        0
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        self.called("close");
        self.shutdown
    }
}
fn request() -> CollectionRequest {
    CollectionRequest {
        subject: culprit_protocol::CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget { page_rows: 1, max_snapshot_rows: 2, ..Default::default() },
    }
}
fn source(reader: Reader) -> SnapshotSource<Reader, CounterBinding> {
    SnapshotSource::new(reader, CounterBinding, &request()).unwrap()
}
async fn read_empty(source: &mut SnapshotSource<Reader, CounterBinding>) {
    source.describe().await.unwrap();
    assert!(matches!(source.read_page(STREAM, None).await.unwrap(), CollectionRead::Page { next_cursor: None, .. }));
}

#[tokio::test]
async fn construction_is_offline_and_finish_requires_native_eof_before_recheck() {
    let reader = Reader::new([batch(&[u64::MAX], false), batch(&[9_007_199_254_740_993], true)]);
    let calls = reader.calls.clone();
    let mut source = source(reader);
    assert!(calls.lock().unwrap().is_empty());
    source.describe().await.unwrap();
    assert_eq!(*calls.lock().unwrap(), ["describe"]);
    let CollectionRead::Page { records, next_cursor } = source.read_page(STREAM, None).await.unwrap() else { panic!() };
    assert_eq!(next_cursor.as_deref(), Some("1"));
    assert!(serde_json::to_string(&records).unwrap().contains(&u64::MAX.to_string()));
    let CollectionRead::Page { records, next_cursor } = source.read_page(STREAM, Some("1")).await.unwrap() else {
        panic!()
    };
    assert!(next_cursor.is_none());
    assert!(serde_json::to_string(&records).unwrap().contains("9007199254740993"));
    let SourceCompletion::Snapshot { snapshot: completion, header: None } = source.finish().await.unwrap() else {
        panic!()
    };
    assert_eq!(completion.records, 2);
    assert_eq!(completion.sources[0].records, 2);
    assert_eq!(*calls.lock().unwrap(), ["describe", "begin", "next", "next", "recheck"]);
    assert!(source.finish().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn an_empty_complete_source_is_distinct_from_not_applicable() {
    for scope in [SnapshotScope::complete("fixture"), SnapshotScope::NotApplicable { source: "fixture".into() }] {
        let expected = if matches!(scope, SnapshotScope::NotApplicable { .. }) {
            SourceState::NotApplicable
        } else {
            SourceState::Empty
        };
        let mut reader = Reader::new([batch(&[], true)]);
        reader.scopes = vec![scope];
        let mut source = source(reader);
        read_empty(&mut source).await;
        let SourceCompletion::Snapshot { snapshot: completion, header: None } = source.finish().await.unwrap() else {
            panic!()
        };
        assert_eq!(completion.sources[0].state, expected);
        assert_eq!(completion.records, 0);
    }
}

#[tokio::test]
async fn losing_the_session_before_the_first_page_never_starts_native_work() {
    let mut source = source(Reader::new([batch(&[], true)]));
    source.describe().await.unwrap();
    source.reader().expired.store(true, Ordering::Release);
    let error = source.read_page(STREAM, None).await.err().expect("expired session");
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(*source.reader().calls.lock().unwrap(), ["describe"]);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn an_expired_drained_session_cannot_request_a_final_native_witness() {
    let mut source = source(Reader::new([batch(&[], true)]));
    read_empty(&mut source).await;
    source.reader().expired.store(true, Ordering::Release);
    let error = source.finish().await.err().expect("expired session");
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert!(!source.reader().calls.lock().unwrap().contains(&"recheck"));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn losing_the_session_during_verification_withholds_the_provisional_rows() {
    let mut reader = Reader::new([batch(&[1], true)]);
    reader.expire_during_recheck = true;
    let mut source = source(reader);
    source.describe().await.unwrap();
    source.read_page(STREAM, None).await.unwrap();
    let error = source.finish().await.err().expect("expired while reading the final header");
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert!(source.finish().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn invalid_cursors_and_streams_never_start_or_replace_native_work() {
    for (stream, cursor) in [(STREAM, Some("1")), (TelemetryStream::SettingObservations, None)] {
        let mut source = source(Reader::new([]));
        source.describe().await.unwrap();
        assert!(source.read_page(stream, cursor).await.is_err());
        assert_eq!(*source.reader().calls.lock().unwrap(), ["describe"]);
        assert!(source.read_page(STREAM, None).await.is_err());
    }
    let mut source = source(Reader::new([batch(&[1], false)]));
    source.describe().await.unwrap();
    source.read_page(STREAM, None).await.unwrap();
    assert!(source.read_page(STREAM, None).await.is_err());
    assert!(source.finish().await.is_err());
}

#[tokio::test]
async fn a_late_native_error_keeps_earlier_pages_provisional_and_preserves_shutdown_uncertainty() {
    let mut reader = Reader::new([batch(&[1], false), Err(invalid_source())]);
    reader.shutdown = SourceShutdown::Unconfirmed;
    let mut source = source(reader);
    source.describe().await.unwrap();
    source.read_page(STREAM, None).await.unwrap();
    assert!(source.read_page(STREAM, Some("1")).await.is_err());
    assert!(source.finish().await.is_err());
    assert!(!source.reader().calls.lock().unwrap().contains(&"recheck"));
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert!(source.describe().await.is_err());
}

#[tokio::test]
async fn total_row_limits_are_independent_of_native_page_boundaries() {
    let mut source = source(Reader::new([batch(&[1], false), batch(&[2], false), batch(&[3], true)]));
    source.describe().await.unwrap();
    source.read_page(STREAM, None).await.unwrap();
    source.read_page(STREAM, Some("1")).await.unwrap();
    let error = source.read_page(STREAM, Some("2")).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::RowLimit);
    assert!(source.finish().await.is_err());
}

#[tokio::test]
async fn final_identity_changes_invalidate_the_observation() {
    let mut reader = Reader::new([batch(&[], true)]);
    reader.changed = true;
    let mut source = source(reader);
    read_empty(&mut source).await;
    assert!(matches!(source.finish().await.unwrap(), SourceCompletion::Changed));
}

#[tokio::test]
async fn unavailable_sources_are_explicit_and_cannot_hide_observed_rows() {
    let mut reader = Reader::new([batch(&[], true)]);
    reader.scopes =
        vec![SnapshotScope::Unavailable { source: "fixture".into(), error_code: ErrorCode::PermissionDenied }];
    let mut empty = source(reader);
    read_empty(&mut empty).await;
    let SourceCompletion::Snapshot { snapshot: completion, header: None } = empty.finish().await.unwrap() else {
        panic!()
    };
    assert_eq!(completion.sources[0].state, SourceState::Unavailable);
    assert_eq!(completion.sources[0].error_code, Some(ErrorCode::PermissionDenied));
    assert!(!completion.sources[0].complete_scope);

    let mut reader = Reader::new([batch(&[1], true)]);
    reader.scopes =
        vec![SnapshotScope::Unavailable { source: "fixture".into(), error_code: ErrorCode::PermissionDenied }];
    let mut observed = source(reader);
    read_empty(&mut observed).await;
    assert!(observed.finish().await.is_err());
}

#[tokio::test]
async fn undeclared_native_sources_and_duplicate_completion_sources_cannot_publish() {
    let mut unexpected = row(1);
    unexpected.source = "unexpected";
    let mut source = source(Reader::new([Ok(ReadBatch { rows: vec![unexpected], complete: true })]));
    source.describe().await.unwrap();
    assert!(source.read_page(STREAM, None).await.is_err());
    assert!(source.finish().await.is_err());
    let mut reader = Reader::new([batch(&[], true)]);
    reader.scopes.push(SnapshotScope::complete("fixture"));
    let mut duplicate = SnapshotSource::new(reader, CounterBinding, &request()).unwrap();
    read_empty(&mut duplicate).await;
    assert!(duplicate.finish().await.is_err());
}

#[tokio::test]
async fn partial_native_scope_survives_an_otherwise_successful_read() {
    let mut partial = row(1);
    partial.complete_scope = false;
    let mut source = source(Reader::new([Ok(ReadBatch { rows: vec![partial], complete: true })]));
    source.describe().await.unwrap();
    source.read_page(STREAM, None).await.unwrap();
    let SourceCompletion::Snapshot { snapshot: completion, header: None } = source.finish().await.unwrap() else {
        panic!()
    };
    assert_eq!(completion.sources[0].state, SourceState::Partial);
    assert!(!completion.sources[0].complete_scope);
}

#[tokio::test]
async fn dropping_a_pending_read_cannot_admit_another_read() {
    let mut reader = Reader::new([]);
    reader.block_begin = true;
    reader.shutdown = SourceShutdown::Unconfirmed;
    let mut source = source(reader);
    source.describe().await.unwrap();
    {
        let read = source.read_page(STREAM, None);
        tokio::pin!(read);
        assert!(futures_util::poll!(&mut read).is_pending());
    }
    assert!(source.read_page(STREAM, None).await.is_err());
    assert!(source.finish().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(*source.reader().calls.lock().unwrap(), ["describe", "begin", "close"]);
}

#[tokio::test]
async fn materialized_native_rows_honor_page_rows_and_single_record_byte_limits() {
    let mut reader = Reader::new([]);
    let description = reader.describe().await.unwrap();
    let records = (0..3).map(|n| CounterBinding.record(row(n), &description, &description).unwrap()).collect();
    let mut buffer = SnapshotBuffer::new(records, &CollectionBudget { page_rows: 1, ..Default::default() }).unwrap();
    for index in 0..3 {
        let batch = buffer.next_batch().unwrap();
        assert_eq!(batch.rows.len(), 1);
        assert_eq!(batch.complete, index == 2);
    }
    let record = CounterBinding.record(row(1), &description, &description).unwrap();
    let mut buffer =
        SnapshotBuffer::new(vec![record], &CollectionBudget { page_bytes: 1024, ..Default::default() }).unwrap();
    assert_eq!(CollectionStop::from_error(&buffer.next_batch().err().unwrap()), CollectionStop::ByteLimit);
}

#[cfg(test)]
mod acquisition;

#[tokio::test]
async fn one_native_batch_keeps_emitted_cursors_until_all_sized_records_are_delivered() {
    let reader = Reader::new([batch(&[1, 2], true)]);
    let calls = reader.calls.clone();
    let mut source = source(reader);
    source.describe().await.unwrap();
    let CollectionRead::Page { records, next_cursor } = source.read_page(STREAM, None).await.unwrap() else { panic!() };
    assert_eq!(records.len(), 1);
    assert_eq!(next_cursor.as_deref(), Some("1"));
    assert!(source.finish().await.is_err(), "native EOF cannot skip buffered records");
    assert_eq!(*calls.lock().unwrap(), ["describe", "begin", "next"]);
    let CollectionRead::Page { records, next_cursor } = source.read_page(STREAM, Some("1")).await.unwrap() else {
        panic!()
    };
    assert_eq!(records.len(), 1);
    assert_eq!(next_cursor, None);
    let SourceCompletion::Snapshot { snapshot: completed, header: None } = source.finish().await.unwrap() else {
        panic!()
    };
    assert_eq!(completed.records, 2);
    assert_eq!(completed.sources[0].records, 2);
    assert_eq!(*calls.lock().unwrap(), ["describe", "begin", "next", "recheck"]);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
