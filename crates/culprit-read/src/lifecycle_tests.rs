//! Portable lifecycle tests for `FrozenSource`, `SnapshotSource`, `HistorySource`, `RecordEnvelope`,
//! `NativeProfileGuard`, `bind_profiled_source`, and `SettledSession` without `culprit-core`.
use crate::{
    FrozenBinding, FrozenDomain, FrozenObservation, FrozenSource, HistoryBinding, HistorySource, NativeFrozenCapture,
    NativeHistoryCapture, NativePagedCapture, NativeProfileApproval, NativeProfileGuard, PageBinding, ProfileDomain,
    ReadBatch, SettingsBinding, SettledSession, SnapshotDomain, SnapshotSource, WholeRead, bind_profiled_source,
    confirm_shutdown, invalid_source, read_whole, with_declared_rights,
};
use culprit_model::{
    CaptureIdentity, DatabaseIdentity, Engine, EngineId, EngineOwners, ErrorDetail, NativeIdentity, OwnerVisitor,
    OwnerWalkResult, Result, StateSourceCoverage,
    coverage::UnplacedAnswer,
    error::{ReadInterval, ReadStep, StoppedRead},
    error_detail::CollectionStop,
    identity::{SharedResourceIdentity, SharedResourceKind},
};
use culprit_protocol::{
    CaptureExport, CaptureSource, CollectionBudget, CollectionReadFields, CollectionTarget, ExportedRecord,
    NativeReadContext, NativeRecordIdentity, PagedSnapshotDescription, RetainedRecord, SnapshotRecheck, SnapshotRecord,
    SnapshotScope, SnapshotStreams, SourceDomain, SourcePartition, SourceShutdown, StateSnapshotDescription,
    TelemetryStream, batch_id, collector_fleet::MissingIdentity,
};
use serde::Serialize;
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
};

const STREAM_A: TelemetryStream = TelemetryStream::OperationalSamples;
const STREAM_B: TelemetryStream = TelemetryStream::SettingObservations;
const FROM: &str = "2026-11-01T00:00:00Z";
const UNTIL: &str = "2026-11-01T00:00:02Z";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
struct TestDataset;

impl SnapshotStreams for TestDataset {
    fn snapshot_streams(&self) -> &'static [TelemetryStream] {
        &[STREAM_A]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TestRequest {
    streams: &'static [TelemetryStream],
    budget: CollectionBudget,
    question: Option<u8>,
}

impl Default for TestRequest {
    fn default() -> Self {
        Self { streams: &[STREAM_A], budget: CollectionBudget::default(), question: None }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TestDescription {
    source: String,
    execution: NativeReadContext,
    declaration: Option<PagedSnapshotDescription<TestDataset>>,
    unplaced: Option<UnplacedAnswer>,
}

impl EngineOwners<EngineId> for TestDescription {
    fn visit_engine_owners(&self, _: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct TestRow {
    stream: TelemetryStream,
    source: String,
    key: String,
    payload: String,
    valid: bool,
}

impl TestRow {
    fn sample(key: impl Into<String>, payload: impl Into<String>) -> Self {
        Self { stream: STREAM_A, source: "fixture".into(), key: key.into(), payload: payload.into(), valid: true }
    }
}

impl EngineOwners<EngineId> for TestRow {
    fn visit_engine_owners(&self, _: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        Ok(())
    }
}

impl CaptureExport for TestRow {
    type Source = TestDescription;

    fn export(_: &Self::Source, capture: &CaptureIdentity, record: Self) -> Result<ExportedRecord<Self>> {
        Ok(ExportedRecord {
            format_version: culprit_protocol::EXPORT_FORMAT_VERSION,
            representation_version: culprit_protocol::REPRESENTATION_VERSION,
            capture: capture.clone(),
            batch_id: batch_id(&capture.observation_id, record.stream)?,
            record_id: Some(record.key.clone().into()),
            record,
        })
    }

    fn export_in(
        source: &Self::Source,
        capture: &CaptureIdentity,
        record: Self,
        _: Engine,
    ) -> Result<ExportedRecord<Self>> {
        Self::export(source, capture, record)
    }
}

impl RetainedRecord for TestRow {
    fn receipt_scope_id(source: &Self::Source) -> Result<String> {
        Ok(source.source.clone())
    }

    fn declared_population(_: &Self::Source) -> Option<culprit_protocol::captured_snapshot::CapturedStreamRows> {
        None
    }

    fn source_owner(_: &Self::Source) -> EngineId {
        EngineId::from_static("postgres")
    }

    fn stream(&self) -> TelemetryStream {
        self.stream
    }

    fn native_identity(&self) -> NativeRecordIdentity {
        NativeRecordIdentity::QueryDefinition(self.key.clone())
    }

    fn is_valid(&self) -> bool {
        self.valid
    }

    fn measurement_references_resolved(&self) -> Option<bool> {
        None
    }

    fn validate_retained(&self, _: &Self::Source) -> Result<()> {
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TestCompletion {
    Verified(Option<NativeReadContext>),
    Snapshot {
        snapshot: StateSnapshotDescription<TestDataset>,
        execution: Option<NativeReadContext>,
        settings: Option<String>,
    },
    Changed,
}

struct TestDomain;

impl SourceDomain for TestDomain {
    type Request = TestRequest;
    type Description = TestDescription;
    type Row = TestRow;
    type ReadMetrics = u32;
    type Completion = TestCompletion;

    fn budget(request: &Self::Request) -> &CollectionBudget {
        &request.budget
    }

    fn validate_request(request: &Self::Request) -> Result<()> {
        request.budget.validate()
    }

    fn interval(_: &Self::Request) -> Option<ReadInterval> {
        None
    }
    fn source_streams(request: &Self::Request) -> &'static [TelemetryStream] {
        request.streams
    }

    fn describe(_: &Self::Request, description: &Self::Description) -> Result<()> {
        (!description.source.is_empty()).then_some(()).ok_or_else(invalid_source)
    }
}

impl FrozenDomain for TestDomain {
    fn frozen_completion(description: Self::Description, unchanged: bool) -> Self::Completion {
        if unchanged {
            let mut verified = description.execution;
            verified.observed_until = UNTIL.into();
            TestCompletion::Verified(Some(verified))
        } else {
            TestCompletion::Changed
        }
    }
}

impl SnapshotDomain for TestDomain {
    type Dataset = TestDataset;
    type Question = u8;
    type Settings = String;

    fn snapshot_question(request: &Self::Request) -> Result<Option<u8>> {
        Ok(request.question)
    }

    fn declaration(description: &Self::Description) -> Option<&PagedSnapshotDescription<TestDataset>> {
        description.declaration.as_ref()
    }

    fn snapshot_source(record: &Self::Row) -> Option<&str> {
        Some(&record.source)
    }

    fn changed() -> Self::Completion {
        TestCompletion::Changed
    }

    fn finish_page(
        _: Self::Description,
        snapshot: StateSnapshotDescription<TestDataset>,
        execution: Option<Box<NativeReadContext>>,
        settings: Option<String>,
    ) -> Result<Self::Completion> {
        Ok(TestCompletion::Snapshot { snapshot, execution: execution.map(|ctx| *ctx), settings })
    }
}

impl ProfileDomain for TestDomain {
    fn original_execution(
        description: &Self::Description,
        bound: Option<&NativeReadContext>,
    ) -> Result<NativeReadContext> {
        let mut execution = description.execution.clone();
        if execution.database_writable.is_none() {
            execution.database_writable = bound.ok_or_else(invalid_source)?.database_writable;
        }
        Ok(execution)
    }

    fn unplaced(description: &Self::Description) -> Option<&UnplacedAnswer> {
        description.unplaced.as_ref()
    }

    fn verified_execution<'a>(
        completion: &'a Self::Completion,
        _: &'a NativeReadContext,
    ) -> Option<&'a NativeReadContext> {
        match completion {
            TestCompletion::Verified(ctx) | TestCompletion::Snapshot { execution: ctx, .. } => ctx.as_ref(),
            TestCompletion::Changed => None,
        }
    }
}

fn context_for(database: &str, writable: bool, observed_until: &str) -> NativeReadContext {
    let mut id = DatabaseIdentity::server(EngineId::from_static("postgres"), database, "fixture.invalid", 5432, None);
    id.incarnation = Some(format!("{database}-incarnation"));
    NativeReadContext {
        target: CollectionTarget::Database(id),
        partition: SourcePartition::Target,
        database_writable: Some(writable),
        observed_from: FROM.into(),
        observed_until: observed_until.into(),
    }
}

fn description_for(database: &str) -> TestDescription {
    TestDescription {
        source: "fixture".into(),
        execution: context_for(database, true, FROM),
        declaration: Some(PagedSnapshotDescription {
            dataset: TestDataset,
            observed_from: FROM.into(),
            sources: vec!["fixture".into()],
        }),
        unplaced: None,
    }
}

struct MatchingApproval {
    active: Arc<AtomicBool>,
    expected_database: &'static str,
}

impl NativeProfileApproval for MatchingApproval {
    fn approval_is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    fn matches_native_context(&self, context: &NativeReadContext) -> bool {
        matches!(
            &context.target,
            CollectionTarget::Database(db)
                if db.database == self.expected_database && context.database_writable == Some(true)
        )
    }
}

struct ScriptedFrozen {
    calls: Arc<Mutex<Vec<&'static str>>>,
    frame: (TestDescription, Vec<TestRow>),
    /// The context this reader binds itself, before it reads its rows.
    binds: Option<(NativeProfileGuard, NativeReadContext)>,
    alive: Arc<AtomicBool>,
    expire_during_verify: bool,
    unchanged: bool,
    account: Option<StoppedRead>,
    shutdown: SourceShutdown,
}

impl ScriptedFrozen {
    fn new(rows: Vec<TestRow>) -> Self {
        Self {
            calls: Arc::default(),
            frame: (description_for("sample"), rows),
            binds: None,
            alive: Arc::new(AtomicBool::new(true)),
            expire_during_verify: false,
            unchanged: true,
            account: None,
            shutdown: SourceShutdown::Quiescent,
        }
    }
}

#[async_trait::async_trait]
impl NativeFrozenCapture for ScriptedFrozen {
    type Frame = (TestDescription, Vec<TestRow>);
    type Work = u32;

    fn check_lifetime(&self) -> Result<()> {
        self.alive.load(Ordering::Acquire).then_some(()).ok_or_else(|| CollectionStop::SourceChanged.error())
    }

    async fn observe(&mut self) -> Result<Self::Frame> {
        self.calls.lock().unwrap().push("observe");
        if let Some((guard, context)) = &self.binds {
            guard.bind_native(context, Some(1))?;
        }
        Ok(self.frame.clone())
    }

    async fn verify(&mut self) -> Result<bool> {
        self.calls.lock().unwrap().push("verify");
        if self.expire_during_verify {
            self.alive.store(false, Ordering::Release);
        }
        Ok(self.unchanged)
    }

    fn query_count(&self) -> u32 {
        self.calls.lock().unwrap().len() as u32
    }

    fn read_metrics(&self) -> Option<u32> {
        Some(self.query_count())
    }

    fn stopped_read(&self) -> Option<StoppedRead> {
        self.account.clone()
    }

    async fn close(&mut self) -> SourceShutdown {
        self.calls.lock().unwrap().push("close");
        self.shutdown
    }
}

struct ScriptedHistory {
    calls: Arc<Mutex<Vec<&'static str>>>,
    header: TestDescription,
    pages: VecDeque<Result<CollectionReadFields<TestRow, String>>>,
    completion: Option<NativeReadContext>,
    alive: Arc<AtomicBool>,
    expire_during_read: bool,
    expire_during_recheck: bool,
    block_read: bool,
    account: Option<StoppedRead>,
    shutdown: SourceShutdown,
}

impl ScriptedHistory {
    fn new(pages: impl IntoIterator<Item = Result<CollectionReadFields<TestRow, String>>>) -> Self {
        Self {
            calls: Arc::default(),
            header: description_for("sample"),
            pages: pages.into_iter().collect(),
            completion: Some(context_for("sample", true, UNTIL)),
            alive: Arc::new(AtomicBool::new(true)),
            expire_during_read: false,
            expire_during_recheck: false,
            block_read: false,
            account: None,
            shutdown: SourceShutdown::Quiescent,
        }
    }
}

#[async_trait::async_trait]
impl NativeHistoryCapture for ScriptedHistory {
    type Header = TestDescription;
    type Row = TestRow;
    type Completion = Option<NativeReadContext>;
    type Work = u32;

    fn check_lifetime(&self) -> Result<()> {
        self.alive.load(Ordering::Acquire).then_some(()).ok_or_else(|| CollectionStop::SourceChanged.error())
    }

    async fn observe(&mut self) -> Result<TestDescription> {
        self.calls.lock().unwrap().push("observe");
        Ok(self.header.clone())
    }

    async fn read_page(
        &mut self,
        _: TelemetryStream,
        _: Option<&str>,
    ) -> Result<CollectionReadFields<TestRow, String>> {
        self.calls.lock().unwrap().push("read_page");
        if self.block_read {
            std::future::pending::<()>().await;
        }
        if self.expire_during_read {
            self.alive.store(false, Ordering::Release);
        }
        self.pages.pop_front().expect("scripted history page")
    }

    async fn recheck(&mut self) -> Result<Option<NativeReadContext>> {
        self.calls.lock().unwrap().push("recheck");
        if self.expire_during_recheck {
            self.alive.store(false, Ordering::Release);
        }
        Ok(self.completion.clone())
    }

    fn query_count(&self) -> u32 {
        self.calls.lock().unwrap().len() as u32
    }

    fn read_metrics(&self) -> Option<u32> {
        Some(self.query_count())
    }

    fn stopped_read(&self) -> Option<StoppedRead> {
        self.account.clone()
    }

    async fn close(&mut self) -> SourceShutdown {
        self.calls.lock().unwrap().push("close");
        self.shutdown
    }
}

struct TestHistoryBinding {
    streams: &'static [TelemetryStream],
    map_stopped_errors: bool,
}

impl HistoryBinding<TestDomain, TestDescription, TestRow, Option<NativeReadContext>> for TestHistoryBinding {
    fn source_streams(&self) -> &'static [TelemetryStream] {
        self.streams
    }

    fn describe(&self, header: TestDescription) -> Result<TestDescription> {
        Ok(header)
    }

    fn read_page(
        &self,
        page: CollectionReadFields<TestRow, String>,
        _: &TestDescription,
    ) -> Result<CollectionReadFields<TestRow, String>> {
        Ok(page)
    }

    fn map_page_error(&self, error: culprit_model::Error) -> Result<CollectionReadFields<TestRow, String>> {
        if self.map_stopped_errors
            && let Some(ErrorDetail::CollectionStopped(reason)) = error.detail
        {
            return Ok(CollectionReadFields::Stopped(reason));
        }
        Err(error)
    }

    fn finish(&self, completion: Option<NativeReadContext>, _: &TestDescription) -> Result<TestCompletion> {
        Ok(match completion {
            Some(ctx) => TestCompletion::Verified(Some(ctx)),
            None => TestCompletion::Changed,
        })
    }
}

struct ScriptedPaged {
    calls: Arc<Mutex<Vec<&'static str>>>,
    header: TestDescription,
    batches: VecDeque<Result<ReadBatch<TestRow>>>,
    final_execution: Option<NativeReadContext>,
    alive: Arc<AtomicBool>,
    expire_during_recheck: bool,
    unchanged: bool,
    block_next: bool,
    account: Option<StoppedRead>,
    shutdown: SourceShutdown,
}

impl ScriptedPaged {
    fn new(batches: impl IntoIterator<Item = Result<ReadBatch<TestRow>>>) -> Self {
        Self {
            calls: Arc::default(),
            header: description_for("sample"),
            batches: batches.into_iter().collect(),
            final_execution: Some(context_for("sample", true, UNTIL)),
            alive: Arc::new(AtomicBool::new(true)),
            expire_during_recheck: false,
            unchanged: true,
            block_next: false,
            account: None,
            shutdown: SourceShutdown::Quiescent,
        }
    }
}

#[async_trait::async_trait]
impl NativePagedCapture for ScriptedPaged {
    type Header = TestDescription;
    type Row = TestRow;
    type Settings = String;
    type Work = u32;

    fn check_lifetime(&self) -> Result<()> {
        self.alive.load(Ordering::Acquire).then_some(()).ok_or_else(|| CollectionStop::SourceChanged.error())
    }

    async fn describe(&mut self) -> Result<TestDescription> {
        self.calls.lock().unwrap().push("describe");
        Ok(self.header.clone())
    }

    async fn begin(&mut self) -> Result<()> {
        self.calls.lock().unwrap().push("begin");
        Ok(())
    }

    async fn next_batch(&mut self) -> Result<ReadBatch<TestRow>> {
        self.calls.lock().unwrap().push("next_batch");
        if self.block_next {
            std::future::pending::<()>().await;
        }
        self.batches.pop_front().expect("scripted snapshot batch")
    }

    async fn recheck(&mut self) -> Result<SnapshotRecheck<String>> {
        self.calls.lock().unwrap().push("recheck");
        if self.expire_during_recheck {
            self.alive.store(false, Ordering::Release);
        }
        Ok(SnapshotRecheck {
            unchanged: self.unchanged,
            observed_until: UNTIL.into(),
            scopes: vec![SnapshotScope::complete("fixture")],
            execution: self.final_execution.clone().map(Box::new),
            settings_context: None,
        })
    }

    fn query_count(&self) -> u32 {
        self.calls.lock().unwrap().len() as u32
    }

    fn read_metrics(&self) -> Option<u32> {
        Some(self.query_count())
    }

    fn stopped_read(&self) -> Option<StoppedRead> {
        self.account.clone()
    }

    async fn close(&mut self) -> SourceShutdown {
        self.calls.lock().unwrap().push("close");
        self.shutdown
    }
}

struct TestPageBinding;

impl PageBinding<TestDomain, TestDescription, TestRow> for TestPageBinding {
    fn description(&self, header: &TestDescription) -> Result<TestDescription> {
        Ok(header.clone())
    }

    fn record(&self, row: TestRow, _: &TestDescription, _: &TestDescription) -> Result<SnapshotRecord<TestRow>> {
        Ok(SnapshotRecord { source: row.source.clone(), record: row, complete_scope: true })
    }
}

impl SettingsBinding<String, String> for TestPageBinding {
    fn settings(&self, settings: String) -> String {
        settings
    }
}

struct CapturedSession<S> {
    source: S,
    closed_status: Arc<Mutex<Option<SourceShutdown>>>,
}

#[async_trait::async_trait]
impl<S: CaptureSource<TestDomain>> SettledSession for CapturedSession<S> {
    async fn settle_session(&mut self) -> SourceShutdown {
        let status = self.source.close().await;
        *self.closed_status.lock().unwrap() = Some(status);
        status
    }
}

fn bind_frozen_pair(
    (description, records): (TestDescription, Vec<TestRow>),
    request: &TestRequest,
) -> Result<FrozenObservation<TestDomain>> {
    FrozenObservation { description, records }.for_request(request)
}

#[tokio::test]
async fn cancellation_during_history_or_snapshot_read_retires_source_and_withholds_completion() {
    let mut history_reader = ScriptedHistory::new([]);
    history_reader.block_read = true;
    history_reader.shutdown = SourceShutdown::Unconfirmed;
    let history_calls = history_reader.calls.clone();
    let mut history =
        HistorySource::new(history_reader, TestHistoryBinding { streams: &[STREAM_A], map_stopped_errors: false });
    history.describe().await.unwrap();
    {
        let mut fut = Box::pin(history.read_page(STREAM_A, None));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
    }
    assert_eq!(
        CollectionStop::from_error(&history.read_page(STREAM_A, None).await.unwrap_err()),
        CollectionStop::InvalidPage
    );
    assert!(history.finish().await.is_err());
    assert_eq!(history.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(*history_calls.lock().unwrap(), ["observe", "read_page", "close"]);

    let mut paged_reader = ScriptedPaged::new([]);
    paged_reader.block_next = true;
    paged_reader.shutdown = SourceShutdown::Unconfirmed;
    let paged_calls = paged_reader.calls.clone();
    let mut snapshot = SnapshotSource::new(paged_reader, TestPageBinding, &TestRequest::default()).unwrap();
    snapshot.describe().await.unwrap();
    {
        let mut fut = Box::pin(snapshot.read_page(STREAM_A, None));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
    }
    assert_eq!(
        CollectionStop::from_error(&snapshot.read_page(STREAM_A, None).await.unwrap_err()),
        CollectionStop::InvalidPage
    );
    assert!(snapshot.finish().await.is_err());
    assert_eq!(snapshot.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(*paged_calls.lock().unwrap(), ["describe", "begin", "next_batch", "close"]);
}

#[tokio::test]
async fn history_revoked_approval_checks_lifetime_before_validating_cursor_or_stream() {
    let reader = ScriptedHistory::new([Ok(CollectionReadFields::Page {
        records: vec![TestRow::sample("k1", "v1")],
        next_cursor: Some("live-cursor".into()),
    })]);
    let alive = reader.alive.clone();
    let calls = reader.calls.clone();
    let mut source = HistorySource::new(
        Box::new(reader) as Box<dyn NativeHistoryCapture<Header = _, Row = _, Completion = _, Work = _>>,
        TestHistoryBinding { streams: &[STREAM_A], map_stopped_errors: true },
    );
    source.describe().await.unwrap();
    let first = source.read_page(STREAM_A, None).await.unwrap();
    assert!(matches!(first, CollectionReadFields::Page { next_cursor: Some(ref c), .. } if c == "live-cursor"));

    // Revoke lifetime before calling read_page with both an invalid cursor and an undeclared stream.
    alive.store(false, Ordering::Release);
    let bad_cursor_err = source.read_page(STREAM_A, Some("forged-cursor")).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&bad_cursor_err), CollectionStop::SourceChanged);
    let bad_stream_err = source.read_page(STREAM_B, Some("forged-cursor")).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&bad_stream_err), CollectionStop::SourceChanged);

    // Even if underlying flag flips back, PagedProgress was closed on first lifetime failure.
    alive.store(true, Ordering::Release);
    assert!(source.read_page(STREAM_A, Some("live-cursor")).await.is_err());
    assert!(source.finish().await.is_err());
    assert_eq!(*calls.lock().unwrap(), ["observe", "read_page"]);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn history_page_error_mapping_never_masks_a_revoked_lifetime_during_read() {
    let mut mapped_reader = ScriptedHistory::new([Err(CollectionStop::RowLimit.error())]);
    let mut mapped_source =
        HistorySource::new(mapped_reader, TestHistoryBinding { streams: &[STREAM_A], map_stopped_errors: true });
    mapped_source.describe().await.unwrap();
    assert_eq!(
        mapped_source.read_page(STREAM_A, None).await.unwrap(),
        CollectionReadFields::Stopped(CollectionStop::RowLimit)
    );
    assert!(mapped_source.finish().await.is_err(), "a stopped stream cannot verify");

    mapped_reader = ScriptedHistory::new([Err(CollectionStop::RowLimit.error())]);
    mapped_reader.expire_during_read = true;
    let mut expired_source =
        HistorySource::new(mapped_reader, TestHistoryBinding { streams: &[STREAM_A], map_stopped_errors: true });
    expired_source.describe().await.unwrap();
    let err = expired_source.read_page(STREAM_A, None).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&err), CollectionStop::SourceChanged);
    assert!(expired_source.finish().await.is_err());
}

#[tokio::test]
async fn final_approval_recheck_before_and_after_verify_fences_all_source_kinds() {
    for during_verify in [false, true] {
        // 1. FrozenSource
        let mut frozen_reader = ScriptedFrozen::new(vec![TestRow::sample("k1", "v1")]);
        frozen_reader.expire_during_verify = during_verify;
        let frozen_alive = frozen_reader.alive.clone();
        let frozen_calls = frozen_reader.calls.clone();
        let binding = FrozenBinding::new(TestRequest::default(), bind_frozen_pair);
        let mut frozen = FrozenSource::from_binding(Box::new(frozen_reader), binding).unwrap();
        frozen.describe().await.unwrap();
        frozen.read_page(STREAM_A, None).await.unwrap();
        if !during_verify {
            frozen_alive.store(false, Ordering::Release);
        }
        let err = frozen.finish().await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&err), CollectionStop::SourceChanged);
        assert_eq!(frozen_calls.lock().unwrap().contains(&"verify"), during_verify);
        assert!(frozen.finish().await.is_err());

        // 2. HistorySource
        let mut history_reader = ScriptedHistory::new([Ok(CollectionReadFields::Page {
            records: vec![TestRow::sample("k1", "v1")],
            next_cursor: None,
        })]);
        history_reader.expire_during_recheck = during_verify;
        let history_alive = history_reader.alive.clone();
        let history_calls = history_reader.calls.clone();
        let mut history =
            HistorySource::new(history_reader, TestHistoryBinding { streams: &[STREAM_A], map_stopped_errors: false });
        history.describe().await.unwrap();
        history.read_page(STREAM_A, None).await.unwrap();
        if !during_verify {
            history_alive.store(false, Ordering::Release);
        }
        let err = history.finish().await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&err), CollectionStop::SourceChanged);
        assert_eq!(history_calls.lock().unwrap().contains(&"recheck"), during_verify);
        assert!(history.finish().await.is_err());

        // 3. SnapshotSource
        let mut paged_reader =
            ScriptedPaged::new([Ok(ReadBatch { rows: vec![TestRow::sample("k1", "v1")], complete: true })]);
        paged_reader.expire_during_recheck = during_verify;
        let paged_alive = paged_reader.alive.clone();
        let paged_calls = paged_reader.calls.clone();
        let mut snapshot = SnapshotSource::new(paged_reader, TestPageBinding, &TestRequest::default()).unwrap();
        snapshot.describe().await.unwrap();
        snapshot.read_page(STREAM_A, None).await.unwrap();
        if !during_verify {
            paged_alive.store(false, Ordering::Release);
        }
        let err = snapshot.finish().await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&err), CollectionStop::SourceChanged);
        assert_eq!(paged_calls.lock().unwrap().contains(&"recheck"), during_verify);
        assert!(snapshot.finish().await.is_err());
    }
}

#[tokio::test]
async fn per_source_record_envelope_and_oversized_pages_stop_without_publishing() {
    let rows = vec![TestRow::sample("k1", "a".repeat(250)), TestRow::sample("k2", "b".repeat(250))];
    let request = TestRequest {
        budget: CollectionBudget { page_bytes: 4096, total_bytes: 16384, ..CollectionBudget::default() },
        ..TestRequest::default()
    };

    // Default 1024-byte envelope fits both ~330B records on one 4096B page.
    let mut default_source = FrozenSource::from_binding(
        Box::new(ScriptedFrozen::new(rows.clone())),
        FrozenBinding::new(request.clone(), bind_frozen_pair),
    )
    .unwrap();
    default_source.describe().await.unwrap();
    let CollectionReadFields::Page { records, next_cursor } = default_source.read_page(STREAM_A, None).await.unwrap()
    else {
        panic!("expected single page under default envelope")
    };
    assert_eq!(records.len(), 2);
    assert!(next_cursor.is_none());
    assert!(matches!(default_source.finish().await.unwrap(), TestCompletion::Verified(_)));

    // Larger 2400-byte per-record envelope splits the exact same rows across two pages.
    let mut split_source = FrozenSource::from_binding(
        Box::new(ScriptedFrozen::new(rows.clone())),
        FrozenBinding::with_envelope_bytes(request.clone(), 2400, bind_frozen_pair),
    )
    .unwrap();
    split_source.describe().await.unwrap();
    let CollectionReadFields::Page { records: first, next_cursor } =
        split_source.read_page(STREAM_A, None).await.unwrap()
    else {
        panic!("expected first split page")
    };
    assert_eq!(first.len(), 1);
    assert_eq!(next_cursor.as_deref(), Some("1"));
    let CollectionReadFields::Page { records: second, next_cursor } =
        split_source.read_page(STREAM_A, Some("1")).await.unwrap()
    else {
        panic!("expected second split page")
    };
    assert_eq!(second.len(), 1);
    assert!(next_cursor.is_none());
    assert!(matches!(split_source.finish().await.unwrap(), TestCompletion::Verified(_)));

    // Envelope + record exceeding page_bytes stops with ByteLimit and blocks finish().
    let mut oversized_frozen = FrozenSource::from_binding(
        Box::new(ScriptedFrozen::new(rows)),
        FrozenBinding::with_envelope_bytes(request.clone(), 3900, bind_frozen_pair),
    )
    .unwrap();
    oversized_frozen.describe().await.unwrap();
    assert_eq!(
        oversized_frozen.read_page(STREAM_A, None).await.unwrap(),
        CollectionReadFields::Stopped(CollectionStop::ByteLimit)
    );
    assert!(oversized_frozen.finish().await.is_err());

    // SnapshotSource oversized row fails with ByteLimit and never invokes final recheck.
    let oversized_paged =
        ScriptedPaged::new([Ok(ReadBatch { rows: vec![TestRow::sample("k1", "x".repeat(4096))], complete: true })]);
    let paged_calls = oversized_paged.calls.clone();
    let mut snapshot = SnapshotSource::new(oversized_paged, TestPageBinding, &request).unwrap();
    snapshot.describe().await.unwrap();
    let err = snapshot.read_page(STREAM_A, None).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&err), CollectionStop::ByteLimit);
    assert!(snapshot.finish().await.is_err());
    assert!(!paged_calls.lock().unwrap().contains(&"recheck"));
}

#[tokio::test]
async fn mismatched_native_authority_blocks_initial_binding_and_final_verification() {
    // Initial describe mismatch: reader reached "other-db" while guard authorizes "sample".
    let active = Arc::new(AtomicBool::new(true));
    let guard =
        NativeProfileGuard::new(Arc::new(MatchingApproval { active: active.clone(), expected_database: "sample" }));
    guard.check_connection(Some(1)).unwrap();
    let mut wrong_db = ScriptedFrozen::new(vec![TestRow::sample("k1", "v1")]);
    wrong_db.frame.0 = description_for("other-db");
    let inner =
        FrozenSource::from_binding(Box::new(wrong_db), FrozenBinding::new(TestRequest::default(), bind_frozen_pair))
            .unwrap();
    let mut profiled = bind_profiled_source(inner, Some(guard.clone()));
    let err = profiled.describe().await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&err), CollectionStop::SourceChanged);
    assert!(guard.ensure_active().is_err(), "guard latches terminal refusal");
    assert!(profiled.read_page(STREAM_A, None).await.is_err());
    assert!(profiled.finish().await.is_err());

    // Final recheck mismatch: initial describe matches "sample", but final completion switched writable role.
    let guard = NativeProfileGuard::new(Arc::new(MatchingApproval {
        active: Arc::new(AtomicBool::new(true)),
        expected_database: "sample",
    }));
    guard.check_connection(Some(7)).unwrap();
    let mut switched_role =
        ScriptedPaged::new([Ok(ReadBatch { rows: vec![TestRow::sample("k1", "v1")], complete: true })]);
    switched_role.final_execution = Some(context_for("sample", false, UNTIL));
    let inner = SnapshotSource::new(switched_role, TestPageBinding, &TestRequest::default()).unwrap();
    let mut profiled = bind_profiled_source(inner, Some(guard.clone()));
    profiled.describe().await.unwrap();
    profiled.read_page(STREAM_A, None).await.unwrap();
    let err = profiled.finish().await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&err), CollectionStop::SourceChanged);
    assert_eq!(err.diagnostic().unwrap().locator_in_test(), Some("capture.context.approved"));
    assert!(guard.checked_binding().is_err());
    assert_eq!(profiled.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_reader_that_binds_its_own_approval_must_describe_the_context_it_bound() {
    const APPROVED: &str = "capture.context.approved";
    let bound = context_for("sample", true, FROM);
    let other_start = NativeReadContext { observed_from: UNTIL.into(), ..context_for("sample", true, UNTIL) };
    // A page that is described before its rows doesn't name the role. Only the binding of this read does.
    for (role, bound, refused) in [
        (Some(true), Some(bound.clone()), None),
        (None, Some(bound), None),
        (Some(true), Some(other_start.clone()), Some(APPROVED)),
        (None, Some(other_start), Some(APPROVED)),
        (None, None, Some("capture.context.known")),
    ] {
        let guard = NativeProfileGuard::new(Arc::new(MatchingApproval {
            active: Arc::new(AtomicBool::new(true)),
            expected_database: "sample",
        }));
        let mut reader = ScriptedFrozen::new(vec![TestRow::sample("k1", "v1")]);
        reader.frame.0.execution.database_writable = role;
        reader.binds = bound.map(|context| (guard.clone(), context));
        let inner =
            FrozenSource::from_binding(Box::new(reader), FrozenBinding::new(TestRequest::default(), bind_frozen_pair))
                .unwrap();
        let mut profiled = bind_profiled_source(inner, Some(guard.clone()));
        let described = profiled.describe().await;
        if let Some(rule) = refused {
            let error = described.unwrap_err();
            assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some(rule));
            assert!(profiled.read_page(STREAM_A, None).await.is_err());
        } else {
            assert_eq!(described.unwrap().execution.database_writable, role, "the description stays as it was");
            assert_eq!(guard.checked_binding().unwrap().database_writable, Some(true));
            profiled.read_page(STREAM_A, None).await.unwrap();
        }
        if refused == Some(APPROVED) {
            assert_eq!(CollectionStop::from_error(&guard.ensure_active().unwrap_err()), CollectionStop::SourceChanged);
        }
        assert_eq!(profiled.close().await, SourceShutdown::Quiescent);
    }
}

/// Approves every server that names all of itself, and one that hides its start.
struct SparesTheStart;

impl NativeProfileApproval for SparesTheStart {
    fn approval_is_active(&self) -> bool {
        true
    }

    fn matches_native_context(&self, context: &NativeReadContext) -> bool {
        context.partition.is_qualified()
    }

    fn spares_hidden_part(&self, context: &NativeReadContext) -> bool {
        context.partition.hidden_part() == Some(MissingIdentity::Epoch)
    }
}

#[tokio::test]
async fn a_described_read_may_miss_a_part_of_its_server_only_if_it_says_why() {
    let member = SharedResourceIdentity {
        engine: EngineId::from_static("postgres"),
        kind: SharedResourceKind::Node,
        namespace: NativeIdentity::new("cluster"),
        native: NativeIdentity::new("replica"),
    };
    let hidden = SourcePartition::InstanceLocal { member: Some(member), epoch: None };
    let reason = UnplacedAnswer::new("start", None).needs("MONITOR");
    for (partition, unplaced, stop) in [
        (hidden.clone(), Some(reason.clone()), None),
        // No right would show it, so nobody can tell which run of the server this is.
        (hidden.clone(), Some(UnplacedAnswer::new("start", None)), Some(CollectionStop::SourceUnavailable)),
        (hidden, None, Some(CollectionStop::SourceChanged)),
        // A capture about the database alone can still say what one of its sources misses.
        (SourcePartition::Target, Some(reason.clone()), None),
        (
            SourcePartition::InstanceLocal { member: None, epoch: None },
            Some(reason),
            Some(CollectionStop::SourceUnavailable),
        ),
    ] {
        let guard = NativeProfileGuard::new(Arc::new(SparesTheStart));
        guard.check_connection(Some(1)).unwrap();
        let mut reader = ScriptedFrozen::new(vec![TestRow::sample("k1", "v1")]);
        reader.frame.0.execution.partition = partition;
        reader.frame.0.unplaced = unplaced;
        let inner =
            FrozenSource::from_binding(Box::new(reader), FrozenBinding::new(TestRequest::default(), bind_frozen_pair))
                .unwrap();
        let mut profiled = bind_profiled_source(inner, Some(guard));
        let described = profiled.describe().await;
        assert_eq!(described.as_ref().err().map(CollectionStop::from_error), stop);
        if described.is_ok() {
            profiled.read_page(STREAM_A, None).await.unwrap();
            profiled.finish().await.unwrap();
        }
        assert_eq!(profiled.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn an_approval_bound_by_an_earlier_read_opens_no_second_one() {
    let guard = NativeProfileGuard::new(Arc::new(MatchingApproval {
        active: Arc::new(AtomicBool::new(true)),
        expected_database: "sample",
    }));
    guard.bind_native(&context_for("sample", true, FROM), Some(1)).unwrap();
    let reader = ScriptedFrozen::new(vec![TestRow::sample("k1", "v1")]);
    let calls = reader.calls.clone();
    let inner =
        FrozenSource::from_binding(Box::new(reader), FrozenBinding::new(TestRequest::default(), bind_frozen_pair))
            .unwrap();
    let error = bind_profiled_source(inner, Some(guard)).describe().await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert!(calls.lock().unwrap().is_empty(), "the second read must not start");
}

#[tokio::test]
async fn premature_close_retires_frozen_history_and_snapshot_sources() {
    let request = TestRequest {
        budget: CollectionBudget { page_rows: 1, ..CollectionBudget::default() },
        ..TestRequest::default()
    };

    // FrozenSource closed after page 1 of 2
    let frozen_reader = ScriptedFrozen::new(vec![TestRow::sample("k1", "v1"), TestRow::sample("k2", "v2")]);
    let frozen_calls = frozen_reader.calls.clone();
    let mut frozen =
        FrozenSource::from_binding(Box::new(frozen_reader), FrozenBinding::new(request.clone(), bind_frozen_pair))
            .unwrap();
    frozen.describe().await.unwrap();
    let first = frozen.read_page(STREAM_A, None).await.unwrap();
    assert!(matches!(first, CollectionReadFields::Page { next_cursor: Some(_), .. }));
    assert_eq!(frozen.close().await, SourceShutdown::Quiescent);
    assert!(frozen.read_page(STREAM_A, Some("1")).await.is_err());
    assert!(frozen.finish().await.is_err());
    assert!(frozen.describe().await.is_err());
    assert!(!frozen_calls.lock().unwrap().contains(&"verify"));

    // HistorySource closed after describe before draining
    let history_reader = ScriptedHistory::new([Ok(CollectionReadFields::Page { records: vec![], next_cursor: None })]);
    let history_calls = history_reader.calls.clone();
    let mut history =
        HistorySource::new(history_reader, TestHistoryBinding { streams: &[STREAM_A], map_stopped_errors: false });
    history.describe().await.unwrap();
    assert_eq!(history.close().await, SourceShutdown::Quiescent);
    assert!(history.read_page(STREAM_A, None).await.is_err());
    assert!(history.finish().await.is_err());
    assert!(!history_calls.lock().unwrap().contains(&"recheck"));

    // SnapshotSource closed before describe
    let paged_reader = ScriptedPaged::new([]);
    let paged_calls = paged_reader.calls.clone();
    let mut snapshot = SnapshotSource::new(paged_reader, TestPageBinding, &request).unwrap();
    assert_eq!(snapshot.close().await, SourceShutdown::Quiescent);
    assert!(snapshot.describe().await.is_err());
    assert!(snapshot.read_page(STREAM_A, None).await.is_err());
    assert!(snapshot.finish().await.is_err());
    assert_eq!(*paged_calls.lock().unwrap(), ["close"]);
}

#[tokio::test]
async fn unconfirmed_shutdown_overrides_provisional_completion_across_all_sources() {
    let mut frozen_reader = ScriptedFrozen::new(vec![TestRow::sample("k1", "v1")]);
    frozen_reader.shutdown = SourceShutdown::Unconfirmed;
    let frozen = FrozenSource::from_binding(
        Box::new(frozen_reader),
        FrozenBinding::new(TestRequest::default(), bind_frozen_pair),
    )
    .unwrap();
    let closed_status = Arc::new(Mutex::new(None));
    let mut session = CapturedSession { source: frozen, closed_status: closed_status.clone() };
    let provisional = async {
        session.source.describe().await?;
        session.source.read_page(STREAM_A, None).await?;
        session.source.finish().await
    }
    .await;
    assert!(matches!(provisional, Ok(TestCompletion::Verified(_))));
    let settled = session.finish(provisional).await;
    assert_eq!(*closed_status.lock().unwrap(), Some(SourceShutdown::Unconfirmed));
    assert_eq!(CollectionStop::from_error(&settled.unwrap_err()), CollectionStop::CancellationUnconfirmed);
    assert_eq!(
        CollectionStop::from_error(&confirm_shutdown(SourceShutdown::Unconfirmed, Ok(1)).unwrap_err()),
        CollectionStop::CancellationUnconfirmed
    );

    let mut history_reader = ScriptedHistory::new([Ok(CollectionReadFields::Page {
        records: vec![TestRow::sample("k1", "v1")],
        next_cursor: None,
    })]);
    history_reader.shutdown = SourceShutdown::Unconfirmed;
    let history =
        HistorySource::new(history_reader, TestHistoryBinding { streams: &[STREAM_A], map_stopped_errors: false });
    let history_closed = Arc::new(Mutex::new(None));
    let mut history_session = CapturedSession { source: history, closed_status: history_closed.clone() };
    let history_provisional = async {
        history_session.source.describe().await?;
        history_session.source.read_page(STREAM_A, None).await?;
        history_session.source.finish().await
    }
    .await;
    assert!(matches!(history_provisional, Ok(TestCompletion::Verified(_))));
    let settled = history_session.finish(history_provisional).await;
    assert_eq!(*history_closed.lock().unwrap(), Some(SourceShutdown::Unconfirmed));
    assert_eq!(CollectionStop::from_error(&settled.unwrap_err()), CollectionStop::CancellationUnconfirmed);
}

#[tokio::test]
async fn every_source_hands_on_where_its_reader_stopped() {
    let account = StoppedRead { step: Some(ReadStep::Page), page: Some(1), ..StoppedRead::ended() };
    for account in [None, Some(account)] {
        let mut reader = ScriptedHistory::new([]);
        reader.account = account.clone();
        // The installed provider hands out its reader in a box.
        let source = HistorySource::new(
            Box::new(reader),
            TestHistoryBinding { streams: &[STREAM_A], map_stopped_errors: false },
        );
        assert_eq!(source.stopped_read(), account);
        let mut reader = ScriptedPaged::new([]);
        reader.account = account.clone();
        let source = SnapshotSource::new(reader, TestPageBinding, &TestRequest::default()).unwrap();
        assert_eq!(source.stopped_read(), account);
        let mut reader = ScriptedFrozen::new(vec![]);
        reader.account = account.clone();
        let binding = FrozenBinding::new(TestRequest::default(), bind_frozen_pair);
        let source = FrozenSource::from_binding(Box::new(reader), binding).unwrap();
        assert_eq!(source.stopped_read(), account);
    }
}

/// A source that the server refuses at one step.
struct Refused(&'static str);

impl Refused {
    fn answer<T>(&self, step: &str) -> Result<T> {
        use culprit_model::{Error, ErrorCode, error::DatabaseFailure};
        Err(if self.0 == step {
            Error::database(ErrorCode::PermissionDenied, DatabaseFailure::Permission, None)
        } else {
            CollectionStop::TimedOut.error()
        })
    }
}

#[async_trait::async_trait]
impl CaptureSource<TestDomain> for Refused {
    async fn describe(&mut self) -> Result<TestDescription> {
        self.answer("describe")
    }
    async fn read_page(
        &mut self,
        _: TelemetryStream,
        _: Option<&str>,
    ) -> Result<CollectionReadFields<TestRow, String>> {
        self.answer("read")
    }
    async fn finish(&mut self) -> Result<TestCompletion> {
        self.answer("finish")
    }
    async fn close(&mut self) -> SourceShutdown {
        SourceShutdown::Unconfirmed
    }
    fn read_metrics(&self) -> Option<u32> {
        Some(7)
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        Some(culprit_model::error::StoppedRead { page: Some(3), ..culprit_model::error::StoppedRead::ended() })
    }
    fn query_count(&self) -> u32 {
        5
    }
}

#[tokio::test]
async fn a_refusal_at_any_step_of_a_read_names_the_rights_that_the_read_declares() {
    use culprit_model::error::{DeclaredRight, SourceRefusal};
    const RIGHTS: &[DeclaredRight] = &[DeclaredRight::everywhere("SEE EVERYTHING")];
    for step in ["describe", "read", "finish"] {
        let mut source = with_declared_rights(Box::new(Refused(step)), RIGHTS);
        let answers = [
            ("describe", source.describe().await.unwrap_err()),
            ("read", source.read_page(STREAM_A, None).await.unwrap_err()),
            ("finish", source.finish().await.unwrap_err()),
        ];
        for (at, error) in answers {
            let named = error.diagnostic().and_then(|diagnostic| diagnostic.refusal.clone());
            assert_eq!(named, (at == step).then(|| SourceRefusal::missing_right(RIGHTS)), "{step} {at}");
        }
        assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
        assert_eq!((source.read_metrics(), source.query_count()), (Some(7), 5));
        assert_eq!(source.stopped_read().unwrap().page, Some(3));
    }
}

async fn read_all_of(mut reader: ScriptedPaged, budget: &CollectionBudget) -> Result<WholeRead<TestRow>> {
    let record = |_: &TestDescription, row: TestRow| {
        Ok(SnapshotRecord { source: row.source.clone(), record: row, complete_scope: true })
    };
    read_whole(&mut reader, budget, |header| header.declaration.clone().unwrap(), record).await
}

#[tokio::test]
async fn a_whole_read_has_every_page_and_the_coverage_of_a_capture() {
    let row = |key: &str| TestRow::sample(key, "value");
    let batches = [
        Ok(ReadBatch { rows: vec![row("k1"), row("k2"), row("k3")], complete: false }),
        Ok(ReadBatch { rows: vec![row("k4")], complete: true }),
    ];
    let reader = ScriptedPaged::new(batches);
    let calls = reader.calls.clone();
    let small_pages = CollectionBudget { page_rows: 2, ..CollectionBudget::default() };
    let read = read_all_of(reader, &small_pages).await.unwrap();
    assert_eq!(read.rows, ["k1", "k2", "k3", "k4"].map(row));
    assert_eq!(read.sources, [StateSourceCoverage::collected("fixture".into(), 4)]);
    // Whoever opened the reader closes it.
    assert_eq!(*calls.lock().unwrap(), ["describe", "begin", "next_batch", "next_batch", "recheck"]);
}

#[tokio::test]
async fn a_whole_read_of_a_server_that_changed_has_no_rows() {
    let mut reader = ScriptedPaged::new([Ok(ReadBatch { rows: vec![TestRow::sample("k1", "v1")], complete: true })]);
    reader.unchanged = false;
    let error = read_all_of(reader, &CollectionBudget::default()).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);

    let refused = ScriptedPaged::new([Err(CollectionStop::TimedOut.error())]);
    let error = read_all_of(refused, &CollectionBudget::default()).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
}
