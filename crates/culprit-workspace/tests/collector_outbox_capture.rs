//! Scripted native lifecycle only; owned provider fixtures separately establish live compatibility.

use culprit_admission::SourceGate;
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::connection_control::CollectorCaptureOutcome;
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, OutboxLimits, SourceShutdown, TelemetryStream,
};

use culprit_core::read_adapter::{PageBinding, SettingsBinding, SnapshotRecheck, SnapshotRecord};
use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_native_collector::collector::capture::{CaptureAdmission, CaptureReservation, SourceFactory, collect};
use culprit_native_collector::collector::outbox::{CapturePublication, Outbox};
use culprit_protocol::ArchiveOutbox;
use culprit_protocol::SnapshotScope;
use culprit_read::{NativePagedCapture, ReadBatch, SnapshotSource};
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy)]
enum Mode {
    Complete,
    LateClock,
    LateError,
    CancelAfterPrefix,
    ChangeBytes,
    RevokedBeforeObservation,
    RevokedAtClose,
}

struct Script {
    source: CollectionDescription,
    rows: Vec<TelemetryRecord>,
    mode: Mode,
    directory: PathBuf,
    cancellation: CancellationToken,
    calls: Arc<Mutex<Vec<&'static str>>>,
}
struct Reader {
    script: Arc<Script>,
    pending: VecDeque<TelemetryRecord>,
}
impl Reader {
    fn called(&self, name: &'static str) {
        self.script.calls.lock().unwrap().push(name);
    }
}
fn fixture_admission() -> Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>> {
    Arc::new(culprit_portable_roster::builtin_roster())
}

struct ScriptFactory(Arc<Script>);

#[async_trait::async_trait]
impl SourceFactory<culprit_core::telemetry::BuiltinCaptureFiles> for ScriptFactory {
    fn capture_admission(&self) -> std::sync::Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>> {
        fixture_admission()
    }

    fn authorize_observation(&self) -> Result<()> {
        if matches!(self.0.mode, Mode::RevokedBeforeObservation) {
            assert!(self.0.calls.lock().unwrap().is_empty());
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        Ok(Box::new(SnapshotSource::new(
            Reader { script: self.0.clone(), pending: self.0.rows.clone().into() },
            ScriptBinding,
            request,
        )?))
    }
}
struct ScriptBinding;

impl PageBinding<BuiltinCaptureFiles, CollectionDescription, TelemetryRecord> for ScriptBinding {
    fn description(&self, header: &CollectionDescription) -> Result<CollectionDescription> {
        Ok(header.clone())
    }

    fn record(
        &self,
        record: TelemetryRecord,
        _: &CollectionDescription,
        _: &CollectionDescription,
    ) -> Result<SnapshotRecord> {
        let TelemetryRecord::Operational(row) = &record else { panic!() };
        Ok(SnapshotRecord { source: row.source.to_string(), record, complete_scope: true })
    }
}

impl SettingsBinding<NativeSettingsContext, NativeSettingsContext> for ScriptBinding {
    fn settings(&self, settings: NativeSettingsContext) -> NativeSettingsContext {
        settings
    }
}

#[async_trait::async_trait]
impl NativePagedCapture for Reader {
    type Header = CollectionDescription;
    type Settings = NativeSettingsContext;
    type Work = ReadWorkMetrics;
    type Row = TelemetryRecord;
    async fn describe(&mut self) -> Result<CollectionDescription> {
        self.called("describe");
        let mut source = self.script.source.clone();
        let snapshot = source.observation.snapshot().unwrap();
        source.observation = SourceObservation::paged(PagedSnapshotDescription {
            dataset: snapshot.dataset,
            observed_from: snapshot.observed_from.clone(),
            sources: snapshot.sources.iter().map(|scope| scope.source.clone()).collect(),
        });
        Ok(source)
    }
    async fn begin(&mut self) -> Result<()> {
        self.called("begin");
        Ok(())
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<Self::Row>> {
        self.called("next");
        match self.pending.pop_front() {
            Some(row) => Ok(ReadBatch {
                rows: vec![row],
                complete: self.pending.is_empty()
                    && !matches!(self.script.mode, Mode::LateError | Mode::CancelAfterPrefix),
            }),
            None if matches!(self.script.mode, Mode::LateError) => Err(CollectionStop::SourceUnavailable.error()),
            None if matches!(self.script.mode, Mode::CancelAfterPrefix) => {
                self.script.cancellation.cancel();
                std::future::pending().await
            }
            None => panic!("the completed stream must not be read again"),
        }
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck> {
        self.called("recheck");
        let snapshot = self.script.source.observation.snapshot().unwrap();
        Ok(SnapshotRecheck {
            settings_context: None,
            unchanged: true,
            observed_until: snapshot.observed_until.clone(),
            execution: None,
            scopes: snapshot.sources.iter().map(|scope| SnapshotScope::complete(&scope.source)).collect(),
        })
    }
    fn query_count(&self) -> u32 {
        self.script
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|name| matches!(**name, "describe" | "begin" | "recheck"))
            .count() as u32
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        None
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        self.called("close");
        if matches!(self.script.mode, Mode::ChangeBytes) {
            // Only final validation, after this same close, can observe the changed retained file.
            let path = self.script.directory.join(TelemetryStream::OperationalSamples.file_name());
            let mut bytes = std::fs::read(&path).unwrap();
            bytes.push(b'x');
            std::fs::write(path, bytes).unwrap();
        }
        SourceShutdown::Quiescent
    }
}

fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::StatementCounters),
        budget: CollectionBudget { page_rows: 1, max_snapshot_rows: 8, ..Default::default() },
    }
}
struct Captured {
    _root: tempfile::TempDir,
    directory: PathBuf,
    manifest: CollectionManifest,
    calls: Vec<&'static str>,
    ready: Option<u32>,
}
struct Publication(Arc<Script>);

impl CapturePublication for Publication {
    fn publish<T>(self, capture: impl FnOnce() -> Result<T>) -> Result<T> {
        if matches!(self.0.mode, Mode::RevokedAtClose) {
            assert_eq!(self.0.calls.lock().unwrap().last(), Some(&"close"));
            return Err(CollectionStop::SourceChanged.error());
        }
        capture()
    }
}

async fn capture(mode: Mode, into_outbox: bool) -> Captured {
    let root = tempfile::tempdir().unwrap();
    let mut outbox = into_outbox
        .then(|| Outbox::create(fixture_admission(), &root.path().join("outbox"), OutboxLimits::default()).unwrap());
    let mut lease = match outbox.as_mut() {
        Some(outbox) => Some(outbox.reserve("fixture", &request()).await.unwrap()),
        None => None,
    };
    let directory = lease.as_ref().map_or_else(|| root.path().join("capture"), |lease| lease.directory().to_owned());
    let identity = lease
        .as_ref()
        .map_or_else(|| culprit_admission::observation_identity().unwrap(), |lease| lease.identity().clone());
    let (source, mut rows) = crate::capture_fixtures::statement_work::statement_work_evidence_cases().remove(0);
    if matches!(mode, Mode::LateClock) {
        let TelemetryRecord::Operational(row) = &mut rows[0] else { panic!() };
        let culprit_core::ObservationBody::StatementCounters(point) = &mut row.body else { panic!() };
        point.observed_at = culprit_model::UtcInstant::parse("2020-01-01T12:00:02Z").unwrap();
    }
    if matches!(mode, Mode::LateError | Mode::CancelAfterPrefix) {
        rows.truncate(1);
    }
    let script = Arc::new(Script {
        source,
        rows,
        mode,
        directory: directory.clone(),
        cancellation: CancellationToken::new(),
        calls: Arc::default(),
    });
    let result = collect(
        &SourceGate::default(),
        &ScriptFactory(script.clone()),
        request(),
        &directory,
        identity,
        &script.cancellation,
        lease.as_mut().map(|lease| lease as &mut dyn CaptureReservation),
    )
    .await;
    let manifest = match result {
        Ok(manifest) => manifest,
        Err(error) if matches!(mode, Mode::LateError) => {
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceUnavailable);
            serde_json::from_slice(&std::fs::read(directory.join("manifest.json")).unwrap()).unwrap()
        }
        Err(error) => panic!("scripted capture failed unexpectedly: {error:?}"),
    };
    if let Some(lease) = lease {
        let finished =
            lease.finish_observed_in(CollectorCaptureOutcome::Returned, 1.0, Publication(script.clone())).await;
        if matches!(mode, Mode::RevokedAtClose) {
            assert_eq!(CollectionStop::from_error(&finished.unwrap_err()), CollectionStop::SourceChanged);
        } else {
            finished.unwrap();
        }
    }
    let ready = match outbox {
        Some(outbox) => Some(outbox.status(8, None).await.unwrap().ready),
        None => None,
    };
    let calls = script.calls.lock().unwrap().clone();
    Captured { _root: root, directory, manifest, calls, ready }
}

#[tokio::test]
async fn paged_statement_rows_reach_a_strict_final_capture_in_collect_once_and_outbox() {
    for outbox in [false, true] {
        let capture = capture(Mode::Complete, outbox).await;
        assert_eq!(capture.manifest.status, CollectionStatus::Complete);
        assert_eq!(capture.manifest.files[0].rows, 2);
        assert_eq!(capture.calls, ["describe", "begin", "next", "next", "recheck", "close"]);
        assert_eq!(capture.manifest.source_queries, 3, "final disk verification cannot requery the native source");
        assert_eq!(capture.ready, outbox.then_some(1));
    }
}

#[tokio::test]
async fn a_native_point_after_the_final_native_clock_never_becomes_complete_or_ready() {
    for outbox in [false, true] {
        let capture = capture(Mode::LateClock, outbox).await;
        assert_eq!(capture.manifest.status, CollectionStatus::Incomplete(CollectionStop::InvalidPage));
        assert_eq!(capture.manifest.files[0].rows, 2, "provisional original evidence remains retained");
        assert!(!capture.manifest.references.integrity_complete);
        assert_eq!(capture.calls.last(), Some(&"close"));
        assert_eq!(capture.ready, outbox.then_some(0));
    }
}

#[tokio::test]
async fn late_errors_and_caller_cancellation_keep_the_positive_prefix_without_final_verification_or_replacement() {
    for mode in [Mode::LateError, Mode::CancelAfterPrefix] {
        for outbox in [false, true] {
            let capture = capture(mode, outbox).await;
            assert!(matches!(capture.manifest.status, CollectionStatus::Incomplete(_)));
            assert_eq!(capture.manifest.files[0].rows, 1);
            assert_eq!(capture.calls, ["describe", "begin", "next", "next", "close"]);
            assert!(!capture.manifest.references.integrity_complete);
            let path = capture.directory.join(&capture.manifest.files[0].file);
            let row: ExportedRecord = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            assert!(matches!(row.record, TelemetryRecord::Operational(_)));
            assert_eq!(capture.ready, outbox.then_some(0));
        }
    }
}

#[tokio::test]
async fn final_disk_proof_runs_after_the_original_close_and_rejects_changed_bytes_for_both_capture_routes() {
    for outbox in [false, true] {
        let capture = capture(Mode::ChangeBytes, outbox).await;
        assert_eq!(capture.manifest.status, CollectionStatus::Incomplete(CollectionStop::InvalidPage));
        assert_eq!(capture.manifest.files[0].rows, 2);
        assert_eq!(capture.calls.iter().filter(|call| **call == "close").count(), 1);
        assert_eq!(capture.ready, outbox.then_some(0));
    }
}

#[tokio::test]
async fn revoked_capture_authority_prevents_native_start_or_publication_without_losing_settlement() {
    let capture_at_start = capture(Mode::RevokedBeforeObservation, true).await;
    assert_eq!(capture_at_start.calls, ["close"]);
    assert_eq!(capture_at_start.manifest.status, CollectionStatus::Incomplete(CollectionStop::SourceChanged));
    assert_eq!(capture_at_start.ready, Some(0));

    let capture_at_close = capture(Mode::RevokedAtClose, true).await;
    assert_eq!(capture_at_close.calls, ["describe", "begin", "next", "next", "recheck", "close"]);
    assert_eq!(capture_at_close.manifest.status, CollectionStatus::Complete);
    assert_eq!(capture_at_close.ready, Some(0));
    let outbox = Outbox::open(fixture_admission(), &capture_at_close._root.path().join("outbox")).unwrap();
    assert!(ArchiveOutbox::next_archive(&outbox.delivery(), 1).await.unwrap().is_empty());
}
