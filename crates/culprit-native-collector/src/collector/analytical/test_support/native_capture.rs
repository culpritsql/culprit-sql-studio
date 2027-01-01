//! The existing native-fixture capture implementation, shared without provider or Engine dependencies.
//! Actual source, final witness, lease, canonical bytes and close ownership remain with production collection.

use crate::collector::{
    capture::{CaptureResult, SourceFactory, collect_diagnosed},
    diagnostics::{DiagnosticPolicies, analyze_pending},
    outbox::{CaptureRoute, Outbox},
};
use culprit_admission::SourceGate;
use culprit_core::telemetry::*;
use culprit_model::Result;
use culprit_model::{
    CaptureIdentity,
    error::PressureReading,
    error_detail::CollectionStop,
    plan::{DefinitionPayload, digest},
};
use culprit_protocol::{
    CollectionStatus, CollectionSubject, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, OutboxLimits,
    collector_fleet::{ActivityPolicy, MissingIdentity},
};
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
const MAX_MANIFEST_BYTES: usize = 128 * 1024;
/// The collector asks again a minute after a busy server put a read off. Nobody else needs that minute here.
const ASK_AGAIN_AFTER: Duration = Duration::from_secs(1);
const LONGEST_REST: Duration = Duration::from_secs(60);
/// The next poll also asks again for a read that ran out of its time. Three in a row are no accident of a busy machine.
const LATE_POLLS: u32 = 3;

pub struct OwnedCaptures {
    outbox: Outbox,
    _directory: tempfile::TempDir,
    gate: SourceGate,
    may_lack_accounts: bool,
}

pub struct Captured {
    pub manifest: Box<CollectionManifest>,
    pub records: Vec<ExportedRecord>,
    manifest_sha256: String,
    manifest_path: PathBuf,
    /// Whole capture/export time is separate from native reader client accounting, never database CPU/I/O.
    pub capture_export_ms: f64,
}

/// What the collector asks about an incident.
pub struct CaseQuestion {
    pub selector: RecipeSelector,
    pub selection: CollectionSelection,
    /// An approval of its read has to be for exactly this.
    pub scope: RecipeCostScope,
}

impl OwnedCaptures {
    pub fn new() -> Result<Self> {
        let directory = tempfile::tempdir().map_err(|_| invalid("owned artifact directory could not be created"))?;
        let outbox = Outbox::create(
            crate::collector::capture::test_capture_admission(),
            &directory.path().join("outbox"),
            OutboxLimits::default(),
        )?;
        Ok(Self { outbox, _directory: directory, gate: SourceGate::default(), may_lack_accounts: false })
    }

    /// Also take the captures of a driver that doesn't count its own work. Then only the server knows what they cost.
    pub fn also_without_accounts(self) -> Self {
        Self { may_lack_accounts: true, ..self }
    }

    pub fn delivery(&self) -> crate::collector::outbox::OutboxDelivery {
        self.outbox.delivery()
    }

    /// The selected provider factory receives the real lease identity before its ordinary collector opens.
    /// Only the caller supplies native acquisition; this owner retains files, receipts and settlement once.
    pub async fn capture<F: SourceFactory<BuiltinCaptureFiles>>(
        &mut self,
        connection: &str,
        request: CollectionRequest,
        cancellation: &CancellationToken,
        factory: impl FnMut(&CaptureIdentity) -> F,
    ) -> Result<Captured> {
        self.capture_like_polls(connection, None, request, cancellation, factory).await
    }

    /// Issue the same sealed saved-route association used by the local completed-capture reader.
    pub async fn capture_saved<F: SourceFactory<BuiltinCaptureFiles>>(
        &mut self,
        label: &str,
        route: CaptureRoute<'_>,
        request: CollectionRequest,
        cancellation: &CancellationToken,
        factory: impl FnMut(&CaptureIdentity) -> F,
    ) -> Result<Captured> {
        self.capture_like_polls(label, Some(route), request, cancellation, factory).await
    }

    /// For a source that can be read only once, so nobody can ask again.
    pub async fn capture_saved_once<F: SourceFactory<BuiltinCaptureFiles>>(
        &mut self,
        label: &str,
        route: CaptureRoute<'_>,
        request: CollectionRequest,
        cancellation: &CancellationToken,
        factory: impl FnOnce(&CaptureIdentity) -> F,
    ) -> Result<Captured> {
        self.capture_inner(label, Some(route), request, cancellation, factory).await
    }

    async fn capture_like_polls<F: SourceFactory<BuiltinCaptureFiles>>(
        &mut self,
        label: &str,
        route: Option<CaptureRoute<'_>>,
        request: CollectionRequest,
        cancellation: &CancellationToken,
        mut factory: impl FnMut(&CaptureIdentity) -> F,
    ) -> Result<Captured> {
        let deadline = tokio::time::Instant::now() + LONGEST_REST;
        let mut late = 0;
        loop {
            let captured = self.capture_inner(label, route, request.clone(), cancellation, &mut factory).await;
            let asks_again = match &captured {
                Err(error) if is_put_off(error) => tokio::time::Instant::now() < deadline,
                Err(error) if is_late(error) => {
                    late += 1;
                    late < LATE_POLLS
                }
                _ => false,
            };
            if !asks_again {
                return captured;
            }
            tokio::select! {
                biased;
                () = cancellation.cancelled() => return captured,
                () = tokio::time::sleep(ASK_AGAIN_AFTER) => (),
            }
        }
    }

    async fn capture_inner<F: SourceFactory<BuiltinCaptureFiles>>(
        &mut self,
        label: &str,
        route: Option<CaptureRoute<'_>>,
        request: CollectionRequest,
        cancellation: &CancellationToken,
        factory: impl FnOnce(&CaptureIdentity) -> F,
    ) -> Result<Captured> {
        // The same heap-owned phase retains its lease, collector, final verification and cleanup.
        Box::pin(async {
            let started = Instant::now();
            let mut lease = match route {
                Some(route) => self.outbox.reserve_saved(label, &request, route).await?,
                None => self.outbox.reserve(label, &request).await?,
            };
            let identity = lease.identity().clone();
            let output = lease.directory().to_owned();
            let factory = factory(&identity);
            let captured = collect_diagnosed(
                &self.gate,
                &factory,
                request,
                &output,
                identity.clone(),
                cancellation,
                Some(&mut lease),
            );
            let CaptureResult { manifest, diagnostic } = captured.await.inspect_err(|error| {
                report_failure("capture", error);
                tell_load(error, &[]);
            })?;
            if manifest.capture != identity || identity.revision.is_none() {
                return Err(invalid("native parent did not retain its actual durable lease"));
            }
            if let CollectionStatus::Incomplete(stop) = manifest.status {
                // The capture owner has already settled or declared its native debt. Persist that exact incomplete
                // artifact/status before returning; cancellation never becomes a complete or quiescent parent.
                incomplete(&manifest);
                lease.finish().await?;
                let error = diagnostic.into_iter().fold(stop.error(), culprit_model::Error::with_diagnostic);
                tell_load(&error, manifest.read_metrics.as_ref().map_or(&[], |metrics| &metrics.measured_loads.high));
                return Err(error);
            }
            let is_settled = |metrics: &ReadWorkMetrics| {
                metrics.is_valid()
                    && !metrics.has_unconfirmed_work()
                    && metrics.untracked_tasks == 0
                    && metrics.templates.iter().map(|task| task.completed_tasks).sum::<u32>() == manifest.source_queries
            };
            match &manifest.read_metrics {
                Some(metrics) if is_settled(metrics) => {}
                Some(_) => return Err(invalid("native source work was not completely accounted and settled")),
                None if self.may_lack_accounts => {}
                None => return Err(invalid("native source accounting absent")),
            }
            lease.finish().await?;
            // The immutable original is the verified persisted representation. Native elapsed-time floats can
            // change their last bit during JSON decoding; an in-memory value is not the sealed byte receipt.
            let manifest = Box::new(
                self.outbox
                    .verify(&identity.observation_id)
                    .await
                    .inspect_err(|error| report_failure("durable-verify", error))?,
            );
            let mut records = Vec::new();
            let source = manifest.description.as_ref().ok_or_else(|| invalid("native source descriptor absent"))?;
            for file in &manifest.files {
                let bytes = bounded_read(&output.join(&file.file), file.bytes as usize)?;
                if file.sha256.as_deref() != Some(digest(&bytes).as_str()) {
                    return Err(invalid("native sealed stream digest differs from its durable manifest"));
                }
                for line in bytes.split(|byte| *byte == b'\n').filter(|line| !line.is_empty()) {
                    let row: ExportedRecord =
                        serde_json::from_slice(line).map_err(|_| invalid("native export row could not be decoded"))?;
                    if row.record.stream() != file.stream
                        || row
                            != ExportedRecord::new(source, &identity, row.record.clone())
                                .inspect_err(|error| report_failure("retained-readback-export", error))?
                    {
                        return Err(invalid("native export row differs from its actual source/capture identity"));
                    }
                    records.push(row);
                    if records.len() > manifest.request.budget.max_snapshot_rows as usize {
                        return Err(invalid("native record count exceeded the original source budget"));
                    }
                }
            }
            let manifest_path = output.join("manifest.json");
            let manifest_bytes = bounded_read(&manifest_path, MAX_MANIFEST_BYTES)?;
            Ok(Captured {
                manifest,
                records,
                manifest_sha256: digest(&manifest_bytes),
                manifest_path,
                capture_export_ms: started.elapsed().as_secs_f64() * 1000.0,
            })
        })
        .await
    }

    async fn diagnose(&mut self, connection: &str, subject: CollectionSubject) -> Result<()> {
        let policies = DiagnosticPolicies::for_activity(connection, subject, ActivityPolicy::default())?;
        while analyze_pending(&mut self.outbox, &policies, &CancellationToken::new(), 16, None).await? > 0 {}
        Ok(())
    }

    /// Every incident that the diagnosis has opened in all that has been captured so far, as it wrote it down last. Some
    /// were over before anybody read about them, so nothing follows them any more.
    pub async fn incidents(&mut self, connection: &str, subject: CollectionSubject) -> Result<Vec<DiagnosticEpisode>> {
        self.diagnose(connection, subject).await?;
        let status = self.outbox.status(100, None).await?;
        assert!(status.next_cursor.is_none(), "one owner of captures has more of them than a page");
        let mut last: BTreeMap<String, DiagnosticEpisode> = BTreeMap::new();
        for entry in status.entries {
            let id = entry.capture.observation_id;
            let written = self.outbox.files.run(|| move |files| files.validated(&id)).await?;
            for DiagnosticRevision { episode, .. } in written.diagnostic_revisions {
                if last.get(&episode.id).is_none_or(|known| known.revision < episode.revision) {
                    last.insert(episode.id.clone(), episode);
                }
            }
        }
        Ok(last.into_values().collect())
    }

    /// Those of them that go on, or that still have a question.
    pub async fn open_incidents(
        &mut self,
        connection: &str,
        subject: CollectionSubject,
    ) -> Result<Vec<DiagnosticEpisode>> {
        self.diagnose(connection, subject).await?;
        let page = self.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 16).await?;
        assert!(page.next_cursor.is_none(), "one owner of captures has more scopes than a page");
        Ok(page.checkpoints.into_iter().flat_map(|checkpoint| checkpoint.episodes).collect())
    }

    pub async fn verify_retained(&mut self, capture: &Captured) -> Result<()> {
        self.verify_manifest(&capture.manifest).await?;
        if digest(&bounded_read(&capture.manifest_path, MAX_MANIFEST_BYTES)?) != capture.manifest_sha256 {
            return Err(invalid("original durable manifest bytes changed during holder followup"));
        }
        Ok(())
    }

    async fn verify_manifest(&mut self, expected: &CollectionManifest) -> Result<()> {
        let actual = self.outbox.verify(&expected.capture.observation_id).await?;
        let encoded = |manifest: &CollectionManifest| {
            serde_json::to_value(manifest).map_err(|_| invalid("native manifest could not be encoded"))
        };
        if encoded(&actual)? != encoded(expected)? {
            return Err(invalid("original durable parent changed during holder followup"));
        }
        Ok(())
    }
}

impl Captured {
    pub fn source(&self) -> Result<&CollectionDescription> {
        self.manifest.description.as_ref().ok_or_else(|| invalid("captured native source absent"))
    }
    pub fn capture_ref(&self) -> Result<DiagnosticCaptureRef> {
        Ok(DiagnosticCaptureRef {
            capture: self.manifest.capture.clone(),
            manifest_sha256: self.manifest_sha256.clone().into(),
            source_scope_id: self.source()?.captured_range()?.scope_id,
        })
    }

    pub fn activity_context(&self) -> Result<NativeReadContext> {
        self.source()?.activity_read_context()
    }

    pub fn with_activity_frame<T>(&self, inspect: impl FnOnce(&ActivityFrameEvidence<'_>) -> Result<T>) -> Result<T> {
        let references = (0..self.records.len()).map(|index| self.reference(index)).collect::<Result<Vec<_>>>()?;
        let rows = self
            .records
            .iter()
            .zip(&references)
            .map(|(row, reference)| {
                let TelemetryRecord::Activity(observation) = &row.record else {
                    return Err(invalid("original native Activity row absent"));
                };
                Ok(ActivityFrameRow { observation, reference: Some(reference) })
            })
            .collect::<Result<Vec<_>>>()?;
        inspect(&ActivityFrameEvidence::new(self.source()?, &rows, true)?)
    }

    /// The questions about an incident that start from this read. Another read may have the start of the others.
    pub fn questions(&self, incident: &DiagnosticEpisode) -> Result<Vec<CaseQuestion>> {
        let source = self.source()?;
        let references = (0..self.records.len()).map(|index| self.reference(index)).collect::<Result<Vec<_>>>()?;
        let row = |wanted: &DiagnosticEvidenceRef| {
            references.iter().position(|reference| reference == wanted).map(|index| &self.records[index])
        };
        let mut questions = vec![];
        for selector in incident.primary_questions() {
            let plan = match incident.question_start(&selector) {
                QuestionStart::WholePoll(reference) if row(reference).is_some() => {
                    self.with_activity_frame(|poll| incident.plan_from_poll(&selector, poll))?
                }
                QuestionStart::OneRow(reference) => match row(reference).map(|row| &row.record) {
                    Some(TelemetryRecord::Activity(original)) => incident.plan_focus(source, original, reference)?,
                    _ => continue,
                },
                // A log names the run, and the record of this run is asked for.
                QuestionStart::Record(reference) => match row(reference) {
                    Some(row) => match RecordedExecutionFocus::from_record(source, row, reference) {
                        Some(focus) => {
                            let focus = DiagnosticFocus::RecordedExecution { focus: Box::new(focus) };
                            DiagnosticFocusPlan::Ready(Box::new(focus))
                        }
                        None => continue,
                    },
                    None => continue,
                },
                QuestionStart::WholePoll(_) | QuestionStart::LaterRow(_) => continue,
            };
            if let DiagnosticFocusPlan::Ready(focus) = plan
                && let Some(selection) = focus.activity_selection()
            {
                let scope = RecipeCostScope::from_diagnostic(&incident.scope, &selector);
                questions.push(CaseQuestion { selector, selection, scope });
            }
        }
        for stage in incident.source_reads.iter() {
            let Some(row) = row(&stage.focus.basis) else { continue };
            let question = stage.focus.question;
            let execution = SourceReadExecutionScope::from_context(question, &place_of(source)?)?;
            let plan = incident.plan_source_read_for_execution(&stage.focus, source, row, &execution)?;
            if let DiagnosticFocusPlan::Ready(focus) = plan
                && let DiagnosticFocus::SourceRead { focus } = *focus
            {
                let (scope, execution) = (RecipeCostScope::NativeRead(execution.clone()), Box::new(execution));
                let selection = CollectionSelection::SourceRead { focus, execution };
                questions.push(CaseQuestion { selector: question.selector(), selection, scope });
            }
        }
        Ok(questions)
    }

    pub fn reference(&self, index: usize) -> Result<DiagnosticEvidenceRef> {
        let row = self.records.get(index).ok_or_else(|| invalid("native selected record absent"))?;
        let ordinal = self.records[..index].iter().filter(|prior| prior.record.stream() == row.record.stream()).count();
        DiagnosticEvidenceRef::from_export(self.source()?, &self.manifest_sha256, row, ordinal as u32)
    }
}

/// The server that a question goes to. The rows of a read can leave out whether it lets clients write. The collector knows
/// that from its poll of the same server, and here the read itself says it.
fn place_of(source: &CollectionDescription) -> Result<NativeReadContext> {
    let of_rows = source.source_read_context()?;
    let of_read = source.observation.snapshot_acquisition_context();
    Ok(match of_read.filter(|_| of_rows.missing_part() == Some(MissingIdentity::Role)) {
        Some(of_read) => of_read.clone(),
        None => of_rows,
    })
}

fn bounded_read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = std::fs::File::open(path).map_err(|_| invalid("owned capture artifact could not be opened"))?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid("owned capture artifact could not be read"))?;
    if bytes.len() > limit {
        return Err(invalid("owned capture artifact exceeded its original byte bound"));
    }
    Ok(bytes)
}

fn invalid(reason: &str) -> culprit_model::Error {
    culprit_model::Error::new(culprit_model::ErrorCode::InvalidInput, reason)
}

/// Whether the server was too busy for this read.
fn is_put_off(error: &culprit_model::Error) -> bool {
    CollectionStop::from_error(error) == CollectionStop::Pressure
}

/// Whoever waits for a read that was put off has to be told which load was too high. A page of Query Store says only that
/// it stopped, so what the read `measured` counts too. That can be more than the load that decided.
fn tell_load(error: &culprit_model::Error, measured: &[PressureReading]) {
    if !is_put_off(error) {
        return;
    }
    let decided = error.diagnostic().and_then(|diagnostic| diagnostic.pressure.as_ref());
    let high = decided.map_or(measured, std::slice::from_ref);
    let high = high.iter().filter(|load| load.is_known()).collect::<Vec<_>>();
    assert!(!high.is_empty(), "a read was put off without the load that was too high: {error:?}");
    eprintln!("owned capture put off by a busy server: {}", serde_json::json!(high));
}

/// Whether a statement of this read reached the time limit that the collector gives it, and has ended for certain.
fn is_late(error: &culprit_model::Error) -> bool {
    let stopped = error.diagnostic().and_then(|diagnostic| diagnostic.stopped_read.as_ref());
    let has_ended = |read: &&culprit_model::error::StoppedRead| {
        read.statement.is_some() && read.limit.is_some() && read.stop_confirmed
    };
    let Some(stopped) = stopped.filter(has_ended) else { return false };
    let is_late = CollectionStop::from_error(error) == CollectionStop::TimedOut;
    if is_late {
        eprintln!("owned capture ran out of time: {}", serde_json::json!(stopped));
    }
    is_late
}

pub fn report_failure(stage: &str, error: &culprit_model::Error) {
    eprintln!(
        "owned capture boundary failure: {}",
        serde_json::json!({"stage":stage,"code":error.code,"stop":CollectionStop::from_error(error)})
    );
}
fn incomplete(manifest: &CollectionManifest) {
    eprintln!(
        "owned capture incomplete: {}",
        serde_json::json!({
            "source_queries":manifest.source_queries,
            "source_is_final_snapshot":manifest.description.as_ref().is_some_and(|source|source.observation.snapshot().is_some()),
            "files":manifest.files.iter().map(|file|serde_json::json!({"stream":file.stream,"status":file.status,"rows":file.rows,"pages":file.pages,"bytes":file.bytes})).collect::<Vec<_>>(),
            "reference_integrity_complete":manifest.references.integrity_complete,
            "read_metrics_valid":manifest.read_metrics.as_ref().map(ReadWorkMetrics::is_valid),
            "native_work_unconfirmed":manifest.read_metrics.as_ref().map(ReadWorkMetrics::has_unconfirmed_work),
            "high_loads":manifest.read_metrics.as_ref().map(|metrics|&metrics.measured_loads.high),
            "stopped_read":manifest.stopped_read,
            "read_templates":manifest.read_metrics.as_ref().map(|metrics|metrics.templates.iter().map(|metric|serde_json::json!({
                "template_id":metric.template_id,"completed_tasks":metric.completed_tasks,
                "failures":metric.failures,"rows_decoded":metric.rows_decoded,
                "template_prefix":match &metric.statement {
                    DefinitionPayload::Available{text,..}=>Some(text.chars().take(160).collect::<String>()),
                    DefinitionPayload::Unavailable{..}=>None,
                },
            })).collect::<Vec<_>>()),
        })
    );
}

#[cfg(test)]
mod tests;
