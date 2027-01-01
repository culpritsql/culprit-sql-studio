//! Outbox transactions retain file ownership on a blocking worker while async source cancellation remains runnable.

use super::{
    Files, OutboxQuarantines, Reservation, SelectedInput, UnsettledCapture, extensions, problem,
    records::connection_control as record,
    returning::Returning,
    room::Room,
    service_records::{SavedRecords, ServiceRecords},
};
use crate::collector::{
    blocking_state::{BlockingAccess, BlockingState},
    capture::CaptureAdmission,
};
use culprit_collector::journal_open::Writes;
use culprit_collector_host::outbox::room::{QueueRoom, Space};
use culprit_core::telemetry::*;
use culprit_model::locate_error;
use culprit_model::{CaptureIdentity, error_detail::OutboxProblem};
use culprit_model::{Error, Result};
use culprit_protocol::connection_control::AttemptPurpose;
use culprit_protocol::connection_control::CollectorCaptureOutcome;
use culprit_protocol::{ArchiveOutbox, ArchivedCapture, SourceShutdown};
use culprit_protocol::{
    CapturedRange, DiagnosisRefusal, DiscardedQuarantine, HeldCaptures, OutboxLimits, OutboxRecovery, OutboxReplay,
    QuarantinedCapture, RefusalCause, SourceWorkState, collector_fleet::DiagnosticAttemptReceipt,
};
use std::{collections::BTreeMap, path::Path, sync::Arc};

/// The observation that analysis can't get past and what moved under it. Health reads it beside the writer.
type StaleSlot = tokio::sync::watch::Sender<Option<(String, Option<culprit_model::error::NamedRule>)>>;

/// What samples miss since the start, by connection and cause.
pub(crate) type RefusedDiagnoses = std::collections::BTreeMap<(String, RefusalCause), RefusedSamples>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RefusedSamples {
    pub(crate) samples: u64,
    /// What the newest of them misses, as an example.
    pub(crate) newest: DiagnosisRefusal,
}

fn count_refused_sample(
    counted: &tokio::sync::watch::Sender<RefusedDiagnoses>,
    connection: &str,
    refusals: impl IntoIterator<Item = DiagnosisRefusal>,
) {
    // Several incidents of one sample can break the same rule. That is still one sample.
    let causes =
        refusals.into_iter().map(|refusal| (refusal.cause(), refusal)).collect::<std::collections::BTreeMap<_, _>>();
    counted.send_modify(|counted| {
        for (cause, newest) in causes {
            let key = (connection.to_owned(), cause);
            let samples = counted.get(&key).map_or(0, |before| before.samples) + 1;
            counted.insert(key, RefusedSamples { samples, newest });
        }
    });
}

pub struct Outbox {
    pub(crate) files: BlockingState<Files>,
    recovery_store_id: Option<String>,
    root: Arc<Path>,
    writes: Writes,
    room: Room,
    stale_input: StaleSlot,
    refused_diagnoses: tokio::sync::watch::Sender<RefusedDiagnoses>,
    quarantined: tokio::sync::watch::Sender<Vec<QuarantinedCapture>>,
    /// What the analysis can't settle for now, oldest first. A slow turn makes way for the reads that are due, and the
    /// next one goes on behind these.
    pub(crate) set_aside: Vec<(SelectedInput, Error)>,
    /// Evidence is held for the current step. A new process may find some of the last one.
    pub(crate) holds_evidence: bool,
    pub(super) unusable: super::unusable::Remembered,
    pub(super) untold: super::unusable::Untold,
    returning: Returning,
    records: ServiceRecords,
}

/// Works beside the reads and the analysis, on what the archive gives back. It borrows the queue only to share it, so it
/// can't reserve a capture and holds no evidence.
#[cfg(feature = "analytical-delivery")]
pub(crate) struct OutboxBeside(Outbox);
#[cfg(feature = "analytical-delivery")]
impl std::ops::Deref for OutboxBeside {
    type Target = Outbox;
    fn deref(&self) -> &Outbox {
        &self.0
    }
}
/// Delivery can inspect and prepare sealed captures while the source runner owns the capture interface.
/// Every handle retains the same filesystem owner and serialized journal access.
#[derive(Clone)]
pub struct OutboxDelivery {
    pub(crate) files: BlockingState<Files>,
    recovery_store_id: Option<String>,
    pub(super) root: Arc<Path>,
    writes: Writes,
    room: Room,
    #[cfg(any(test, feature = "analytical-delivery"))]
    stale_input: StaleSlot,
    refused_diagnoses: tokio::sync::watch::Sender<RefusedDiagnoses>,
    quarantined: tokio::sync::watch::Sender<Vec<QuarantinedCapture>>,
    pub(super) untold: super::unusable::Untold,
    #[cfg(any(test, feature = "analytical-delivery"))]
    returning: Returning,
    records: ServiceRecords,
}
/// A host may fence publication with the authority captured before the source was read.
pub trait CapturePublication: Send + 'static {
    fn publish<T>(self, capture: impl FnOnce() -> Result<T>) -> Result<T>;
}

pub struct CaptureLease<'a> {
    pub(super) outbox: &'a mut Outbox,
    reservation: Reservation,
}
impl Outbox {
    pub(crate) fn create_with_extensions(
        capture_admission: Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>,
        path: &Path,
        limits: OutboxLimits,
        extensions: Box<dyn extensions::OutboxExtensions>,
    ) -> Result<Self> {
        Self::from_files(Files::create_with_extensions(capture_admission, path, limits, extensions)?)
    }
    pub(crate) fn create_remote_with_extensions(
        capture_admission: Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>,
        path: &Path,
        limits: OutboxLimits,
        store_id: &str,
        extensions: Box<dyn extensions::OutboxExtensions>,
    ) -> Result<Self> {
        Self::from_files(Files::create_remote_with_extensions(capture_admission, path, limits, store_id, extensions)?)
    }
    /// Initialize allocation from a freshly acquired remote epoch and the recovered sequence high-water mark.
    /// The caller must establish source quiescence separately before resuming after volume loss. This method
    /// never clears an existing source-work debt and refuses local-only namespaces.
    pub async fn begin_remote_epoch(
        &mut self,
        fence: &culprit_evidence::delivery::mutations::Fence,
        high_sequence: u64,
    ) -> Result<()> {
        self.files
            .run(|| {
                let fence = fence.clone();
                move |files| files.begin_remote_epoch(&fence, high_sequence)
            })
            .await
    }
    /// Bind allocation for local-only diagnostics while native source activation remains independently fenced.
    pub async fn begin_diagnostic_epoch(
        &mut self,
        fence: &culprit_evidence::delivery::mutations::Fence,
        high_sequence: u64,
    ) -> Result<()> {
        self.files
            .run(|| {
                let fence = fence.clone();
                move |files| files.begin_diagnostic_epoch(&fence, high_sequence)
            })
            .await
    }
    pub(crate) fn open_with_extensions(
        capture_admission: Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>,
        path: &Path,
        extensions: Box<dyn extensions::OutboxExtensions>,
    ) -> Result<Self> {
        Self::from_files(Files::open_with_extensions(capture_admission, path, extensions)?)
    }
    fn from_files(files: Files) -> Result<Self> {
        let saved = SavedRecords::read(&files)?;
        let recovery_store_id = match &files.authority {
            super::RevisionAuthority::Local => None,
            super::RevisionAuthority::Recovery { store_id } => Some(store_id.clone()),
        };
        let root = Arc::from(files.root.as_path());
        let quarantined = files.quarantined.clone();
        let writes = files.journal.writes().clone();
        let files = BlockingState::new(files, || locate_error!(problem(OutboxProblem::Storage)));
        Ok(Self {
            records: saved.beside(files.clone()),
            files,
            recovery_store_id,
            root,
            writes,
            room: Room::default(),
            stale_input: StaleSlot::new(None),
            refused_diagnoses: Default::default(),
            quarantined,
            set_aside: vec![],
            holds_evidence: true,
            unusable: Default::default(),
            untold: Default::default(),
            returning: Returning::default(),
        })
    }
    #[cfg(feature = "analytical-delivery")]
    pub(crate) fn beside(&self) -> OutboxBeside {
        OutboxBeside(Self {
            files: self.files.clone(),
            recovery_store_id: self.recovery_store_id.clone(),
            root: self.root.clone(),
            writes: self.writes.clone(),
            room: self.room.clone(),
            stale_input: self.stale_input.clone(),
            refused_diagnoses: self.refused_diagnoses.clone(),
            quarantined: self.quarantined.clone(),
            set_aside: vec![],
            holds_evidence: false,
            unusable: self.unusable.clone(),
            untold: self.untold.clone(),
            returning: self.returning.clone(),
            records: self.records.clone(),
        })
    }
    pub(crate) fn returning(&self) -> &Returning {
        &self.returning
    }
    /// What failed here, and what is known about earlier runs.
    pub fn records(&self) -> &ServiceRecords {
        &self.records
    }
    /// Room freed after this call wakes the receiver, so take it before trying.
    pub(crate) fn room_freed(&self) -> tokio::sync::watch::Receiver<()> {
        self.room.freed()
    }
    /// True when the queue is only full for now, so the caller can keep its work and try again.
    pub(crate) fn refused_for_room(&self, error: &Error) -> bool {
        self.room.refused(error)
    }
    /// Every read that is due has room. No other work needs more than a read, so nothing waits for room any more.
    pub(crate) fn has_room(&self) {
        self.room.found();
    }
    pub(crate) fn left_stale(&self, input: Option<(String, Error)>) {
        self.stale_input.send_replace(
            input.map(|(observation, moved)| (observation, crate::collector::quarantine::code_rule(&moved))),
        );
    }
    /// With a queue that is never empty no turn ends, so what is settled since counts at once.
    pub(crate) fn got_past(&self, observation: &str) {
        self.stale_input.send_if_modified(|stale| stale.take_if(|(stuck, _)| stuck == observation).is_some());
    }
    pub(crate) fn refused_diagnosis(
        &self,
        connection: &str,
        target: &culprit_protocol::CollectionTarget,
        refusal: DiagnosisRefusal,
    ) {
        self.refused_sample(connection, target, [refusal]);
    }
    pub(crate) async fn tell(&self, lost: Vec<super::LostDiagnosis>) -> Result<()> {
        for super::LostDiagnosis { connection, target, refusal, is_poll } in lost {
            if is_poll {
                self.records.poll_done(&connection, Some(&refusal)).await?;
            }
            self.refused_diagnosis(&connection, &target, refusal);
        }
        Ok(())
    }
    pub(crate) async fn is_quarantined(&self, observation_id: &str) -> Result<bool> {
        let id = observation_id.to_owned();
        self.files.run(|| move |files| files.is_quarantined(&id)).await
    }
    /// Everything that one sample misses. An input that came back from the archive has a digest in place of the
    /// connection, which tells nobody anything.
    pub(crate) fn refused_sample(
        &self,
        connection: &str,
        target: &culprit_protocol::CollectionTarget,
        refusals: impl IntoIterator<Item = DiagnosisRefusal>,
    ) {
        let name = if culprit_model::valid_digest(connection) { target.name() } else { connection };
        count_refused_sample(&self.refused_diagnoses, name, refusals);
    }
    pub fn recovery_store_id(&self) -> Option<&str> {
        self.recovery_store_id.as_deref()
    }
    /// Read the exact allocated manifest without granting native rights or acknowledging diagnostic work.
    /// A missing initial file is the only successful result without a manifest digest.
    pub async fn attempt_receipt(
        &self,
        identity: &CaptureIdentity,
        investigation: Option<&DiagnosticInvestigationLineage>,
    ) -> Result<DiagnosticAttemptReceipt> {
        self.files
            .run(|| {
                let identity = identity.clone();
                let investigation = investigation.cloned();
                move |files| files.attempt_receipt(&identity, investigation.as_ref())
            })
            .await
    }
    pub fn delivery(&self) -> OutboxDelivery {
        OutboxDelivery {
            files: self.files.clone(),
            recovery_store_id: self.recovery_store_id.clone(),
            root: self.root.clone(),
            writes: self.writes.clone(),
            room: self.room.clone(),
            #[cfg(any(test, feature = "analytical-delivery"))]
            stale_input: self.stale_input.clone(),
            refused_diagnoses: self.refused_diagnoses.clone(),
            quarantined: self.quarantined.clone(),
            untold: self.untold.clone(),
            #[cfg(any(test, feature = "analytical-delivery"))]
            returning: self.returning.clone(),
            records: self.records.clone(),
        }
    }
    pub(crate) async fn inspect_with_metadata(path: &Path, limit: u32, cursor: Option<&str>) -> Result<OutboxStatus> {
        let path = path.to_owned();
        let cursor = cursor.map(str::to_owned);
        let language = culprit_model::i18n::LanguageContext::current();
        tokio::task::spawn_blocking(move || {
            language.run(|| Files::inspect_with_metadata(&path, limit, cursor.as_deref()))
        })
        .await
        .map_err(|_| locate_error!(problem(OutboxProblem::Storage)))?
    }
    /// Inspect one locally recorded manifest without acquiring the active owner or reading native payloads.
    /// None means this allocated capture has not published its initial file; it is never a completed empty read.
    pub async fn inspect_manifest(path: &Path, observation_id: &str) -> Result<Option<CollectionManifest>> {
        let path = path.to_owned();
        let observation_id = observation_id.to_owned();
        let language = culprit_model::i18n::LanguageContext::current();
        tokio::task::spawn_blocking(move || language.run(|| super::attempts::inspect_manifest(&path, &observation_id)))
            .await
            .map_err(|_| locate_error!(problem(OutboxProblem::Storage)))?
    }
    pub async fn replay(
        capture_admission: Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>,
        path: &Path,
        observation_id: &str,
        destination: &Path,
    ) -> Result<OutboxReplay> {
        let path = path.to_owned();
        let observation_id = observation_id.to_owned();
        let destination = destination.to_owned();
        let language = culprit_model::i18n::LanguageContext::current();
        tokio::task::spawn_blocking(move || {
            language.run(|| Files::replay(capture_admission.as_ref(), &path, &observation_id, &destination))
        })
        .await
        .map_err(|_| locate_error!(problem(OutboxProblem::Storage)))?
    }
    pub async fn status(&self, limit: u32, cursor: Option<&str>) -> Result<OutboxStatus> {
        self.delivery().status(limit, cursor).await
    }
    /// Check the saved archive before recovery is allowed to change unfinished captures.
    #[cfg(feature = "analytical-delivery")]
    pub(crate) fn require_store(&self, store_id: &str) -> Result<()> {
        if self.recovery_store_id() != Some(store_id) {
            return Err(locate_error!(culprit_model::error_detail::DeliveryProblem::DestinationChanged.error()));
        }
        Ok(())
    }
    /// Ask after recovery. Until then an interrupted read still counts with everything that it could have written.
    #[cfg(feature = "analytical-delivery")]
    pub(crate) async fn set_limits(&mut self, limits: &OutboxLimits) -> Result<()> {
        let limits = limits.clone();
        self.files
            .run(|| {
                move |files| {
                    let now = files.journal.limits();
                    if limits.max_captures < now.max_captures || limits.max_bytes < now.max_bytes {
                        // If the queue holds more, the archive can make the room before the next try.
                        files.journal.with_tx(super::records::diagnostics::release_open_incidents)?;
                        let finishable = |conn: &super::repository::JournalRead<'_>| {
                            QueueRoom::require_finishable(conn, &limits, DIAGNOSTIC_CONTROLLER_VERSION)
                        };
                        files.journal.with_conn(finishable)?;
                    }
                    files.journal.set_limits(&limits)
                }
            })
            .await
    }

    /// As if the queue had no room to spare.
    #[cfg(test)]
    pub(crate) async fn needs_room(&self) {
        let release = super::records::diagnostics::release_open_incidents;
        self.files.run(|| move |files| files.journal.with_tx(release)).await.unwrap();
    }

    pub async fn recover(&mut self) -> Result<OutboxRecovery> {
        self.files.run(|| |files| files.recover()).await
    }
    /// Explicitly reclaim an unpublished failed capture. An unsettled source or a referenced
    /// capture cannot be discarded. Recovery completes a deletion after its intent is durable.
    pub async fn discard_incomplete(&mut self, observation_id: &str) -> Result<()> {
        let id = observation_id.to_owned();
        self.files.run(|| move |files| files.discard(&id, false)).await?;
        self.room.free();
        Ok(())
    }
    /// Gives up a capture whose files failed an integrity check, with the analysis it still owed.
    pub async fn discard_quarantined(&mut self, observation_id: &str) -> Result<()> {
        let id = observation_id.to_owned();
        self.files.run(|| move |files| files.discard(&id, true)).await?;
        self.room.free();
        Ok(())
    }
    pub async fn entry(&self, observation_id: &str) -> Result<OutboxEntry> {
        let id = observation_id.to_owned();
        self.files.run(|| move |files| files.journal.capture(&id).map(super::domain::entry)).await
    }
    pub(crate) async fn discarded_quarantines(&self) -> Result<Vec<DiscardedQuarantine>> {
        self.files.run(|| |files| files.journal.discarded_quarantines()).await
    }
    pub(crate) async fn forget_discarded_quarantines(&mut self) -> Result<()> {
        self.files.run(|| |files| files.journal.forget_discarded_quarantines()).await
    }
    pub(crate) async fn saved_quarantines(&self) -> Result<OutboxQuarantines> {
        self.files.run(|| |files| files.journal.saved_quarantines()).await
    }
    pub async fn unsettled(&self) -> Result<Vec<UnsettledCapture>> {
        self.files.run(|| |files| files.unsettled()).await
    }
    /// The connection's admission record shows that the read behind this capture has ended.
    pub async fn settle_source(&mut self, observation_id: &str) -> Result<()> {
        self.files
            .run(|| {
                let id = observation_id.to_owned();
                move |files| files.settle_source(&id)
            })
            .await
    }
    pub async fn verify(&mut self, observation_id: &str) -> Result<CollectionManifest> {
        self.files
            .run(|| {
                let id = observation_id.to_owned();
                move |files| files.verify(&id)
            })
            .await
    }
    pub async fn captured_range(&self, key: &CapturedRange) -> Result<Option<CaptureIdentity>> {
        self.files
            .run(|| {
                let key = key.clone();
                move |files| files.captured_range(&key)
            })
            .await
    }
    /// Room for the largest poll stays free from now on.
    pub(crate) async fn keep_room_for_poll(&self, poll: Option<Space>) -> Result<()> {
        self.files
            .run(|| {
                move |files| {
                    files.store.kept.poll = poll;
                    Ok(())
                }
            })
            .await
    }
    pub(crate) async fn queue_room(&self) -> Result<QueueRoom> {
        self.files.run(|| |files| files.room()).await
    }
    /// The investigation has written down what became of this capture, so a failed one may leave with its record.
    pub(crate) async fn release_attempt(&self, capture: &CaptureIdentity) -> Result<()> {
        let id = capture.observation_id.clone();
        self.files.run(|| move |files| files.journal.with_tx(|tx| record::release_result(tx, &id))).await
    }
    /// The investigation couldn't write down what became of this capture. If its read failed, the read counts as
    /// unconfirmed until its connection is settled, and the capture stays until then. False if it has ended for sure.
    pub(crate) async fn doubt_attempt(&self, capture: &CaptureIdentity) -> Result<bool> {
        let id = capture.observation_id.clone();
        self.files.run(|| move |files| files.journal.with_tx(|tx| record::doubt(tx, &id))).await
    }
    /// See [`Files::distrust`].
    pub(crate) async fn distrust_attempt(
        &self,
        connection: &str,
        capture: &CaptureIdentity,
        rule: Option<culprit_model::error::NamedRule>,
    ) -> Result<bool> {
        self.files
            .run(|| {
                let (connection, capture, rule) = (connection.to_owned(), capture.clone(), rule.clone());
                move |files| files.distrust(&connection, &capture, rule.as_ref())
            })
            .await
    }
    /// Observe an already-scheduled baseline attempt using frozen configured metadata, without native work.
    /// Without a saved connection nobody could settle a lost read, so only tests may leave it out.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub async fn reserve_connection(
        &mut self,
        label: &str,
        request: &CollectionRequest,
        route_revision: &str,
        engine: culprit_model::EngineId,
    ) -> Result<CaptureLease<'_>> {
        self.reserve_bound(label, request, None, Some((route_revision, engine, AttemptPurpose::Baseline))).await
    }

    pub async fn reserve_saved_connection(
        &mut self,
        label: &str,
        request: &CollectionRequest,
        route: super::CaptureRoute<'_>,
        native_revision: &str,
        engine: culprit_model::EngineId,
        purpose: AttemptPurpose,
    ) -> Result<CaptureLease<'_>> {
        self.reserve_bound(label, request, Some(route), Some((native_revision, engine, purpose))).await
    }

    /// A read that its caller settles by hand. A failed one stays until it is discarded.
    pub async fn reserve_saved(
        &mut self,
        label: &str,
        request: &CollectionRequest,
        route: super::CaptureRoute<'_>,
    ) -> Result<CaptureLease<'_>> {
        self.reserve_bound(label, request, Some(route), None).await
    }

    async fn reserve_bound(
        &mut self,
        label: &str,
        request: &CollectionRequest,
        route: Option<super::CaptureRoute<'_>>,
        control: Option<(&str, culprit_model::EngineId, AttemptPurpose)>,
    ) -> Result<CaptureLease<'_>> {
        let label = label.to_owned();
        let request = request.clone();
        let route = route.map(|route| (route.id.to_owned(), route.generation.to_owned()));
        let control = control.map(|(revision, engine, purpose)| (revision.to_owned(), engine, purpose));
        let reservation = self
            .files
            .run(move || {
                move |files| {
                    let route = route
                        .as_ref()
                        .map(|(id, generation)| {
                            let route = super::CaptureRoute { id, generation };
                            route.validate()?;
                            Ok::<_, culprit_model::Error>(super::completed_capture::CaptureBinding::from(route))
                        })
                        .transpose()?;
                    let control = control
                        .map(|(revision, engine, purpose)| {
                            if request.collection().is_local_output() {
                                return Err(locate_error!(super::problem(OutboxProblem::Integrity)));
                            }
                            let namespace = files.journal.id();
                            super::connection_control::registration(namespace, &revision, &label, engine, purpose)
                        })
                        .transpose()?;
                    files.reserve_with_connection(&label, &request, control.as_ref(), route.as_ref())
                }
            })
            .await?;
        Ok(CaptureLease { outbox: self, reservation })
    }

    /// Without a saved connection nobody could settle a lost read, so only tests may leave it out.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub async fn reserve(&mut self, connection: &str, request: &CollectionRequest) -> Result<CaptureLease<'_>> {
        let reservation = self
            .files
            .run(|| {
                let connection = connection.to_owned();
                let request = request.clone();
                move |files| files.reserve(&connection, &request)
            })
            .await?;
        Ok(CaptureLease { outbox: self, reservation })
    }
}
impl OutboxDelivery {
    pub(crate) async fn acquire_files(&self) -> BlockingAccess<Files> {
        self.files.acquire().await
    }

    /// Changes with every write to the queue.
    pub(crate) fn written(&self) -> u64 {
        self.writes.so_far()
    }

    pub(crate) async fn next_archive(&self, limit: u32) -> Result<Vec<String>> {
        let (next, refused) = self.files.run(|| move |files| files.next_archive(limit)).await?;
        if let Some(error) = refused {
            self.room.refused(&error);
        }
        Ok(next)
    }
    /// The captures that wait for an operator, for each connection that has one.
    pub(crate) async fn held_captures(&self) -> Result<BTreeMap<String, HeldCaptures>> {
        self.files.run(|| |files| files.journal.held()).await
    }
    /// The limit that refused the last write, until something frees room.
    #[cfg(any(test, feature = "analytical-delivery"))]
    pub(crate) fn refusal(&self) -> Option<Error> {
        self.room.refusal()
    }
    /// The captures that were set aside since the last call. Those that a recovery found are in its own report.
    pub(crate) fn take_quarantined(&self) -> Vec<QuarantinedCapture> {
        self.quarantined.send_replace(Vec::new())
    }
    pub fn records(&self) -> &ServiceRecords {
        &self.records
    }
    #[cfg(any(test, feature = "analytical-delivery"))]
    pub(crate) fn returning(&self) -> &Returning {
        &self.returning
    }
    pub(crate) fn refused_diagnoses(&self) -> RefusedDiagnoses {
        self.refused_diagnoses.borrow().clone()
    }
    /// The newest refusal for each connection and cause, with the number of its samples.
    #[cfg(test)]
    pub(crate) fn newest_refusals(&self) -> std::collections::BTreeMap<(String, DiagnosisRefusal), u64> {
        let newest = |((connection, _), counted): (_, RefusedSamples)| ((connection, counted.newest), counted.samples);
        self.refused_diagnoses().into_iter().map(newest).collect()
    }
    /// As if the analysis had just left this out of one sample.
    #[cfg(test)]
    pub(crate) fn lose_answers(&self, connection: &str, refusals: impl IntoIterator<Item = DiagnosisRefusal>) {
        count_refused_sample(&self.refused_diagnoses, connection, refusals);
    }
    /// The input that analysis couldn't get past in its last turn, until it does.
    #[cfg(any(test, feature = "analytical-delivery"))]
    pub(crate) async fn stale_input(&self) -> Result<Option<culprit_protocol::StaleInput>> {
        let Some((observation, moved)) = self.stale_input.borrow().clone() else { return Ok(None) };
        let collected_until_ms = self.files.run(|| move |files| files.journal.collected_until_ms(&observation)).await?;
        Ok(Some(culprit_protocol::StaleInput { moved, collected_until_ms }))
    }
    #[cfg(feature = "analytical-delivery")]
    pub(crate) fn free_room(&self) {
        self.room.free();
    }
    #[cfg(test)]
    pub(crate) async fn archive_range(&self, id: &str) -> Result<Option<String>> {
        self.files
            .run(|| {
                let id = id.to_owned();
                move |files| files.archive_range(&id)
            })
            .await
    }
    pub(crate) async fn mark_archived(&self, range: &culprit_core::evidence::CommittedRange) -> Result<()> {
        self.files
            .run(|| {
                let range = range.clone();
                move |files| files.mark_archived(&range)
            })
            .await?;
        self.room.free();
        Ok(())
    }
    pub(crate) async fn quarantine_archive(
        &self,
        id: &str,
        rule: Option<culprit_model::error::NamedRule>,
    ) -> Result<()> {
        self.files
            .run(|| {
                let (id, rule) = (id.to_owned(), rule.clone());
                move |files| files.quarantine_archive(&id, rule.as_ref())
            })
            .await
    }
    pub fn recovery_store_id(&self) -> Option<&str> {
        self.recovery_store_id.as_deref()
    }
    #[cfg(test)]
    pub(crate) async fn eviction_candidate(&self, id: &str) -> Result<Option<bool>> {
        self.files
            .run(|| {
                let id = id.to_owned();
                move |files| files.eviction_candidate(&id)
            })
            .await
    }
    /// Returns false while the capture is the latest activity checkpoint required by the next source poll.
    pub async fn evict(&self, committed: &culprit_core::evidence::CommittedRange) -> Result<bool> {
        let evicted = self
            .files
            .run(|| {
                let committed = committed.clone();
                move |files| files.evict(&committed)
            })
            .await?;
        if evicted {
            self.room.free();
        }
        Ok(evicted)
    }
    pub async fn status(&self, limit: u32, cursor: Option<&str>) -> Result<OutboxStatus> {
        self.files
            .run(|| {
                let cursor = cursor.map(str::to_owned);
                move |files| files.status(limit, cursor.as_deref())
            })
            .await
    }
    pub async fn prepare(
        &self,
        observation_id: &str,
        contract: culprit_evidence::delivery::contract::Contract,
        advances: Vec<culprit_evidence::delivery::evidence::StreamAdvance>,
    ) -> Result<culprit_collector::delivery::evidence::PreparedRange<NativeRange>> {
        self.files
            .run(|| {
                let id = observation_id.to_owned();
                move |files| files.prepare_delivery(&id, contract, advances)
            })
            .await
    }
}
#[async_trait::async_trait]
impl
    ArchiveOutbox<
        culprit_evidence::delivery::contract::Contract,
        culprit_collector::delivery::evidence::PreparedRange<NativeRange>,
        culprit_core::evidence::CommittedRange,
    > for OutboxDelivery
{
    fn recovery_store_id(&self) -> Option<&str> {
        OutboxDelivery::recovery_store_id(self)
    }

    fn written(&self) -> u64 {
        OutboxDelivery::written(self)
    }

    async fn next_archive(&self, limit: u32) -> Result<Vec<String>> {
        OutboxDelivery::next_archive(self, limit).await
    }

    async fn prepare_archive(
        &self,
        observation: &str,
        contract: culprit_evidence::delivery::contract::Contract,
    ) -> Result<culprit_collector::delivery::evidence::PreparedRange<NativeRange>> {
        self.prepare(observation, contract, vec![]).await
    }

    async fn mark_archived(&self, range: &culprit_core::evidence::CommittedRange) -> Result<()> {
        OutboxDelivery::mark_archived(self, range).await
    }

    async fn quarantine_archive(&self, observation: &str, rule: Option<culprit_model::error::NamedRule>) -> Result<()> {
        OutboxDelivery::quarantine_archive(self, observation, rule).await
    }

    async fn note_set_aside(&self, observation: &str) -> Result<()> {
        self.files
            .run(|| {
                let output = observation.to_owned();
                move |files: &mut Files| {
                    files.journal.with_accounted_tx(|tx| super::records::answers::output_is_lost(tx, &output))
                }
            })
            .await
    }

    async fn is_quarantined(&self, observation: &str) -> Result<bool> {
        self.files
            .run(|| {
                let id = observation.to_owned();
                move |files| files.is_quarantined(&id)
            })
            .await
    }

    async fn next_eviction(&self, limit: u32) -> Result<Vec<ArchivedCapture>> {
        let work = move |files: &mut Files| Ok((files.retire_attempts()?, files.next_eviction(limit)?));
        let (retired, next) = self.files.run(|| work).await?;
        if retired {
            self.room.free();
        }
        Ok(next)
    }

    async fn evict(&self, range: &culprit_core::evidence::CommittedRange) -> Result<bool> {
        OutboxDelivery::evict(self, range).await
    }
}

impl CaptureLease<'_> {
    pub(crate) fn binding_seal(&self) -> Option<super::saved_binding::SavedBindingSeal> {
        super::saved_binding::for_capture(&self.reservation.entry)
    }

    pub fn identity(&self) -> &CaptureIdentity {
        &self.reservation.entry.identity
    }
    pub fn directory(&self) -> &Path {
        &self.reservation.directory
    }
    /// The last transition acknowledged by the journal for this reservation.
    pub fn source_work(&self) -> SourceWorkState {
        self.reservation.entry.source_work
    }
    pub async fn source_started(&mut self) -> Result<()> {
        self.record_source_work(SourceWorkState::Active).await
    }
    pub(crate) async fn source_closed(&mut self, shutdown: SourceShutdown) -> Result<()> {
        self.record_source_work(match shutdown {
            SourceShutdown::Quiescent => SourceWorkState::Quiescent,
            SourceShutdown::Unconfirmed => SourceWorkState::Unconfirmed,
        })
        .await
    }
    async fn record_source_work(&mut self, work: SourceWorkState) -> Result<()> {
        self.outbox
            .files
            .run(|| {
                let entry = self.reservation.entry.clone();
                move |files| files.journal.source_work(&entry, work)
            })
            .await?;
        self.reservation.entry.source_work = work;
        Ok(())
    }
    /// Gives the reservation back, with its files and its room. Only for a read that sent nothing.
    pub async fn withdraw(self) -> Result<()> {
        self.outbox.files.run(|| move |files| files.withdraw(&self.reservation)).await?;
        self.outbox.room.free();
        Ok(())
    }
    /// Retain the real collector API result separately from actual SourceWorkState/finalization.
    pub async fn finish_observed(self, outcome: CollectorCaptureOutcome, elapsed_ms: f64) -> Result<()> {
        let completion = super::connection_control::Completion::new(outcome, elapsed_ms)?;
        self.outbox.files.run(|| move |files| files.finish_with_connection(self.reservation, Some(completion))).await
    }
    pub async fn finish_observed_in(
        self,
        outcome: CollectorCaptureOutcome,
        elapsed_ms: f64,
        authority: impl CapturePublication,
    ) -> Result<()> {
        let completion = super::connection_control::Completion::new(outcome, elapsed_ms)?;
        self.publish_in(authority, move |files, reservation| {
            files.finish_with_connection(reservation, Some(completion))
        })
        .await
    }

    async fn publish_in<T: Send + 'static>(
        self,
        authority: impl CapturePublication,
        publish: impl FnOnce(&mut Files, Reservation) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.outbox
            .files
            .run(|| {
                move |files| {
                    let entry = self.reservation.entry.clone();
                    let mut attempted = false;
                    let result = authority.publish(|| {
                        attempted = true;
                        publish(files, self.reservation)
                    });
                    if !attempted {
                        // Refused evidence is terminal even if a complete manifest was written during settlement.
                        files.refuse_publication(&entry)?;
                    }
                    result
                }
            })
            .await
    }

    /// Commit an already closed, bounded file read through the ordinary original-evidence transaction.
    pub async fn finish_file_page(
        self,
        source: CollectionDescription,
        records: Vec<TelemetryRecord>,
        authority: impl CapturePublication,
    ) -> Result<crate::collector::capture::CaptureResult> {
        self.publish_in(authority, move |files, reservation| files.write_file_page(reservation, source, records)).await
    }

    pub async fn finish(self) -> Result<()> {
        self.outbox.files.run(|| move |files| files.finish(self.reservation)).await
    }
}

#[async_trait::async_trait]
impl crate::collector::capture::CaptureReservation for CaptureLease<'_> {
    fn binding_seal(&self) -> Option<culprit_collector::capture_binding::SavedBindingSeal> {
        CaptureLease::binding_seal(self)
    }
    async fn source_started(&mut self) -> Result<()> {
        CaptureLease::source_started(self).await
    }
    async fn source_closed(&mut self, shutdown: SourceShutdown) -> Result<()> {
        CaptureLease::source_closed(self, shutdown).await
    }
}
