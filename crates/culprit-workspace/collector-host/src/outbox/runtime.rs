//! Outbox transactions retain file ownership on a blocking worker while async source cancellation remains runnable.
use super::{Files, OutboxQuarantines, Reservation, problem};
use crate::{
    blocking_state::{BlockingAccess, BlockingState},
    capture::CaptureAdmission,
    delivery,
};
use culprit_core::telemetry::*;
use culprit_model::Result;
use culprit_model::locate_error;
use culprit_protocol::{ArchiveCandidate, ArchiveOutbox, ArchivePage, SourceShutdown};
use std::{path::Path, sync::Arc};

pub struct Outbox {
    pub(super) files: BlockingState<Files>,
    recovery_store_id: Option<String>,
    root: Arc<Path>,
}
/// Delivery can inspect and prepare sealed captures while the source runner owns the capture interface.
/// Every handle retains the same filesystem owner and serialized journal access.
#[derive(Clone)]
pub struct OutboxDelivery {
    files: BlockingState<Files>,
    recovery_store_id: Option<String>,
    pub(super) root: Arc<Path>,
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
    pub fn create(
        capture_admission: Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>,
        path: &Path,
        limits: OutboxLimits,
    ) -> Result<Self> {
        Ok(Self::from_files(Files::create(capture_admission, path, limits)?))
    }
    pub fn create_remote(
        capture_admission: Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>,
        path: &Path,
        limits: OutboxLimits,
        store_id: &str,
    ) -> Result<Self> {
        Ok(Self::from_files(Files::create_remote(capture_admission, path, limits, store_id)?))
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
    pub async fn restore_diagnostic_input(
        &mut self,
        connection: &str,
        recovered: delivery::diagnostic_recovery::RecoveredDiagnosticInput,
        recovery: &dyn delivery::recovery::RecoveryStore<NativeRange>,
    ) -> Result<()> {
        let (range, rows) = recovered.into_parts();
        if self.recovery_store_id() != Some(recovery.id()) || range.store_id() != recovery.id() {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        let parent = culprit_evidence::delivery::heads::capture_reference(range.manifest())?;
        let generation =
            self.files.run(|| |files| super::investigations::retirement::generation(&files.journal.conn)).await?;
        if !recovery.diagnostic_input_pending(&parent, DIAGNOSTIC_CONTROLLER_VERSION).await? {
            return Ok(());
        }
        let input = super::investigations::RestoredInput {
            store_id: range.store_id().into(),
            parent,
            source: range.manifest().source.clone(),
            investigation: range.manifest().investigation.clone(),
            connection: connection.into(),
            rows,
        };
        self.files.run(|| move |files| files.restore_diagnostic_input_at_generation(input, generation)).await
    }
    /// Cache authenticated original evidence without adding or acknowledging diagnostic work.
    pub async fn cache_diagnostic_evidence(
        &mut self,
        connection: &str,
        recovered: delivery::diagnostic_recovery::RecoveredDiagnosticInput,
    ) -> Result<()> {
        let (range, rows) = recovered.into_parts();
        let parent = culprit_evidence::delivery::heads::capture_reference(range.manifest())?;
        let input = super::investigations::RestoredInput {
            store_id: range.store_id().into(),
            parent,
            source: range.manifest().source.clone(),
            investigation: range.manifest().investigation.clone(),
            connection: connection.into(),
            rows,
        };
        self.files.run(|| move |files| files.cache_diagnostic_evidence(input)).await
    }
    pub(crate) async fn local_original_groups(
        &self,
        keys: &[String],
    ) -> Result<std::collections::BTreeMap<String, Option<DiagnosticEvidenceRef>>> {
        self.files
            .run(|| {
                let keys = keys.to_vec();
                move |files| files.original_group_references(&keys)
            })
            .await
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) async fn local_original_group(&self, key: &str) -> Result<Option<DiagnosticEvidenceRef>> {
        let keys = [key.to_owned()];
        self.local_original_groups(&keys)
            .await?
            .remove(key)
            .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) async fn local_original_groups_with_read_count(
        &self,
        keys: &[String],
    ) -> Result<(std::collections::BTreeMap<String, Option<DiagnosticEvidenceRef>>, usize)> {
        self.files
            .run(|| {
                let keys = keys.to_vec();
                move |files| files.original_group_references_with_read_count(&keys)
            })
            .await
    }
    pub(crate) async fn original_history_witness(&self) -> Result<super::OriginalHistoryWitness> {
        self.files.run(|| move |files| files.original_history_witness()).await
    }
    pub(crate) async fn complete_original_history(
        &self,
        observation: &str,
        reconciled: std::collections::BTreeMap<String, Option<DiagnosticEvidenceRef>>,
        witness: super::OriginalHistoryWitness,
    ) -> Result<Box<super::DiagnosticInput>> {
        self.files
            .run(|| {
                let observation = observation.to_owned();
                move |files| files.complete_original_history(&observation, reconciled, witness).map(Box::new)
            })
            .await
    }
    pub async fn restore_diagnostics(
        &mut self,
        recovered: delivery::diagnostic_recovery::RecoveredDiagnosticCheckpoint,
    ) -> Result<()> {
        self.files.run(|| move |files| files.restore_diagnostic_checkpoint(recovered)).await
    }
    pub async fn diagnostic_checkpoints(
        &self,
        controller_version: u32,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<super::DiagnosticCheckpointPage> {
        self.files
            .run(|| {
                let cursor = cursor.map(str::to_owned);
                move |files| files.diagnostic_checkpoints(controller_version, cursor.as_deref(), limit)
            })
            .await
    }
    pub async fn diagnostic_evidence(
        &self,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<(CollectionDescription, ExportedRecord)> {
        self.files
            .run(|| {
                let reference = reference.clone();
                move |files| files.diagnostic_reference(&reference)
            })
            .await
    }
    /// Authenticate the exact parent and its saved owner on the worker before selecting native evidence.
    pub async fn diagnostic_evidence_for_saved(
        &self,
        reference: &DiagnosticEvidenceRef,
        saved_id: &str,
    ) -> Result<(CollectionDescription, ExportedRecord)> {
        self.files
            .run(|| {
                let reference = reference.clone();
                let saved_id = saved_id.to_owned();
                move |files| {
                    files.require_exact_parent(&reference.capture_ref(), &saved_id)?;
                    files.diagnostic_reference(&reference)
                }
            })
            .await
    }

    /// Select an authenticated positive native row; an empty shared baseline cannot establish owner evidence.
    pub async fn diagnostic_owner(
        &self,
        capture: &CaptureIdentity,
    ) -> Result<Option<(DiagnosticEvidenceRef, CollectionDescription, ExportedRecord)>> {
        self.files
            .run(|| {
                let capture = capture.clone();
                move |files| files.diagnostic_owner(&capture)
            })
            .await
    }
    /// Locate an exact consumed SourceRead control association. This metadata is not a substitute for the
    /// canonical result/source/lineage authentication required by Fleet reconciliation.
    pub(crate) async fn consumed_source_read_result(
        &self,
        intent: &DiagnosticInvestigationIntent,
    ) -> Result<Option<DiagnosticCaptureRef>> {
        self.files
            .run(|| {
                let intent = intent.clone();
                move |files| files.consumed_source_read_result(&intent)
            })
            .await
    }

    /// Authenticate local queue knowledge without interpreting absent metadata or cached evidence as consumption.
    pub async fn diagnostic_input_state(
        &self,
        reference: &DiagnosticCaptureRef,
        controller_version: u32,
    ) -> Result<super::DiagnosticInputState> {
        self.files
            .run(|| {
                let reference = reference.clone();
                move |files| files.diagnostic_input_state(&reference, controller_version)
            })
            .await
    }
    /// Authenticate and retain the exact original before storing a queued investigation. This grants no native rights.
    pub async fn pin_investigation_parent(&mut self, intent: &DiagnosticInvestigationIntent) -> Result<()> {
        self.files
            .run(|| {
                let intent = intent.clone();
                move |files| files.pin_investigation_parent(&intent)
            })
            .await
    }
    /// The caller reconciles this complete bounded inventory with its durable investigation journal after restart.
    pub async fn investigation_parent_keys(&self) -> Result<Vec<String>> {
        self.files.run(|| |files| files.investigation_parent_keys()).await
    }
    /// Release only the settled journal stage's pin. Native focus/result pins and source-work debt are independent.
    pub async fn release_investigation_parent(&mut self, key: &str) -> Result<()> {
        self.files
            .run(|| {
                let key = key.to_owned();
                move |files| files.release_investigation_parent(&key)
            })
            .await
    }
    /// Consume only sealed native evidence; this path never creates a native source session.
    pub async fn next_diagnostic_input(&self, controller_version: u32) -> Result<Option<super::DiagnosticInput>> {
        self.files.run(|| move |files| files.next_diagnostic_input(controller_version)).await
    }
    pub async fn diagnostic_input(
        &self,
        observation_id: &str,
        controller_version: u32,
    ) -> Result<super::DiagnosticInput> {
        self.files
            .run(|| {
                let id = observation_id.to_owned();
                move |files| files.diagnostic_input(&id, controller_version)
            })
            .await
    }
    pub async fn commit_diagnostics(
        &mut self,
        input: super::DiagnosticInput,
        update: super::DiagnosticUpdate,
    ) -> Result<CaptureIdentity> {
        self.files.run(|| move |files| files.commit_diagnostics(input, update)).await
    }
    pub fn open(
        capture_admission: Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>,
        path: &Path,
    ) -> Result<Self> {
        Ok(Self::from_files(Files::open(capture_admission, path)?))
    }
    fn from_files(files: Files) -> Self {
        let recovery_store_id = match &files.authority {
            super::RevisionAuthority::Local => None,
            super::RevisionAuthority::Recovery { store_id } => Some(store_id.clone()),
        };
        let root = Arc::from(files.root.as_path());
        Self {
            files: BlockingState::new(files, || locate_error!(problem(OutboxProblem::Storage))),
            recovery_store_id,
            root,
        }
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
        }
    }
    pub async fn inspect(path: &Path, limit: u32, cursor: Option<&str>) -> Result<OutboxStatus> {
        let path = path.to_owned();
        let cursor = cursor.map(str::to_owned);
        let language = culprit_model::i18n::LanguageContext::current();
        tokio::task::spawn_blocking(move || language.run(|| Files::inspect(&path, limit, cursor.as_deref())))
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
    pub async fn recover(&mut self) -> Result<OutboxRecovery> {
        self.files.run(|| |files| files.recover()).await
    }
    /// Explicitly reclaim an unpublished failed capture. An unsettled source or a referenced
    /// capture cannot be discarded. Recovery completes a deletion after its intent is durable.
    pub async fn discard_incomplete(&mut self, observation_id: &str) -> Result<()> {
        let id = observation_id.to_owned();
        self.files.run(|| move |files| files.discard_incomplete(&id)).await
    }
    pub(crate) async fn saved_quarantines(&self) -> Result<OutboxQuarantines> {
        self.files.run(|| |files| files.journal.saved_quarantines()).await
    }
    pub async fn acknowledge_source_quiescence(&mut self, observation_id: &str) -> Result<()> {
        self.files
            .run(|| {
                let id = observation_id.to_owned();
                move |files| files.acknowledge_source_quiescence(&id)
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
    /// Observe an already-scheduled baseline attempt using frozen configured metadata, without native work.
    pub async fn reserve_connection(
        &mut self,
        label: &str,
        request: &CollectionRequest,
        route_revision: &str,
        engine: culprit_model::EngineId,
    ) -> Result<CaptureLease<'_>> {
        self.reserve_bound(label, request, None, Some((route_revision, engine))).await
    }

    pub async fn reserve_saved_connection(
        &mut self,
        label: &str,
        request: &CollectionRequest,
        route: super::CaptureRoute<'_>,
        native_revision: &str,
        engine: culprit_model::EngineId,
    ) -> Result<CaptureLease<'_>> {
        self.reserve_bound(label, request, Some(route), Some((native_revision, engine))).await
    }

    /// An admitted saved route without connection-control instrumentation.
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
        control: Option<(&str, culprit_model::EngineId)>,
    ) -> Result<CaptureLease<'_>> {
        let label = label.to_owned();
        let request = request.clone();
        let route = route.map(|route| (route.id.to_owned(), route.generation.to_owned()));
        let control = control.map(|(revision, engine)| (revision.to_owned(), engine));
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
                        .map(|(revision, engine)| {
                            if request.collection().is_local_output()
                                || request.selection.requires_authenticated_parent()
                            {
                                return Err(locate_error!(super::problem(OutboxProblem::Integrity)));
                            }
                            super::connection_control::registration(&files.journal.id, &revision, &label, engine)
                        })
                        .transpose()?;
                    files.reserve_with_connection(&label, &request, control.as_ref(), route.as_ref())
                }
            })
            .await?;
        Ok(CaptureLease { outbox: self, reservation })
    }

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
    pub(super) async fn acquire_files(&self) -> BlockingAccess<Files> {
        self.files.acquire().await
    }

    pub(crate) async fn next_archive(&self) -> Result<Option<String>> {
        self.files.run(|| |files| files.next_archive()).await
    }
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
            .await
    }
    pub(crate) async fn quarantine_archive(
        &self,
        id: &str,
        rule: Option<culprit_model::error::NamedRule>,
    ) -> Result<()> {
        self.files
            .run(|| {
                let id = id.to_owned();
                move |files| files.quarantine_archive(&id, rule.as_ref())
            })
            .await
    }
    pub fn recovery_store_id(&self) -> Option<&str> {
        self.recovery_store_id.as_deref()
    }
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
        self.files
            .run(|| {
                let committed = committed.clone();
                move |files| files.evict(&committed)
            })
            .await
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

    async fn next_archive(&self) -> Result<Option<String>> {
        OutboxDelivery::next_archive(self).await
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

    async fn archive_page(&self, limit: u32, cursor: Option<&str>) -> Result<ArchivePage> {
        let page = self.status(limit, cursor).await?;
        let entries = page
            .entries
            .into_iter()
            .map(|entry| ArchiveCandidate { observation_id: entry.capture.observation_id, state: entry.state })
            .collect();
        Ok(ArchivePage { entries, next_cursor: page.next_cursor })
    }

    async fn eviction_candidate(&self, observation: &str) -> Result<Option<bool>> {
        OutboxDelivery::eviction_candidate(self, observation).await
    }

    async fn archive_range(&self, observation: &str) -> Result<Option<String>> {
        OutboxDelivery::archive_range(self, observation).await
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
    pub(crate) async fn source_started(&mut self) -> Result<()> {
        self.source_work(SourceWorkState::Active).await
    }
    pub(crate) async fn source_closed(&mut self, shutdown: SourceShutdown) -> Result<()> {
        self.source_work(match shutdown {
            SourceShutdown::Quiescent => SourceWorkState::Quiescent,
            SourceShutdown::Unconfirmed => SourceWorkState::Unconfirmed,
        })
        .await
    }
    async fn source_work(&self, work: SourceWorkState) -> Result<()> {
        self.outbox
            .files
            .run(|| {
                let entry = self.reservation.entry.clone();
                move |files| files.journal.source_work(&entry, work)
            })
            .await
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
    ) -> Result<CollectionManifest> {
        self.finish_file_page_diagnosed(source, records).await.map(|result| result.manifest)
    }

    pub async fn finish_file_page_diagnosed(
        self,
        source: CollectionDescription,
        records: Vec<TelemetryRecord>,
    ) -> Result<crate::capture::CaptureResult> {
        self.outbox.files.run(|| move |files| files.write_file_page(self.reservation, source, records)).await
    }
    pub async fn finish_file_page_in(
        self,
        source: CollectionDescription,
        records: Vec<TelemetryRecord>,
        authority: impl CapturePublication,
    ) -> Result<crate::capture::CaptureResult> {
        self.publish_in(authority, move |files, reservation| files.write_file_page(reservation, source, records)).await
    }

    pub async fn finish(self) -> Result<()> {
        self.outbox.files.run(|| move |files| files.finish(self.reservation)).await
    }
}

#[async_trait::async_trait]
impl crate::capture::CaptureReservation for CaptureLease<'_> {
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
