//! Async Outbox entry points for offline diagnostic queue, recovery restoration and investigation pins.

use super::{HistoryStep, Rejected, RestoredInput, retirement};
use crate::collector::{
    delivery,
    diagnostics::Inputs,
    outbox::{
        ChosenInput, DiagnosticCheckpointPage, DiagnosticInput, DiagnosticInputState, DiagnosticUpdate, Files,
        OriginalHistoryWitness, Outbox, PassedOver, UnusableAnswer, records::diagnostics as stored,
    },
};
use culprit_core::{collector_diagnostics::Diagnosis, telemetry::*};
use culprit_evidence::delivery::heads::DiagnosticHead;
use culprit_model::{CaptureIdentity, error_detail::DeliveryProblem};
use culprit_model::{Error, Result, locate_error};
use culprit_protocol::{CollectionTarget, DiagnosticCaptureRef, DiagnosticEvidenceRef};

impl Outbox {
    pub async fn restore_diagnostic_input(
        &self,
        connection: &str,
        recovered: delivery::diagnostic_recovery::RecoveredDiagnosticInput,
        recovery: &dyn delivery::recovery::RecoveryStore<NativeRange>,
    ) -> Result<()> {
        let (range, rows) = recovered.into_parts();
        if self.recovery_store_id() != Some(recovery.id()) || range.store_id() != recovery.id() {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        let parent = culprit_evidence::delivery::heads::capture_reference(range.manifest())?;
        let input = RestoredInput {
            store_id: range.store_id().into(),
            parent,
            source: range.manifest().source.clone(),
            investigation: range.manifest().investigation.clone(),
            connection: connection.into(),
            rows,
        };
        // Delivery may archive a diagnosis between the question and the answer. Then the archive is asked again.
        loop {
            let generation = self.files.run(|| |files| files.journal.with_conn(retirement::generation)).await?;
            if !recovery.diagnostic_input_pending(&input.parent, DIAGNOSTIC_CONTROLLER_VERSION).await? {
                return Ok(());
            }
            let restore = || {
                let input = input.clone();
                move |files: &mut Files| files.restore_diagnostic_input_at_generation(input, generation)
            };
            if let HistoryStep::Saved(()) = self.files.run(restore).await? {
                return Ok(());
            }
        }
    }

    /// Whether nothing of this input has to come back from the archive.
    pub(crate) async fn holds_diagnostic_input(&self, reference: &DiagnosticCaptureRef) -> Result<bool> {
        self.files
            .run(|| {
                let reference = reference.clone();
                move |files| files.holds_diagnostic_input(&reference)
            })
            .await
    }

    /// Whether the last diagnosis of this database is here, or a later one.
    pub(crate) async fn holds_diagnosis(&self, head: &DiagnosticHead) -> Result<bool> {
        self.files
            .run(|| {
                let head = head.clone();
                move |files| files.holds_diagnosis(&head)
            })
            .await
    }

    /// The evidence stays in the queue until the step that reads it calls `finish_step`.
    pub(crate) async fn hold_evidence(
        &mut self,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<(CollectionDescription, ExportedRecord)> {
        self.holds_evidence = true;
        self.files
            .run(|| {
                let reference = reference.clone();
                move |files| files.hold_evidence(&reference)
            })
            .await
    }

    /// What this step has read may leave the queue again.
    pub(crate) async fn finish_step<T>(&mut self, step: Result<T>) -> Result<T> {
        if self.holds_evidence {
            let released = self.files.run(|| |files| files.release_evidence()).await;
            self.holds_evidence = released.is_err();
            return step.and_then(|value| released.map(|()| value));
        }
        step
    }

    /// Cache authenticated original evidence without adding or acknowledging diagnostic work. It is held like evidence
    /// that was here already.
    pub async fn cache_diagnostic_evidence(
        &mut self,
        connection: &str,
        recovered: delivery::diagnostic_recovery::RecoveredDiagnosticInput,
    ) -> Result<()> {
        let evidence = restored_evidence(connection, recovered)?;
        self.holds_evidence = true;
        self.files.run(|| move |files| files.cache_diagnostic_evidence(evidence)).await
    }

    /// Cache an earlier incident from the archive for the input that continues it.
    pub(crate) async fn hold_original_history(
        &mut self,
        input: &DiagnosticInput,
        recovered: delivery::diagnostic_recovery::RecoveredDiagnosticInput,
    ) -> Result<()> {
        let evidence = restored_evidence(&input.connection, recovered)?;
        let holder = input.parent.capture.observation_id.clone();
        self.files.run(|| move |files| files.hold_original_history(evidence, &holder)).await
    }

    pub(crate) async fn release_original_histories(&mut self) -> Result<()> {
        self.files.run(|| |files| files.release_original_histories()).await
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

    #[cfg(feature = "test-support")]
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

    pub(crate) async fn original_history_witness(&self) -> Result<OriginalHistoryWitness> {
        self.files.run(|| move |files| files.original_history_witness()).await
    }

    pub(crate) async fn complete_original_history(
        &self,
        observation: &str,
        reconciled: std::collections::BTreeMap<String, Option<DiagnosticEvidenceRef>>,
        witness: OriginalHistoryWitness,
    ) -> Result<HistoryStep<Box<DiagnosticInput>>> {
        self.files
            .run(|| {
                let observation = observation.to_owned();
                move |files| {
                    Ok(match files.complete_original_history(&observation, reconciled, witness)? {
                        HistoryStep::Saved(input) => HistoryStep::Saved(Box::new(input)),
                        HistoryStep::Stale(moved) => HistoryStep::Stale(moved),
                    })
                }
            })
            .await
    }

    pub async fn restore_diagnostics(
        &self,
        recovered: delivery::diagnostic_recovery::RecoveredDiagnosticCheckpoint,
    ) -> Result<()> {
        self.files.run(|| move |files| files.restore_diagnostic_checkpoint(recovered)).await
    }

    pub(crate) async fn diagnostic_checkpoint(
        &self,
        target: &CollectionTarget,
        controller_version: u32,
    ) -> Result<Option<DiagnosticCheckpoint>> {
        self.files
            .run(|| {
                let target = target.clone();
                move |files| files.diagnostic_checkpoint(&target, controller_version)
            })
            .await
    }

    /// Which databases have saved incidents, by `diagnostic_checkpoint_key`. This reads none of the incidents.
    pub(crate) async fn checkpoint_keys(&self) -> Result<Vec<String>> {
        self.files.run(|| |files| files.checkpoint_keys(DIAGNOSTIC_CONTROLLER_VERSION)).await
    }

    pub(crate) async fn checkpoint_at(&self, key: &str) -> Result<Option<DiagnosticCheckpoint>> {
        self.files
            .run(|| {
                let key = key.to_owned();
                move |files| files.checkpoint_at(&key)
            })
            .await
    }

    pub async fn diagnostic_checkpoints(
        &self,
        controller_version: u32,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<DiagnosticCheckpointPage> {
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

    /// Whether a read of this saved connection may ask about the originals of the request. See
    /// [`crate::collector::outbox::CaptureStore::recorded_by`].
    pub(crate) async fn recorded_by(&self, request: &CollectionRequest, saved_id: &str) -> Result<bool> {
        self.files
            .run(|| {
                let (request, saved_id) = (request.clone(), saved_id.to_owned());
                move |files| files.recorded_by(&request, &saved_id)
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
    ) -> Result<DiagnosticInputState> {
        self.files
            .run(|| {
                let reference = reference.clone();
                move |files| files.diagnostic_input_state(&reference, controller_version)
            })
            .await
    }

    /// Authenticate and retain the exact original before storing a queued investigation. This grants no native rights.
    /// The inner error is a rule that the question itself breaks. Nothing is retained for it.
    pub async fn pin_investigation_parent(
        &mut self,
        intent: &DiagnosticInvestigationIntent,
    ) -> Result<std::result::Result<(), Error>> {
        self.files
            .run(|| {
                let intent = intent.clone();
                move |files| match files.pin_investigation_parent(&intent) {
                    Err(Rejected::Rule(error)) => Ok(Err(error)),
                    pinned => Ok(Ok(pinned?)),
                }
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

    /// The next input of a target that isn't waiting, behind everything that was already passed over.
    pub(crate) async fn next_diagnostic_input_beside(
        &self,
        controller_version: u32,
        inputs: Inputs,
        waiting: PassedOver,
        passed: i64,
    ) -> Result<Option<(i64, ChosenInput)>> {
        let (next, lost) = self
            .files
            .run(|| {
                move |files| {
                    let next = files.next_diagnostic_input_beside(controller_version, inputs, &waiting, passed);
                    Ok((next, std::mem::take(&mut files.lost_diagnoses)))
                }
            })
            .await?;
        self.tell(lost);
        next
    }

    pub(crate) async fn unusable_answer(&self, observation_id: &str) -> Result<Option<UnusableAnswer>> {
        let id = observation_id.to_owned();
        self.files.run(|| move |files| files.unusable_answer(&id)).await
    }

    /// Finishes an input that was tried too often. If not even that works, its sample stays without a diagnosis.
    pub(crate) async fn discard_input(&mut self, observation_id: &str) -> Result<()> {
        let id = observation_id.to_owned();
        self.files.run(|| move |files| files.journal.with_tx(|tx| stored::discard(tx, &id))).await
    }

    pub(crate) async fn load_input(&self, observation_id: &str) -> Result<Box<DiagnosticInput>> {
        let id = observation_id.to_owned();
        self.files.run(|| move |files| files.diagnostic_input(&id, DIAGNOSTIC_CONTROLLER_VERSION).map(Box::new)).await
    }

    /// Consume only sealed native evidence; this path never creates a native source session.
    pub async fn next_diagnostic_input(&self, controller_version: u32) -> Result<Option<DiagnosticInput>> {
        self.files.run(|| move |files| files.next_diagnostic_input(controller_version)).await
    }

    /// The input of this capture, held like evidence. None if its rows aren't here: it was never here, or the archive has
    /// taken it over.
    pub(crate) async fn hold_diagnostic_input(
        &mut self,
        reference: &DiagnosticCaptureRef,
        controller_version: u32,
    ) -> Result<Option<Box<DiagnosticInput>>> {
        self.holds_evidence = true;
        self.files
            .run(|| {
                let reference = reference.clone();
                move |files| files.hold_diagnostic_input(&reference, controller_version)
            })
            .await
    }

    pub async fn diagnostic_input(&self, observation_id: &str, controller_version: u32) -> Result<DiagnosticInput> {
        self.files
            .run(|| {
                let id = observation_id.to_owned();
                move |files| files.diagnostic_input(&id, controller_version)
            })
            .await
    }

    pub async fn commit_diagnostics(
        &mut self,
        input: DiagnosticInput,
        update: DiagnosticUpdate,
    ) -> Result<CaptureIdentity> {
        self.files.run(|| move |files| files.commit_diagnostics(input, update)).await
    }

    /// For an analysis that released the lock after reading its input.
    pub(crate) async fn commit_or_refuse(
        &mut self,
        input: Box<DiagnosticInput>,
        diagnosis: Diagnosis,
    ) -> Result<HistoryStep<()>> {
        let (connection, target) = (input.connection.clone(), input.source.target.clone());
        Ok(match self.files.run(|| move |files| files.commit_or_refuse(&input, diagnosis)).await? {
            HistoryStep::Saved(refusals) => {
                self.refused_sample(&connection, &target, refusals);
                HistoryStep::Saved(())
            }
            HistoryStep::Stale(moved) => HistoryStep::Stale(moved),
        })
    }
}

fn restored_evidence(
    connection: &str,
    recovered: delivery::diagnostic_recovery::RecoveredDiagnosticInput,
) -> Result<RestoredInput> {
    let (range, rows) = recovered.into_parts();
    Ok(RestoredInput {
        store_id: range.store_id().into(),
        parent: culprit_evidence::delivery::heads::capture_reference(range.manifest())?,
        source: range.manifest().source.clone(),
        investigation: range.manifest().investigation.clone(),
        connection: connection.into(),
        rows,
    })
}
