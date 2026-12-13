//! Projection runs on the existing Files worker/lease. The bounded source record was already frozen at settlement.

use super::*;
use culprit_model::locate_error;
use culprit_model::{CaptureIdentity, error_detail::OutboxProblem, time::SourceContinuity, valid_digest};
use culprit_protocol::connection_control::{
    COLLECTOR_CONNECTION_SOURCE, CollectorConnectionDescription, MAX_CONNECTION_CONTROL_BYTES,
};
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, CollectionTarget, OutboxCaptureState, SourcePartition,
    SourceWorkState, collector_fleet::DiagnosticAttemptReceipt,
};

pub(super) fn request(pending: &Pending) -> Result<CollectionRequest> {
    let snapshot = pending.snapshot.as_ref().ok_or_else(|| locate_error!(integrity()))?;
    Ok(CollectionRequest {
        subject: CollectionSubject::ConfiguredConnection { connection: pending.registration.target.clone() },
        selection: CollectionSelection::CollectorConnection { attempt: snapshot.original.capture.clone() },
        budget: CollectionBudget {
            page_rows: 1,
            max_snapshot_rows: 1,
            page_bytes: MAX_CONNECTION_CONTROL_BYTES as u32,
            total_bytes: MAX_CONNECTION_CONTROL_BYTES as u32,
            max_pages: 1,
            max_queries: 1,
            ..Default::default()
        },
    })
}
impl Files {
    /// One existing delivery turn may materialize one pending control. A native lease is never recovered here.
    pub(in crate::collector::outbox) fn materialize_connection_control(&mut self) -> Result<Option<CaptureIdentity>> {
        if !self.local_output_mutation_ready()? {
            return Ok(None);
        }
        let id = self.journal.next_connection_control()?;
        let Some(id) = id else { return Ok(None) };
        let pending = read_pending(&self.journal, &id)?.ok_or_else(|| locate_error!(integrity()))?;
        let snapshot = pending.snapshot.as_ref().ok_or_else(|| locate_error!(integrity()))?.clone();
        let request = request(&pending)?;
        let binding = self.connection_output_binding(&snapshot.original)?;
        let reservation = match pending.output.as_ref() {
            Some(output) => self.resume_connection_output(&request, output, binding.as_ref())?,
            None => {
                let reservation =
                    self.reserve_with_connection(&pending.registration.target.name, &request, None, binding.as_ref())?;
                // The same reserve transaction already retained the exact output association before files exist.
                reservation
            }
        };
        let identity = reservation.entry.identity.clone();
        let mut files = crate::collector::record_verification::create_bound(
            self.capture_admission.clone(),
            &reservation.directory,
            request,
            identity.clone(),
            None,
            crate::collector::outbox::saved_binding::for_capture(&reservation.entry),
        )?;
        files.describe(CollectionDescription {
            target: CollectionTarget::ConfiguredConnection(pending.registration.target),
            partition: SourcePartition::Target,
            source: COLLECTOR_CONNECTION_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::CollectorConnection(CollectorConnectionDescription {
                attempt: snapshot.original.capture.clone(),
                snapshot_sha256: snapshot.snapshot_sha256()?,
                observed_from: snapshot.collector_started_at.clone(),
                observed_until: snapshot.collector_finished_at.clone(),
            }),
        })?;
        files.write_stream(0, &[TelemetryRecord::CollectorConnection(Box::new(snapshot))])?;
        files.confirm_source(SourceCompletion::Verified)?;
        if files.finish(0)?.status != CollectionStatus::Complete {
            return Err(locate_error!(integrity()));
        }
        self.finish(reservation)?;
        Ok(Some(identity))
    }

    fn connection_output_binding(
        &self,
        original: &DiagnosticAttemptReceipt,
    ) -> Result<Option<super::super::completed_capture::CaptureBinding>> {
        let id = &original.capture.observation_id;
        let capture = self.journal.capture(id)?;
        if capture.identity != original.capture || self.journal.manifest_seal(id)? != original.manifest_sha256 {
            return Err(locate_error!(integrity()));
        }
        self.inherited_binding([id.clone()])
    }

    fn resume_connection_output(
        &mut self,
        request: &CollectionRequest,
        identity: &CaptureIdentity,
        binding: Option<&super::super::completed_capture::CaptureBinding>,
    ) -> Result<Reservation> {
        let capture = self.journal.capture(&identity.observation_id)?;
        if capture.identity != *identity
            || capture.request != *request
            || capture.binding.as_ref() != binding
            || capture.source_work != SourceWorkState::Quiescent
            || !matches!(capture.state, OutboxCaptureState::Incomplete | OutboxCaptureState::Interrupted)
            || self.archive_range(&identity.observation_id)?.is_some()
        {
            return Err(locate_error!(integrity()));
        }
        // This exact local-only allocation was never Ready/published. Reuse it rather than accumulate failed retry rows.
        self.remove_capture_files(&identity.observation_id)?;
        let charge = capture.reservation_charge()?;
        self.store.journal.commit_retry_connection_control(
            &identity.observation_id,
            capture.state,
            capture.charged_bytes,
            charge,
        )?;
        let entry = self.journal.capture(&identity.observation_id)?;
        let directory = self.directory(&identity.observation_id)?;
        Ok(Reservation { entry, directory })
    }
}

pub(in crate::collector::outbox) fn complete_output(
    tx: &CaptureTx<'_>,
    validated: &super::super::artifacts::ValidatedCapture,
) -> Result<()> {
    let source = validated.manifest.description.as_ref().ok_or_else(|| locate_error!(integrity()))?;
    let SourceObservation::CollectorConnection(header) = &source.observation else { return Ok(()) };
    let id = &header.attempt.observation_id;
    let pending = read_pending_tx(tx, id)?.ok_or_else(|| locate_error!(integrity()))?;
    let snapshot = pending.snapshot.as_ref().ok_or_else(|| locate_error!(integrity()))?;
    if pending.output.as_ref() != Some(&validated.manifest.capture)
        || source.target != CollectionTarget::ConfiguredConnection(pending.registration.target.clone())
        || !source.accepts_connection_attempt(snapshot)
        || snapshot.original.capture != header.attempt
        || validated.manifest.source_queries != 0
        || validated.manifest.read_metrics.is_some()
    {
        return Err(locate_error!(integrity()));
    }
    let receipt = Receipt {
        output: validated.manifest.capture.clone(),
        snapshot_sha256: header.snapshot_sha256.clone(),
        archive: None,
    };
    Journal::complete_connection_control(tx, id, &encode(&receipt)?)
}

/// Acknowledging a control output never authorizes deleting partial native evidence or clearing native debt.
pub(in crate::collector::outbox) fn archived(
    tx: &CaptureTx<'_>,
    manifest: &culprit_core::evidence::RangeManifest,
    digest: &str,
    empty_candidate: Option<&str>,
) -> Result<Option<String>> {
    let SourceObservation::CollectorConnection(header) = &manifest.source.observation else { return Ok(None) };
    let id = &header.attempt.observation_id;
    let row = Journal::connection_control_state(tx, id)?;
    let Some((Some(encoded), state, work)) = row else { return Ok(None) };
    let mut receipt: Receipt = repository::decode(&encoded)?;
    if receipt.output != manifest.capture || receipt.snapshot_sha256 != header.snapshot_sha256 {
        return Err(locate_error!(integrity()));
    }
    receipt.archive = Some(ArchiveReceipt { range_id: manifest.range_id.clone(), manifest_sha256: digest.into() });
    Journal::save_connection_control_receipt(tx, id, &encode(&receipt)?)?;
    // Only an original positively proven empty at freeze can retire. No manifest/unknown/partial is never eligible.
    let eligible = Journal::is_frozen_empty_original_tx(tx, id)?;
    let state: OutboxCaptureState = repository::decode(&state)?;
    let work: SourceWorkState = repository::decode(&work)?;
    if empty_candidate != Some(id.as_str())
        || !eligible
        || !matches!(state, OutboxCaptureState::Incomplete | OutboxCaptureState::Interrupted)
        || !matches!(work, SourceWorkState::NotStarted | SourceWorkState::Quiescent)
        || Journal::is_capture_pinned_tx(tx, id)?
    {
        return Ok(None);
    }
    Journal::retire_empty_connection_original(tx, id, state)?;
    Ok(Some(id.clone()))
}

pub(in crate::collector::outbox) fn preidentity_expiry(
    journal: &Journal,
    capture: &repository::Capture,
) -> Result<bool> {
    if capture.state != OutboxCaptureState::Evicting
        || !matches!(capture.source_work, SourceWorkState::NotStarted | SourceWorkState::Quiescent)
    {
        return Ok(false);
    }
    let row = journal.empty_connection_original_receipt(&capture.identity.observation_id)?;
    let Some(encoded) = row.1 else { return Ok(false) };
    let receipt: Receipt = repository::decode(&encoded)?;
    Ok(row.0
        && receipt.output.is_valid()
        && valid_digest(&receipt.snapshot_sha256)
        && receipt
            .archive
            .is_some_and(|archive| valid_digest(&archive.range_id) && valid_digest(&archive.manifest_sha256)))
}

impl Files {
    pub(in crate::collector::outbox) fn connection_original_expiry_candidate(
        &self,
        manifest: &culprit_core::evidence::RangeManifest,
    ) -> Result<Option<String>> {
        let SourceObservation::CollectorConnection(header) = &manifest.source.observation else { return Ok(None) };
        let original = match self.journal.capture(&header.attempt.observation_id) {
            Ok(original) => original,
            Err(error) if error.detail == Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::MissingCapture)) => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        if !matches!(original.state, OutboxCaptureState::Incomplete | OutboxCaptureState::Interrupted)
            || !matches!(original.source_work, SourceWorkState::NotStarted | SourceWorkState::Quiescent)
        {
            return Ok(None);
        }
        if !self.connection_original_is_empty(&original.identity.observation_id)? {
            return Ok(None);
        }
        Ok(Some(original.identity.observation_id))
    }
    pub(in crate::collector::outbox) fn connection_original_is_empty(&self, id: &str) -> Result<bool> {
        let frozen = self.journal.is_frozen_empty_original(id)?;
        if !frozen {
            return Ok(false);
        }
        let original = self.journal.capture(id)?;
        let recorded =
            attempts::read_manifest(&self.root, &self.journal, &original)?.ok_or_else(|| locate_error!(integrity()))?;
        let directory = self.directory(id)?;
        if !no_native_evidence(&directory, &recorded.manifest, original.source_work) {
            return Err(locate_error!(integrity()));
        }
        Ok(true)
    }
}
