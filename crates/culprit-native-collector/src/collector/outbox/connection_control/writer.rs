//! Projection runs on the existing Files worker/lease. The bounded source record was already frozen at settlement.

use super::*;
use crate::collector::failure::io_failure_at;
use culprit_evidence::delivery::range::{PartialCapture, PartialFile};
use culprit_model::locate_error;
use culprit_model::{CaptureIdentity, error_detail::OutboxProblem, time::SourceContinuity};
use culprit_protocol::connection_control::{
    COLLECTOR_CONNECTION_SOURCE, CollectorConnectionDescription, MAX_CONNECTION_CONTROL_BYTES,
};
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, CollectionTarget, OutboxCaptureState, SourcePartition,
    SourceWorkState, collector_fleet::DiagnosticAttemptReceipt,
};
use sha2::{Digest, Sha256};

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
    /// An archive turn may materialize as many pending controls as it archives captures. A native lease is never recovered here.
    pub(in crate::collector::outbox) fn materialize_connection_control(&mut self) -> Result<Option<CaptureIdentity>> {
        if !self.local_output_mutation_ready()? {
            return Ok(None);
        }
        let id = self.journal.with_conn(record::next)?;
        let Some(id) = id else { return Ok(None) };
        let pending =
            self.journal.with_conn(|conn| read_pending(conn, &id))?.ok_or_else(|| locate_error!(integrity()))?;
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
        self.store.journal.commit_retry(&identity.observation_id, capture.state, capture.charged_bytes, charge)?;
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
    let pending = read_pending(tx, id)?.ok_or_else(|| locate_error!(integrity()))?;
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
    record::complete(tx, id, &validated.manifest.capture.observation_id)
}

impl Files {
    /// What a failed read left behind goes with the record of its attempt, so that its slot can be freed.
    pub(in crate::collector::outbox) fn partial_capture(
        &self,
        manifest: &CollectionManifest,
    ) -> Result<Option<PartialCapture>> {
        let Some(SourceObservation::CollectorConnection(header)) =
            manifest.description.as_ref().map(|source| &source.observation)
        else {
            return Ok(None);
        };
        let id = &header.attempt.observation_id;
        let original = match self.journal.capture(id) {
            Ok(original) => original,
            Err(error) if error.detail == Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::MissingCapture)) => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        if !matches!(original.state, OutboxCaptureState::Incomplete | OutboxCaptureState::Interrupted) {
            return Ok(None);
        }
        let files = retained_files(&self.directory(id)?)?;
        Ok((!files.is_empty()).then(|| PartialCapture { observation_id: id.clone(), files }))
    }

    /// Removes the failed reads that have nothing left to do here. True when that freed a slot.
    pub(in crate::collector::outbox) fn retire_attempts(&mut self) -> Result<bool> {
        let mut retired = false;
        while let Some(id) = self.journal.begin_retirement()? {
            self.remove_capture(&id)?;
            retired = true;
        }
        Ok(retired)
    }
}

/// Every file with content, in one order, so that preparing the record again gives the same manifest.
fn retained_files(directory: &Path) -> Result<Vec<PartialFile>> {
    // Refuses links and unknown names before anything is opened.
    if measure(directory)? == 0 {
        return Ok(vec![]);
    }
    let mut files = vec![];
    for entry in fs::read_dir(directory).map_err(|io| io_failure_at(locate_error!(storage()), &io, directory))? {
        let path = entry.map_err(|io| io_failure_at(locate_error!(storage()), &io, directory))?.path();
        let (bytes, sha256) = digest_file(&path).map_err(|io| io_failure_at(locate_error!(storage()), &io, &path))?;
        if bytes > 0 {
            let name = path.file_name().and_then(|name| name.to_str()).ok_or_else(|| locate_error!(integrity()))?;
            files.push(PartialFile { name: name.into(), sha256, bytes });
        }
    }
    files.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(files)
}

fn digest_file(path: &Path) -> std::io::Result<(u64, String)> {
    use std::io::Read as _;
    let mut file = durable_fs::regular_file(path)?;
    let (mut hash, mut bytes, mut buffer) = (Sha256::new(), 0, vec![0; 64 * 1024]);
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok((bytes, hash.finalize().iter().map(|byte| format!("{byte:02x}")).collect()));
        }
        hash.update(&buffer[..read]);
        bytes += read as u64;
    }
}
