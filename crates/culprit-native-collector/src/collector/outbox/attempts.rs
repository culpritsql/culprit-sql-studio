//! The existing manifest attests an allocated attempt independently of native success or diagnostic consumption.

use super::{artifacts, capture_directory, problem, read_identity, repository, storage};
use crate::collector::failure::{io_failure, io_failure_at};
use culprit_core::telemetry::*;
use culprit_model::Result;
use culprit_model::locate_error;
use culprit_model::{CaptureIdentity, error_detail::OutboxProblem, plan::digest};
use culprit_protocol::{OutboxCaptureState, collector_fleet::DiagnosticAttemptReceipt};
use std::path::Path;

impl super::CaptureStore {
    pub(crate) fn attempt_receipt(
        &self,
        identity: &CaptureIdentity,
        investigation: Option<&DiagnosticInvestigationLineage>,
    ) -> Result<DiagnosticAttemptReceipt> {
        let mut receipt = DiagnosticAttemptReceipt { capture: identity.clone(), manifest_sha256: None };
        if !receipt.is_valid() {
            return Err(locate_error!(integrity()));
        }
        let capture = self.journal.capture(&identity.observation_id)?;
        if capture.identity != *identity {
            return Err(locate_error!(integrity()));
        }
        if investigation.is_some_and(|owner| !owner.matches_request(&capture.request)) {
            return Err(locate_error!(integrity()));
        }
        let Some(recorded) = read_manifest(&self.root, &self.journal, &capture)? else {
            return Ok(receipt);
        };
        let is_the_question = match (&recorded.manifest.investigation, investigation) {
            (Some(recorded), Some(asked)) => recorded.is_of(&asked.intent),
            (recorded, asked) => recorded.is_none() && asked.is_none(),
        };
        if !is_the_question {
            return Err(locate_error!(integrity()));
        }
        receipt.manifest_sha256 = Some(recorded.sha256.into());
        Ok(receipt)
    }
}

/// Metadata inspection never acquires the native/capture owner lock, repairs state or opens result streams.
pub(super) fn inspect_manifest(root: &Path, observation_id: &str) -> Result<Option<CollectionManifest>> {
    let identity = read_identity(root)?;
    let journal = repository::Journal::open(
        &root.join(crate::collector::journal_open::CAPTURE_JOURNAL_FILENAME),
        &identity.id,
        false,
    )?;
    let capture = journal.capture(observation_id)?;
    read_manifest(root, &journal, &capture).map(|recorded| recorded.map(|recorded| recorded.manifest))
}

pub(super) struct RecordedManifest {
    pub manifest: CollectionManifest,
    pub sha256: String,
    pub sealed: bool,
}

/// One bounded canonical manifest/receipt check serves both owner receipts and read-only local inspection.
pub(super) fn read_manifest(
    root: &Path,
    journal: &repository::Journal,
    capture: &repository::Capture,
) -> Result<Option<RecordedManifest>> {
    read_manifest_observed(root, journal, capture, &mut artifacts::NoObservation)
}

pub(super) fn read_manifest_observed(
    root: &Path,
    journal: &repository::Journal,
    capture: &repository::Capture,
    observer: &mut dyn artifacts::VerificationObserver,
) -> Result<Option<RecordedManifest>> {
    observer.check()?;
    capture.request.validate().map_err(|_| locate_error!(integrity()))?;
    let sealed_sha = journal.manifest_seal(&capture.identity.observation_id)?;
    if capture.state == OutboxCaptureState::Ready && sealed_sha.is_none() {
        return Err(locate_error!(integrity()));
    }
    let directory = capture_directory(root, &capture.identity.observation_id)?;
    match std::fs::symlink_metadata(&directory) {
        Ok(metadata) if !metadata.file_type().is_dir() => return Err(locate_error!(integrity())),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_failure_at(locate_error!(storage()), &error, &directory)),
    }
    let Some((sealed, bytes)) = artifacts::manifest_observed(&directory, observer)? else {
        if sealed_sha.is_some() {
            if capture.state == OutboxCaptureState::Evicting {
                artifacts::check_result(capture)?;
            }
            return Err(locate_error!(integrity()));
        }
        validate_initial_manifest_absence(&directory)?;
        return Ok(None);
    };
    super::saved_binding::require_matches(sealed.local_saved_binding.as_ref(), capture)?;
    let manifest = sealed.manifest;
    if manifest.capture != capture.identity || manifest.request != capture.request {
        return Err(locate_error!(integrity()));
    }
    if let Some(source) = &manifest.description {
        source.matches_request(&capture.request).map_err(|mismatch| integrity().with_diagnostic_from(&mismatch))?;
    }
    if manifest.investigation_intent().map_err(|_| locate_error!(integrity()))?.is_some_and(|intent| !intent.is_valid())
    {
        return Err(locate_error!(integrity()));
    }
    let sha = digest(&bytes);
    if sealed_sha.as_ref().is_some_and(|sealed| sealed != &sha) {
        return Err(locate_error!(integrity()));
    }
    Ok(Some(RecordedManifest { manifest, sha256: sha, sealed: sealed_sha.is_some() }))
}

fn validate_initial_manifest_absence(directory: &std::path::Path) -> Result<()> {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(io_failure_at(locate_error!(storage()), &error, directory)),
    };
    // Streams are created only after the initial manifest is published. Their presence therefore proves loss
    // of an existing manifest. A failed initial publication may leave only its one unpublished temporary file.
    for (index, entry) in entries.take(2).enumerate() {
        let entry = entry.map_err(|io| io_failure(locate_error!(storage()), &io))?;
        if index != 0
            || entry.file_name() != ".manifest.json.new"
            || !entry.file_type().map_err(|io| io_failure_at(locate_error!(storage()), &io, entry.path()))?.is_file()
        {
            return Err(locate_error!(integrity()));
        }
    }
    Ok(())
}

fn integrity() -> culprit_model::Error {
    problem(OutboxProblem::Integrity)
}
