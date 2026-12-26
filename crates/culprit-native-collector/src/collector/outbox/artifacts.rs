//! Streaming proof of the exact files a journal commit or replay will reference.

use super::saved_binding::{ManifestRead, require_matches, sealed_manifest_value};
use super::{MANIFEST_LIMIT, problem, repository::Capture, storage};
use crate::collector::capture::CaptureAdmission;
use crate::collector::failure::{io_failure, io_failure_at};
use culprit_collector::service::name_text;
use culprit_model::locate_error;
use culprit_model::{error_detail::OutboxProblem, plan::digest};
use culprit_protocol::{
    CapturedRange, CollectionStatus, EXPORT_FORMAT_VERSION, OutboxCaptureState, SourceWorkState, batch_id,
};
mod read;
use crate::collector::durable_fs;
use crate::collector::record_verification::{
    AdmittedRecords, NativeObserver, ObservedFile, RecordFileErrors, RecordVerification, read_error,
};
pub(crate) use crate::collector::record_verification::{NoObservation, VerificationObserver};
use culprit_core::telemetry::*;
use culprit_model::{
    Error, ErrorDetail, Result,
    error::{FailureClass, IoFailure},
};
pub(crate) use read::{CanonicalRows, MAX_CANONICAL_ROWS};
use std::{collections::HashSet, io::Read, path::Path};

const RECORD_FILE_ERRORS: RecordFileErrors = RecordFileErrors { integrity, storage };

#[cfg(test)]
thread_local! {
    static VALIDATION_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static ARTIFACT_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
#[cfg(test)]
pub(crate) fn validation_count() -> usize {
    VALIDATION_COUNT.with(std::cell::Cell::get)
}

pub(crate) struct ValidatedCapture {
    pub manifest: CollectionManifest,
    pub manifest_bytes: Vec<u8>,
    pub manifest_sha: String,
    pub bytes: u64,
    pub diagnostic_checkpoint: Option<DiagnosticCheckpoint>,
    pub diagnostic_revisions: Vec<DiagnosticRevision>,
}
impl ValidatedCapture {
    pub fn range(&self) -> Result<CapturedRange> {
        let source = self.manifest.description.as_ref().ok_or_else(|| locate_error!(integrity()))?;
        source.captured_range()
    }
}

pub(super) fn manifest_observed(
    directory: &Path,
    observer: &mut dyn VerificationObserver,
) -> Result<Option<(ManifestRead<CollectionManifest>, Vec<u8>)>> {
    observer.check()?;
    let path = directory.join("manifest.json");
    let input = match durable_fs::regular_file(&path) {
        Ok(input) => input,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(io) => return Err(io_failure_at(locate_error!(integrity(), "outbox.manifest.open"), &io, &path)),
    };
    let length =
        input.metadata().map_err(|io| io_failure(locate_error!(storage(), "outbox.manifest.metadata"), &io))?.len();
    if length > MANIFEST_LIMIT as u64 {
        return Err(locate_error!(integrity(), "outbox.manifest.size_bounded"));
    }
    let mut observed = NativeObserver(observer);
    let mut input = ObservedFile::new(input, length, &mut observed, RECORD_FILE_ERRORS);
    let mut bytes = Vec::new();
    input
        .read_to_end(&mut bytes)
        .map_err(|error| read_error(&error, || io_failure(locate_error!(storage(), "outbox.manifest.read"), &error)))?;
    input.finish()?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| locate_error!(integrity(), "outbox.manifest.json_decodes"))?;
    if value["format_version"].as_u64().is_some_and(|format| format != u64::from(EXPORT_FORMAT_VERSION)) {
        return Err(locate_error!(problem(OutboxProblem::UnsupportedFormat), "outbox.manifest.format"));
    }
    let manifest: ManifestRead<CollectionManifest> = serde_json::from_value(value.clone())
        .map_err(|_| locate_error!(integrity(), "outbox.manifest.shape_decodes"))?;
    if sealed_manifest_value(&manifest)? != value {
        return Err(locate_error!(integrity(), "outbox.manifest.canonical"));
    }
    Ok(Some((manifest, bytes)))
}

#[derive(Debug)]
pub(crate) enum ValidationError {
    /// The owner or storage was unavailable. Preserve the capture for another verification.
    Unavailable(Error),
    Artifact(Error),
    /// One file is damaged, and the error names it.
    File(Error),
}

impl From<Error> for ValidationError {
    fn from(error: Error) -> Self {
        if error.detail == Some(ErrorDetail::Outbox(OutboxProblem::Storage))
            || matches!(
                error.diagnostic().and_then(|diagnostic| diagnostic.class),
                Some(FailureClass::Io { kind: IoFailure::Permission | IoFailure::Full, .. })
            )
        {
            Self::Unavailable(error)
        } else {
            Self::Artifact(error)
        }
    }
}

impl From<ValidationError> for Error {
    fn from(error: ValidationError) -> Self {
        match error {
            ValidationError::Unavailable(error) | ValidationError::Artifact(error) | ValidationError::File(error) => {
                error
            }
        }
    }
}

pub(crate) type ValidationResult<T = ValidatedCapture> = std::result::Result<T, ValidationError>;

pub(super) fn validate(
    admission: &dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>,
    directory: &Path,
    capture: &Capture,
    destination: Option<&Path>,
) -> ValidationResult {
    validate_observed(admission, directory, capture, destination, None, &mut NoObservation)
}

pub(super) fn validate_observed(
    admission: &dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>,
    directory: &Path,
    capture: &Capture,
    destination: Option<&Path>,
    expected_seal: Option<&str>,
    observer: &mut dyn VerificationObserver,
) -> ValidationResult {
    #[cfg(test)]
    VALIDATION_COUNT.with(|count| count.set(count.get() + 1));
    let manifest = read_authenticated_manifest(directory, capture, expected_seal, observer)?;
    validate_authenticated_payload(admission, directory, capture, manifest, destination, observer)
}

pub(crate) struct AuthenticatedManifest {
    pub manifest: CollectionManifest,
    pub bytes: Vec<u8>,
    pub digest: String,
}

pub(super) fn read_authenticated_manifest(
    directory: &Path,
    capture: &Capture,
    expected_seal: Option<&str>,
    observer: &mut dyn VerificationObserver,
) -> Result<AuthenticatedManifest> {
    observer.check()?;
    if !std::fs::symlink_metadata(directory)
        .map_err(|io| io_failure_at(locate_error!(integrity(), "outbox.artifacts.directory_metadata"), &io, directory))?
        .file_type()
        .is_dir()
    {
        return Err(locate_error!(integrity(), "outbox.artifacts.directory_type"));
    }
    let (sealed, manifest_bytes) =
        manifest_observed(directory, observer)?.ok_or_else(|| locate_error!(integrity(), "outbox.manifest.exists"))?;
    require_matches(sealed.local_saved_binding.as_ref(), capture)?;
    let manifest_digest = digest(&manifest_bytes);
    if let Some(expected) = expected_seal.filter(|_| sealed.local_saved_binding.is_some()) {
        super::repository::require_manifest_digest(Some(expected), &manifest_digest)?;
    }
    Ok(AuthenticatedManifest { manifest: sealed.manifest, bytes: manifest_bytes, digest: manifest_digest })
}

pub(super) fn validate_authenticated_payload(
    admission: &dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>,
    directory: &Path,
    capture: &Capture,
    authenticated: AuthenticatedManifest,
    destination: Option<&Path>,
    observer: &mut dyn VerificationObserver,
) -> ValidationResult {
    let AuthenticatedManifest { manifest, bytes: manifest_bytes, digest: manifest_sha } = authenticated;
    observer.check()?;
    let streams = capture.request.collection().streams();
    let mut names: HashSet<String> = streams.iter().map(|stream| stream.file_name().into()).collect();
    names.insert("manifest.json".into());
    for entry in std::fs::read_dir(directory)
        .map_err(|io| io_failure_at(locate_error!(storage(), "outbox.artifacts.directory_list"), &io, directory))?
    {
        let entry =
            entry.map_err(|io| io_failure(locate_error!(storage(), "outbox.artifacts.directory_entry"), &io))?;
        if !entry
            .file_type()
            .map_err(|io| {
                io_failure_at(locate_error!(storage(), "outbox.artifacts.entry_type_read"), &io, entry.path())
            })?
            .is_file()
            || !entry.file_name().to_str().is_some_and(|name| names.remove(name))
        {
            return Err(locate_error!(integrity(), "outbox.artifacts.entry_expected_file").into());
        }
    }
    if !names.is_empty() {
        return Err(locate_error!(integrity(), "outbox.artifacts.expected_files_present").into());
    }
    observer.manifest(&manifest)?;
    if manifest.capture != capture.identity || manifest.request != capture.request {
        return Err(locate_error!(integrity(), "outbox.manifest.capture_and_request_match").into());
    }
    if !matches!(manifest.status, CollectionStatus::Complete) {
        return Err(locate_error!(integrity(), "outbox.manifest.capture_complete").into());
    }
    if !manifest.references.is_valid() || !manifest.references.integrity_complete {
        return Err(locate_error!(integrity(), "outbox.manifest.reference_coverage_valid_and_complete").into());
    }
    if manifest.files.len() != streams.len() {
        return Err(locate_error!(integrity(), "outbox.manifest.file_count_matches").into());
    }
    if manifest.finished_at.is_none() {
        return Err(locate_error!(integrity(), "outbox.manifest.finished_at_present").into());
    }
    if capture.source_work != SourceWorkState::Quiescent {
        return Err(locate_error!(integrity(), "outbox.manifest.source_quiescent").into());
    }
    manifest.request.validate().map_err(|_| locate_error!(integrity(), "outbox.manifest.request_valid"))?;
    manifest
        .investigation_intent()
        .map_err(|_| locate_error!(integrity(), "outbox.manifest.investigation_intent_valid"))?;
    if manifest.read_metrics.as_ref().is_some_and(|metrics| !metrics.is_valid()) {
        return Err(locate_error!(integrity(), "outbox.manifest.read_metrics_valid").into());
    }
    let source =
        manifest.description.as_ref().ok_or_else(|| locate_error!(integrity(), "outbox.manifest.source_exists"))?;
    source.matches_request(&manifest.request).map_err(|mismatch| integrity().with_diagnostic_from(&mismatch))?;
    let id = source.target.engine();
    culprit_model::OwnerVisitor::walk(source, &mut |owner| owner == &id)
        .map_err(|_| locate_error!(integrity(), "outbox.manifest.owner_matches_target"))?;
    let owner = admission.require(&id).map_err(ValidationError::Unavailable)?;
    if owner.id() != id {
        return Err(ValidationError::Unavailable(locate_error!(
            integrity(),
            "outbox.manifest.admission_matches_owner"
        )));
    }
    admission.check_description(source).map_err(|mismatch| integrity().with_diagnostic_from(&mismatch))?;
    if !source.observation.covers_request() {
        return Err(locate_error!(integrity(), "outbox.manifest.observation_covers_request").into());
    }
    if !source.observation.matches_file_counts(&manifest.files) {
        return Err(locate_error!(integrity(), "outbox.manifest.source_counts_match").into());
    }
    if manifest.source_queries > manifest.request.budget.max_queries
        || manifest.files.iter().map(|file| u64::from(file.pages)).sum::<u64>()
            > u64::from(manifest.request.budget.max_pages)
    {
        return Err(locate_error!(integrity(), "outbox.manifest.source_budget").into());
    }
    let mut verification = RecordVerification::new(owner);
    let mut bytes = 0;
    for (file, stream) in manifest.files.iter().zip(streams.iter().copied()) {
        if file.stream != stream
            || file.semantics != stream.semantics()
            || file.file != stream.file_name()
            || file.batch_id != batch_id(&manifest.capture.observation_id, stream)?
            || file.status != CollectionStatus::Complete
            || file.error_code.is_some()
            || u64::from(file.rows) > u64::from(file.pages) * u64::from(manifest.request.budget.page_rows)
        {
            return Err(locate_error!(integrity(), "outbox.artifacts.file_descriptor_matches").into());
        }
        bytes += u64::from(file.bytes);
        if bytes > u64::from(manifest.request.budget.total_bytes) {
            return Err(locate_error!(integrity(), "outbox.artifacts.total_bytes_bounded").into());
        }
        #[cfg(test)]
        ARTIFACT_OPENS.with(|count| count.set(count.get() + 1));
        crate::collector::record_verification::verify_file(
            directory,
            file,
            AdmittedRecords { manifest: &manifest, admission },
            destination,
            &mut verification,
            observer,
            RECORD_FILE_ERRORS,
        )
        .map_err(|error| match ValidationError::from(error) {
            ValidationError::Artifact(error) => {
                ValidationError::File(damaged(error, &capture.identity.observation_id, Some(&file.file)))
            }
            named => named,
        })?;
    }
    let references = verification.into_references();
    if references.coverage(true, Some(source)) != manifest.references {
        return Err(locate_error!(integrity(), "outbox.manifest.references_match").into());
    }
    observer.check()?;
    bytes += manifest_bytes.len() as u64;
    Ok(ValidatedCapture {
        manifest,
        manifest_bytes,
        manifest_sha,
        bytes,
        diagnostic_checkpoint: references.diagnostic_checkpoint(),
        diagnostic_revisions: references.diagnostic_revisions,
    })
}

/// Says which file of the capture is damaged, or that something in its folder is. An error of another kind says by
/// itself what is wrong. A manifest that names another connection than the journal is damaged as well: only somebody who
/// asked for the captures of one connection hears that this one belongs to another, and never comes here.
pub(super) fn damaged(error: Error, capture: &str, file: Option<&str>) -> Error {
    let Some(ErrorDetail::Outbox(OutboxProblem::Integrity | OutboxProblem::OtherBinding)) = error.detail else {
        return error;
    };
    let file = file.map_or_else(|| format!("captures/{capture}"), |file| format!("captures/{capture}/{file}"));
    error
        .with_message(culprit_model::message!("outbox.damaged", file = file, observation = capture))
        .with_detail(ErrorDetail::Outbox(OutboxProblem::Integrity))
}

/// Only a capture whose read ended well has files to check. Every other one says why it has none.
pub(super) fn check_result(capture: &Capture) -> Result<()> {
    let observation = capture.identity.observation_id.as_str();
    let connection = name_text(&capture.connection);
    let message = match capture.state {
        OutboxCaptureState::Ready => return Ok(()),
        OutboxCaptureState::Quarantined => return Err(damaged(locate_error!(integrity()), observation, None)),
        OutboxCaptureState::Capturing => {
            culprit_model::message!("outbox.no_result_yet", observation = observation, connection = connection)
        }
        OutboxCaptureState::Evicting => {
            culprit_model::message!("outbox.no_result_here", observation = observation, connection = connection)
        }
        OutboxCaptureState::Incomplete | OutboxCaptureState::Interrupted => {
            culprit_model::message!("outbox.no_result_ended", observation = observation, connection = connection)
        }
    };
    Err(locate_error!(problem(OutboxProblem::NoResult).with_message(message), "outbox.capture.has_result"))
}

fn integrity() -> culprit_model::Error {
    problem(OutboxProblem::Integrity)
}
