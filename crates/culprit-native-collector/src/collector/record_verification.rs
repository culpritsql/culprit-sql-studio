//! Adapt the native capture manifest and reference roster to the record-file verifier.
use crate::collector::capture::CaptureAdmission;
use crate::collector::record_file::{self, ByteObserver, RecordFileContext, RecordObserver};
pub(crate) use crate::collector::record_file::{ObservedFile, RecordFileErrors, read_error};
use culprit_collector::collection_files::CaptureFiles;
use culprit_core::telemetry::ObservationReferences;
use culprit_core::telemetry::{
    BuiltinCaptureFiles, CollectionManifest, CollectionRequest, DiagnosticInvestigationLineage, ExportedRecord,
    TelemetryRecord,
};
use culprit_model::{CaptureIdentity, Error, Result};
use culprit_protocol::CollectedFile;
use std::path::Path;
use std::sync::Arc;

pub(crate) type NativeObservationFiles = CaptureFiles<BuiltinCaptureFiles, ObservationReferences>;

#[cfg(test)]
pub(crate) fn create(
    directory: &Path,
    request: CollectionRequest,
    capture: CaptureIdentity,
    investigation: Option<DiagnosticInvestigationLineage>,
) -> Result<NativeObservationFiles> {
    create_bound(crate::collector::capture::test_capture_admission(), directory, request, capture, investigation, None)
}

pub(crate) fn create_bound(
    admission: Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>,
    directory: &Path,
    request: CollectionRequest,
    capture: CaptureIdentity,
    investigation: Option<DiagnosticInvestigationLineage>,
    binding: Option<culprit_collector::capture_binding::SavedBindingSeal>,
) -> Result<NativeObservationFiles> {
    CaptureFiles::create_in(admission, directory, request, capture, investigation, binding)
}

pub(crate) trait VerificationObserver {
    fn check(&self) -> Result<()> {
        Ok(())
    }
    fn caller_refused(&self, _error: &Error) -> bool {
        false
    }
    fn allowance(&self, requested: usize) -> Result<usize> {
        Ok(requested)
    }
    fn charged(&mut self, _bytes: usize) -> Result<()> {
        Ok(())
    }
    fn manifest(&mut self, _manifest: &CollectionManifest) -> Result<()> {
        Ok(())
    }
    fn row(&mut self, _row: &ExportedRecord, _ordinal: u32) -> Result<()> {
        Ok(())
    }
}

pub(crate) struct NativeObserver<'a>(pub &'a mut dyn VerificationObserver);

impl ByteObserver for NativeObserver<'_> {
    fn check(&self) -> Result<()> {
        self.0.check()
    }
    fn allowance(&self, requested: usize) -> Result<usize> {
        self.0.allowance(requested)
    }
    fn charged(&mut self, bytes: usize) -> Result<()> {
        self.0.charged(bytes)
    }
}

impl RecordObserver<TelemetryRecord> for NativeObserver<'_> {
    fn row(&mut self, row: &ExportedRecord, ordinal: u32) -> Result<()> {
        self.0.row(row, ordinal)
    }
}

pub(crate) struct NoObservation;
impl VerificationObserver for NoObservation {}

pub(crate) type RecordVerification = record_file::RecordVerification<TelemetryRecord, ObservationReferences>;

pub(crate) struct AdmittedRecords<'a> {
    pub manifest: &'a CollectionManifest,
    pub admission: &'a dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>,
}

pub(crate) fn verify_file(
    directory: &Path,
    file: &CollectedFile,
    records: AdmittedRecords<'_>,
    destination: Option<&Path>,
    verification: &mut RecordVerification,
    observer: &mut dyn VerificationObserver,
    errors: RecordFileErrors,
) -> Result<()> {
    let AdmittedRecords { manifest, admission } = records;
    let source = record_file::require_source(manifest.description.as_ref(), errors)?;
    record_file::verify_file(
        directory,
        file,
        RecordFileContext {
            source,
            capture: &manifest.capture,
            max_line_bytes: manifest.request.budget.page_bytes,
            validate_record: &|row| admission.check_record(source, row),
        },
        destination,
        verification,
        &mut NativeObserver(observer),
        errors,
    )
}
