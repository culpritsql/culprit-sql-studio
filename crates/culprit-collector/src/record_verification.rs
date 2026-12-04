//! Adapt the native capture manifest and reference roster to the record-file verifier.
use crate::capture::CaptureAdmission;
use crate::collection_files::{CaptureFiles, CaptureReferences};
use crate::record_file::{self, ByteObserver, RecordFileContext, RecordObserver, RecordReferences};
pub(crate) use crate::record_file::{ObservedFile, RecordFileErrors, read_error};
use culprit_core::telemetry::{
    BuiltinCaptureFiles, CollectionDescription, CollectionManifest, CollectionRequest, DiagnosticInvestigationLineage,
    ExportedRecord, TelemetryRecord,
};
use culprit_evidence::collection_references::ObservationReferences;
use culprit_model::{CaptureIdentity, EngineId, Error, ResolvedEngine, Result};
use culprit_protocol::{CaptureFileAdmission, CollectedFile, ReferenceCoverage};
use std::path::Path;
use std::sync::Arc;

pub(crate) type NativeObservationFiles = CaptureFiles<BuiltinCaptureFiles, ObservationReferences>;

struct NativeAdmission(Arc<dyn CaptureAdmission>);

impl CaptureFileAdmission<CollectionDescription, TelemetryRecord> for NativeAdmission {
    fn require(&self, id: &EngineId) -> Result<ResolvedEngine> {
        self.0.require(id)
    }

    fn check_description(&self, description: &CollectionDescription) -> Result<()> {
        self.0.check_description(description)
    }

    fn check_record(&self, description: &CollectionDescription, row: &TelemetryRecord) -> Result<()> {
        self.0.check_record(description, row)
    }
}

impl NativeObservationFiles {
    #[cfg(test)]
    pub(crate) fn create(
        directory: &Path,
        request: CollectionRequest,
        capture: CaptureIdentity,
        investigation: Option<DiagnosticInvestigationLineage>,
    ) -> Result<Self> {
        Self::create_bound(crate::capture::test_capture_admission(), directory, request, capture, investigation, None)
    }

    pub(crate) fn create_bound(
        admission: Arc<dyn CaptureAdmission>,
        directory: &Path,
        request: CollectionRequest,
        capture: CaptureIdentity,
        investigation: Option<DiagnosticInvestigationLineage>,
        binding: Option<crate::outbox::saved_binding::SavedBindingSeal>,
    ) -> Result<Self> {
        Self::create_in(Arc::new(NativeAdmission(admission)), directory, request, capture, investigation, binding)
    }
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

impl RecordReferences<TelemetryRecord> for ObservationReferences {
    fn accepts(&self, row: &TelemetryRecord) -> bool {
        self.accepts_page(std::slice::from_ref(row))
    }

    fn record(&mut self, row: &TelemetryRecord) {
        ObservationReferences::record(self, row);
    }
}

impl CaptureReferences<TelemetryRecord> for ObservationReferences {
    fn accepts_page(&self, rows: &[TelemetryRecord]) -> bool {
        ObservationReferences::accepts_page(self, rows)
    }

    fn coverage(&self, complete: bool, source: Option<&CollectionDescription>) -> ReferenceCoverage {
        ObservationReferences::coverage(self, complete, source)
    }
}

pub(crate) type RecordVerification = record_file::RecordVerification<TelemetryRecord, ObservationReferences>;

pub(crate) struct AdmittedRecords<'a> {
    pub manifest: &'a CollectionManifest,
    pub admission: &'a dyn CaptureAdmission,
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
