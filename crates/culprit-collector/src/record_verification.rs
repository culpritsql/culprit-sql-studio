//! Adapt the native capture manifest and reference roster to the record-file verifier.
use crate::record_file::{self, ByteObserver, RecordFileContext, RecordObserver, RecordReferences};
pub(crate) use crate::record_file::{ObservedFile, RecordFileErrors, read_error};
use culprit_core::telemetry::{CollectedFile, CollectionManifest, ExportedRecord, TelemetryRecord};
use culprit_evidence::collection_references::ObservationReferences;
use culprit_model::{Error, Result, locate_error};
use std::path::Path;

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

impl ByteObserver for dyn VerificationObserver + '_ {
    fn check(&self) -> Result<()> {
        VerificationObserver::check(self)
    }
    fn allowance(&self, requested: usize) -> Result<usize> {
        VerificationObserver::allowance(self, requested)
    }
    fn charged(&mut self, bytes: usize) -> Result<()> {
        VerificationObserver::charged(self, bytes)
    }
}

impl RecordObserver<TelemetryRecord> for dyn VerificationObserver + '_ {
    fn row(&mut self, row: &ExportedRecord, ordinal: u32) -> Result<()> {
        VerificationObserver::row(self, row, ordinal)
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

pub(crate) type RecordVerification = record_file::RecordVerification<TelemetryRecord, ObservationReferences>;

pub(crate) fn verify_file(
    directory: &Path,
    file: &CollectedFile,
    manifest: &CollectionManifest,
    destination: Option<&Path>,
    verification: &mut RecordVerification,
    observer: &mut dyn VerificationObserver,
    errors: RecordFileErrors,
) -> Result<()> {
    let source = manifest
        .description
        .as_ref()
        .ok_or_else(|| locate_error!((errors.integrity)(), "outbox.record_file.source_exists"))?;
    record_file::verify_file(
        directory,
        file,
        RecordFileContext { source, capture: &manifest.capture, max_line_bytes: manifest.request.budget.page_bytes },
        destination,
        verification,
        observer,
        errors,
    )
}
