//! Adapter for the concrete capture union and its existing wire seals.
use super::{CaptureDomain, OriginalProjectionRecord, OriginalProjectionTypes, RecordBinding};
use crate::delivery::evidence::RowReceipt;
use culprit_core::telemetry::{
    CapturedOperationalRead, CapturedSnapshotPosition, CollectionDescription, ExportedRecord, TelemetryRecord,
};
use culprit_model::{CaptureIdentity, EngineId, Result, locate_error};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};

pub(crate) struct LegacyCapture;

impl CaptureDomain for LegacyCapture {
    type Source = CollectionDescription;
    type Row = ExportedRecord;
    type Payload = TelemetryRecord;
    type Receipt = RowReceipt;

    fn source_owner(&self, source: &CollectionDescription) -> EngineId {
        source.target.engine()
    }
    fn payload<'a>(&self, row: &'a ExportedRecord) -> &'a TelemetryRecord {
        &row.record
    }
    fn binding<'a>(&self, row: &'a ExportedRecord) -> RecordBinding<'a> {
        RecordBinding { capture: &row.capture, batch_id: &row.batch_id, stream: row.record.stream() }
    }
    fn receipt(&self, row: &ExportedRecord, ordinal: u32) -> Result<RowReceipt> {
        RowReceipt::from_export(row, ordinal)
    }
    fn matches_source(
        &self,
        source: &CollectionDescription,
        capture: &CaptureIdentity,
        row: &ExportedRecord,
    ) -> Result<bool> {
        Ok(ExportedRecord::new(source, capture, row.record.clone())? == *row)
    }
    fn validate_retained(&self, source: &CollectionDescription, payload: &TelemetryRecord) -> Result<()> {
        payload.validate_retained_native_row(source)
    }
}

/// Concrete adapter retained until the composition root installs a native capture domain.
pub struct LegacyProjection;

impl OriginalProjectionTypes for LegacyProjection {
    type Source = CollectionDescription;
    type Row = ExportedRecord;
    type OperationalRead = CapturedOperationalRead;

    fn reference(
        source: &CollectionDescription,
        original: &DiagnosticCaptureRef,
        row: &OriginalProjectionRecord<'_>,
    ) -> Result<DiagnosticEvidenceRef> {
        culprit_core::telemetry::DiagnosticEvidenceRef::from_export(
            source,
            &original.manifest_sha256,
            row.row(),
            row.row_ordinal(),
        )
    }

    fn operational_read(
        source: &CollectionDescription,
        original: &DiagnosticCaptureRef,
        records: &[OriginalProjectionRecord<'_>],
        complete: bool,
    ) -> Result<CapturedOperationalRead> {
        let mut positions = Vec::new();
        let mut observations = Vec::new();
        let mut selected = records
            .iter()
            .filter(|row| matches!(row.row().record, TelemetryRecord::Operational(_)))
            .collect::<Vec<_>>();
        selected.sort_by_key(|row| row.row_ordinal());
        for row in selected {
            let TelemetryRecord::Operational(observation) = &row.row().record else {
                return Err(locate_error!(super::invalid()));
            };
            positions.push(CapturedSnapshotPosition::from_export(row.row(), row.row_ordinal())?);
            observations.push(observation.clone());
        }
        CapturedOperationalRead::captured(source.clone(), original.clone(), positions, observations, complete)
    }
}
