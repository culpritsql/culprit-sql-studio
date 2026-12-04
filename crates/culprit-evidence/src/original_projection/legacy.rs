//! Adapter for the concrete capture union and its existing wire seals.
use super::{CaptureDomain, RecordBinding};
use crate::delivery::evidence::RowReceipt;
use culprit_core::telemetry::{CollectionDescription, ExportedRecord, TelemetryRecord};
use culprit_model::{CaptureIdentity, EngineId, Result};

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
