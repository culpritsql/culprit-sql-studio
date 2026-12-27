//! The delivery manifest carries exact row membership, independently from physical submission attempts.
use super::contract::*;
use crate::original_projection::{CaptureDomain, ExportCapture, RecordBinding, authenticate_row};
use culprit_model::CaptureIdentity;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::plan::digest;
use culprit_protocol::TelemetryStream;
use culprit_protocol::{
    EXPORT_FORMAT_VERSION, ExportedRecord, NativeRecordIdentity, REPRESENTATION_VERSION, RetainedRecord, batch_id,
};
use serde::{Deserialize, Serialize};

/// One canonical identity for a committed capture inside its exact delivery contract.
pub fn range_id_for(contract: &Contract, capture: &CaptureIdentity) -> Result<String> {
    serde_json::to_vec(&(contract, capture))
        .map(|bytes| digest(&bytes))
        .map_err(|_| locate_error!(DeliveryProblem::Integrity.error(), "evidence.range_id.serialize"))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct RecordKey {
    pub batch_id: String,
    /// One-based position in the original sealed stream, independent of semantic resolution.
    pub row_ordinal: u32,
    pub observation_id: String,
    pub owner_epoch: u64,
    pub sequence: u64,
    pub representation_version: u32,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RowReceipt {
    pub key: RecordKey,
    pub record_id: Option<String>,
    pub payload_digest: String,
    pub native_key: NativeRecordIdentity,
    pub critical_fields_valid: bool,
}
impl RowReceipt {
    pub fn from_export<Row: RetainedRecord>(row: &ExportedRecord<Row>, row_ordinal: u32) -> Result<Self> {
        let revision = row
            .capture
            .revision
            .as_ref()
            .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error(), "evidence.row_receipt.revision"))?;
        if row.format_version != EXPORT_FORMAT_VERSION
            || row.representation_version != REPRESENTATION_VERSION
            || !row.record.is_valid()
            || row.batch_id != batch_id(&row.capture.observation_id, row.record.stream())?
            || row_ordinal == 0
            || row.record_id.as_ref().is_some_and(|id| !id.is_valid())
            || row.record.measurement_references_resolved().unwrap_or(true) != row.record_id.is_some()
        {
            return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.row_receipt.shape"));
        }
        let positive = |value: &str| {
            value.parse::<u64>().ok().filter(|value| *value > 0).ok_or_else(|| {
                locate_error!(DeliveryProblem::Integrity.error(), "evidence.row_receipt.revision_number")
            })
        };
        Ok(Self {
            key: RecordKey {
                batch_id: row.batch_id.clone(),
                row_ordinal,
                observation_id: row.capture.observation_id.clone(),
                owner_epoch: positive(&revision.owner_epoch)?,
                sequence: positive(&revision.sequence)?,
                representation_version: row.representation_version,
            },
            record_id: row.record_id.as_ref().map(|id| id.as_str().to_owned()),
            native_key: row.record.native_identity(),
            payload_digest: row.payload_sha256().map_err(|_| {
                locate_error!(DeliveryProblem::Integrity.error(), "evidence.row_receipt.payload_digest")
            })?,
            critical_fields_valid: true,
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BatchManifest {
    pub batch_id: String,
    pub stream: TelemetryStream,
    pub object: String,
    pub sha256: String,
    pub bytes: u64,
    pub rows: Vec<RowReceipt>,
    pub delivery_required: bool,
}
impl BatchManifest {
    /// Verify a one-based row position against both its native source and its exact committed receipt.
    pub fn validate_row<Row: RetainedRecord>(
        &self,
        source: &Row::Source,
        capture: &CaptureIdentity,
        ordinal: usize,
        row: &ExportedRecord<Row>,
    ) -> Result<RowReceipt> {
        self.validate_row_in(&ExportCapture::<Row>::new(), source, capture, ordinal, row)
    }

    pub fn validate_row_in<D: CaptureDomain<Receipt = RowReceipt>>(
        &self,
        domain: &D,
        source: &D::Source,
        capture: &CaptureIdentity,
        ordinal: usize,
        row: &D::Row,
    ) -> Result<RowReceipt> {
        let invalid = || DeliveryProblem::Integrity.error();
        let expected = ordinal
            .checked_sub(1)
            .and_then(|index| self.rows.get(index))
            .ok_or_else(|| locate_error!(invalid(), "evidence.batch_row.expected_ordinal"))?;
        authenticate_row(
            domain,
            source,
            RecordBinding { capture, batch_id: &self.batch_id, stream: self.stream },
            ordinal.try_into().map_err(|_| locate_error!(invalid(), "evidence.batch_row.ordinal_width"))?,
            expected,
            row,
        )
    }
}
pub use culprit_protocol::StreamAdvance;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analytical::{
        catalog::PhysicalCatalog,
        test_support::{FixtureRecovery, JsonProjection},
    };

    #[test]
    fn a_valid_receipt_cannot_point_to_a_different_archive_object() {
        let catalog = PhysicalCatalog::<JsonProjection>::new().unwrap();
        let mut manifest = FixtureRecovery::new("file:warehouse", &catalog).unwrap().manifest;
        manifest.validate().unwrap();
        manifest.batches[0].object = format!("payloads/{}.ndjson", culprit_model::plan::digest(b"another"));
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn an_invalid_record_identifier_cannot_acquire_a_row_receipt() {
        let catalog = PhysicalCatalog::<JsonProjection>::new().unwrap();
        let mut row = FixtureRecovery::new("file:warehouse", &catalog).unwrap().row;
        RowReceipt::from_export(&row, 1).unwrap();
        row.record_id = Some("damaged".into());
        assert!(RowReceipt::from_export(&row, 1).is_err());
    }
}
