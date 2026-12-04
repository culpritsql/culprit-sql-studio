//! The delivery manifest carries exact row membership, independently from physical submission attempts.
use super::contract::*;
use crate::original_projection::{CaptureDomain, ExportCapture, RecordBinding, authenticate_row};
use culprit_core::telemetry::*;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::plan::digest;
use culprit_model::{CaptureIdentity, valid_digest};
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
            || row.record_id.as_deref().is_some_and(|id| !valid_digest(id))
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
            record_id: row.record_id.clone(),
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
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StreamAdvance {
    pub stream_key: String,
    pub previous: Option<String>,
    pub next: String,
}
impl StreamAdvance {
    pub fn file_feed_key(feed_id: &str) -> Result<String> {
        if !valid_digest(feed_id) {
            return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.file_feed_advance.feed_id"));
        }
        Ok(format!("file-feed/{feed_id}"))
    }

    pub fn from_file_range(range: &FileFeedRange) -> Result<Self> {
        if range.bytes_read().is_none() {
            return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.file_feed_advance.range"));
        }
        let encode = |position: &FileFeedPosition| {
            serde_json::to_string(position).map_err(|_| {
                locate_error!(DeliveryProblem::Integrity.error(), "evidence.file_feed_advance.position_serialize")
            })
        };
        Ok(Self {
            stream_key: Self::file_feed_key(&range.feed_id)?,
            previous: range.previous.as_ref().map(encode).transpose()?,
            next: encode(&range.end)?,
        })
    }

    pub(super) fn is_file_feed(&self) -> bool {
        self.stream_key.strip_prefix("file-feed/").is_some_and(valid_digest)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct NativeRange;

impl super::range::RangeDomain for NativeRange {
    type Source = CollectionDescription;
    type Investigation = DiagnosticInvestigationLineage;
    type ReadMetrics = ReadWorkMetrics;

    fn streams(source: &CollectionDescription) -> &[TelemetryStream] {
        source.observation.collection().streams()
    }

    fn source_is_complete(source: &CollectionDescription) -> bool {
        source.observation.covers_request() && source.partition_is_consistent()
    }

    fn captured_range(source: &CollectionDescription) -> Result<culprit_protocol::CapturedRange> {
        source.captured_range()
    }

    fn read_work_is_settled(metrics: &ReadWorkMetrics) -> bool {
        metrics.is_valid() && !metrics.has_unconfirmed_work()
    }

    fn file_feed_advance(source: &CollectionDescription) -> Result<Option<StreamAdvance>> {
        source.observation.file_feed_range().map(StreamAdvance::from_file_range).transpose()
    }

    fn validate_investigation(source: &CollectionDescription, owner: &DiagnosticInvestigationLineage) -> Result<()> {
        let intent = owner.intent_for_source(source).map_err(|_| {
            locate_error!(DeliveryProblem::Integrity.error(), "evidence.range_manifest.investigation_intent")
        })?;
        let request = CollectionRequest {
            subject: match &source.target {
                CollectionTarget::Database(_) => CollectionSubject::Database,
                CollectionTarget::ConfiguredConnection(_) => {
                    return Err(locate_error!(
                        DeliveryProblem::UnsupportedSchema.error(),
                        "evidence.range_manifest.investigation_target"
                    ));
                }
                CollectionTarget::Shared(resource) => CollectionSubject::Shared { resource: resource.clone() },
            },
            selection: intent.selection()?,
            budget: intent.budget.clone(),
        };
        let invalid_binding =
            || locate_error!(DeliveryProblem::Integrity.error(), "evidence.range_manifest.investigation_binding");
        if !owner.matches_request(&request) {
            return Err(invalid_binding());
        }
        source.matches_request(&request).map_err(|mismatch| invalid_binding().with_diagnostic_from(&mismatch))?;
        if !intent.matches_result_source(source) {
            return Err(invalid_binding());
        }
        Ok(())
    }
}

pub type RangeManifest = super::range::RangeManifest<NativeRange>;
