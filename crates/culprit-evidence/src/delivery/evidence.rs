//! The delivery manifest carries exact row membership, independently from physical submission attempts.
use super::contract::*;
use crate::original_projection::{CaptureDomain, LegacyCapture, RecordBinding, authenticate_row};
use culprit_core::telemetry::*;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::plan::digest;
use culprit_model::{CaptureIdentity, valid_digest};
use culprit_protocol::TelemetryStream;
use culprit_protocol::{
    CapturedRange, EXPORT_FORMAT_VERSION, NativeRecordIdentity, REPRESENTATION_VERSION, ReferenceCoverage, batch_id,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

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
    pub fn from_export(row: &ExportedRecord, row_ordinal: u32) -> Result<Self> {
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
            || row.record.measurement_key().is_some_and(|key| key.references.is_resolved() != row.record_id.is_some())
            || row.record_id.is_none() && row.record.measurement_key().is_none_or(|key| key.references.is_resolved())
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
    pub fn validate_row(
        &self,
        source: &CollectionDescription,
        capture: &CaptureIdentity,
        ordinal: usize,
        row: &ExportedRecord,
    ) -> Result<RowReceipt> {
        self.validate_row_in(&LegacyCapture, source, capture, ordinal, row)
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

    fn is_file_feed(&self) -> bool {
        self.stream_key.strip_prefix("file-feed/").is_some_and(valid_digest)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RangeManifest {
    pub contract: Contract,
    pub range_id: String,
    pub capture: CaptureIdentity,
    /// Digest of the original sealed CollectionManifest bytes, attested at preparation.
    pub capture_manifest_sha256: String,
    /// Admitted investigation ownership survives native failure and is independent of the native source result.
    pub investigation: Option<DiagnosticInvestigationLineage>,
    pub source: CollectionDescription,
    /// Original acquisition integrity and semantic definition coverage; neither is inferred from row IDs.
    pub reference_coverage: ReferenceCoverage,
    /// Collector clock readings, separate from native measurement and observation times.
    pub collected_from: String,
    pub collected_until: String,
    pub source_queries: u32,
    pub read_metrics: Option<ReadWorkMetrics>,
    pub batches: Vec<BatchManifest>,
    pub advances: Vec<StreamAdvance>,
}
impl RangeManifest {
    pub fn receipts_digest(&self) -> Result<String> {
        let rows = self
            .expected_receipts()
            .map(|receipt| (&receipt.key, receipt))
            .collect::<std::collections::BTreeMap<_, _>>();
        Ok(digest(&serde_json::to_vec(&rows.into_values().collect::<Vec<_>>()).map_err(|_| {
            locate_error!(DeliveryProblem::Integrity.error(), "evidence.range_manifest.receipts_serialize")
        })?))
    }
    pub fn validate(&self) -> Result<()> {
        self.contract.validate()?;
        self.validate_investigation()?;
        if chrono::DateTime::parse_from_rfc3339(&self.collected_from).is_err()
            || chrono::DateTime::parse_from_rfc3339(&self.collected_until).is_err()
        {
            return Err(locate_error!(
                DeliveryProblem::Integrity.error(),
                "evidence.range_manifest.collection_timestamps"
            ));
        }
        if self.read_metrics.as_ref().is_some_and(|metrics| !metrics.is_valid() || metrics.has_unconfirmed_work()) {
            return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.range_manifest.read_metrics"));
        }
        if !valid_digest(&self.range_id)
            || !valid_digest(&self.capture_manifest_sha256)
            || self.capture.revision.is_none()
            || self.batches.len() > MAX_BATCHES
        {
            return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.range_manifest.header_shape"));
        }
        let identity = range_id_for(&self.contract, &self.capture)?;
        if identity != self.range_id {
            return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.range_manifest.range_id"));
        }
        let revision = self
            .capture
            .revision
            .as_ref()
            .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error(), "evidence.range_manifest.revision"))?;
        let epoch =
            revision.owner_epoch.parse::<u64>().ok().filter(|value| *value > 0).ok_or_else(|| {
                locate_error!(DeliveryProblem::Integrity.error(), "evidence.range_manifest.owner_epoch")
            })?;
        let sequence = revision
            .sequence
            .parse::<u64>()
            .ok()
            .filter(|value| *value > 0)
            .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error(), "evidence.range_manifest.sequence"))?;
        if !bounded_id(&self.capture.observation_id)
            || !bounded_id(&revision.outbox_id)
            || self.batches.len() != self.source.observation.collection().streams().len()
            || !self.source.observation.covers_request()
            || !self.source.partition_is_consistent()
            || !self.reference_coverage.is_valid()
            || !self.reference_coverage.integrity_complete
        {
            return Err(locate_error!(
                DeliveryProblem::Integrity.error(),
                "evidence.range_manifest.capture_and_source_shape"
            ));
        }
        self.source.captured_range()?;
        let mut batches = BTreeSet::new();
        let mut rows = BTreeSet::new();
        let mut native_rows = std::collections::HashSet::new();
        let mut semantic_rows = BTreeSet::new();
        let mut bytes = 0u64;
        for batch in &self.batches {
            bytes = bytes.checked_add(batch.bytes).ok_or_else(|| locate_error!(DeliveryProblem::Capacity.error()))?;
            if batch.batch_id != batch_id(&self.capture.observation_id, batch.stream)?
                || !self.source.observation.collection().streams().contains(&batch.stream)
                || !valid_digest(&batch.batch_id)
                || !valid_digest(&batch.sha256)
                || !bounded_id(&batch.object)
                || !batches.insert(&batch.batch_id)
                || batch.delivery_required != (batch.stream.delivery_required())
            {
                return Err(locate_error!(
                    DeliveryProblem::Integrity.error(),
                    "evidence.range_manifest.batch_metadata"
                ));
            }
            for (index, row) in batch.rows.iter().enumerate() {
                if row.key.batch_id != batch.batch_id
                    || row.key.row_ordinal as usize != index + 1
                    || row.key.observation_id != self.capture.observation_id
                    || row.key.owner_epoch != epoch
                    || row.key.sequence != sequence
                    || row.record_id.as_deref().is_some_and(|id| !valid_digest(id))
                    || row.record_id.is_none()
                        && (self.reference_coverage.complete
                            || !matches!(
                                &row.native_key,
                                NativeRecordIdentity::Runtime(_) | NativeRecordIdentity::Waits { .. }
                            ))
                    || row.record_id.as_ref().is_some_and(|id| !semantic_rows.insert(id))
                    || !valid_digest(&row.payload_digest)
                    || !row.critical_fields_valid
                    || row.key.representation_version == 0
                    || row.key.representation_version != REPRESENTATION_VERSION
                    || !row.native_key.is_valid()
                    || row.native_key.stream() != batch.stream
                    || !native_rows.insert(&row.native_key)
                    || !rows.insert(&row.key)
                {
                    return Err(locate_error!(
                        DeliveryProblem::Integrity.error(),
                        "evidence.range_manifest.row_receipt"
                    ));
                }
            }
        }
        if bytes > MAX_RANGE_BYTES || rows.len() > MAX_RANGE_RECORDS {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        let expected = self.source.observation.file_feed_range().map(StreamAdvance::from_file_range).transpose()?;
        if !self.advances.iter().filter(|advance| advance.is_file_feed()).eq(expected.iter()) {
            return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.range_manifest.file_feed_advance"));
        }
        let mut checkpoints = BTreeSet::new();
        for advance in &self.advances {
            if !bounded_id(&advance.stream_key)
                || !checkpoints.insert(&advance.stream_key)
                || advance.previous.as_ref().is_some_and(|cursor| cursor.len() > MAX_CURSOR_BYTES)
                || advance.next.is_empty()
                || advance.next.len() > MAX_CURSOR_BYTES
            {
                return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.range_manifest.checkpoints"));
            }
        }
        if serde_json::to_vec(self)
            .map_err(|_| locate_error!(DeliveryProblem::Integrity.error(), "evidence.range_manifest.size_serialize"))?
            .len()
            > MAX_MANIFEST_BYTES
        {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        Ok(())
    }
    fn validate_investigation(&self) -> Result<()> {
        let Some(owner) = &self.investigation else { return Ok(()) };
        let intent = owner.intent_for_source(&self.source).map_err(|_| {
            locate_error!(DeliveryProblem::Integrity.error(), "evidence.range_manifest.investigation_intent")
        })?;
        let request = CollectionRequest {
            subject: match &self.source.target {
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
        self.source.matches_request(&request).map_err(|mismatch| invalid_binding().with_diagnostic_from(&mismatch))?;
        if !intent.matches_result_source(&self.source) {
            return Err(invalid_binding());
        }
        Ok(())
    }
    pub fn digest(&self) -> Result<String> {
        self.validate()?;
        Ok(digest(&serde_json::to_vec(self).map_err(|_| {
            locate_error!(DeliveryProblem::Integrity.error(), "evidence.range_manifest.digest_serialize")
        })?))
    }
    pub fn expected_receipts(&self) -> impl Iterator<Item = &RowReceipt> {
        self.batches.iter().filter(|batch| batch.delivery_required).flat_map(|batch| batch.rows.iter())
    }
}
