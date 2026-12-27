//! Canonical range manifest validation over source-owned fields.
use super::{
    contract::*,
    evidence::{BatchManifest, RowReceipt, StreamAdvance, range_id_for},
    recovery::PayloadObject,
};
use culprit_model::{CaptureIdentity, Result, error_detail::DeliveryProblem, locate_error, plan::digest, valid_digest};
use culprit_protocol::{
    MAX_CURSOR_BYTES, NativeRecordIdentity, REPRESENTATION_VERSION, ReferenceCoverage, TelemetryStream, batch_id,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub use culprit_protocol::RangeDomain;

/// A finished and an unfinished file for each stream, and the same for the manifest of the capture.
pub const MAX_CAPTURE_FILES: usize = TelemetryStream::ALL.len() * 2 + 2;

/// The files a failed read left behind. They travel with the record of the attempt, because on their own they
/// are no evidence: nothing says that the rows are complete.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PartialCapture {
    pub observation_id: String,
    pub files: Vec<PartialFile>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PartialFile {
    pub name: String,
    pub sha256: String,
    pub bytes: u64,
}
impl PartialCapture {
    fn is_valid(&self) -> bool {
        let names = self.files.iter().map(|file| &file.name).collect::<BTreeSet<_>>();
        bounded_id(&self.observation_id)
            && (1..=MAX_CAPTURE_FILES).contains(&self.files.len())
            && names.len() == self.files.len()
            && self.files.iter().all(|file| {
                bounded_id(&file.name) && !file.name.contains('/') && valid_digest(&file.sha256) && file.bytes > 0
            })
    }
}
impl From<&PartialFile> for PayloadObject {
    fn from(file: &PartialFile) -> Self {
        Self { object: format!("payloads/{}.ndjson", file.sha256), sha256: file.sha256.clone(), bytes: file.bytes }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, bound = "")]
pub struct RangeManifest<D: RangeDomain> {
    pub contract: Contract,
    pub range_id: String,
    pub capture: CaptureIdentity,
    /// Digest of the original sealed CollectionManifest bytes, attested at preparation.
    pub capture_manifest_sha256: String,
    /// Admitted investigation ownership survives native failure and is independent of the native source result.
    pub investigation: Option<D::Investigation>,
    pub source: D::Source,
    /// Original acquisition integrity and semantic definition coverage; neither is inferred from row IDs.
    pub reference_coverage: ReferenceCoverage,
    /// Collector clock readings, separate from native measurement and observation times.
    pub collected_from: String,
    pub collected_until: String,
    pub source_queries: u32,
    pub read_metrics: Option<D::ReadMetrics>,
    pub batches: Vec<BatchManifest>,
    pub advances: Vec<StreamAdvance>,
    /// Only on the record of a connection attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial: Option<PartialCapture>,
}
impl<D: RangeDomain> RangeManifest<D> {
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
        if let Some(investigation) = &self.investigation {
            D::validate_investigation(&self.source, investigation)?;
        }
        if culprit_model::parse_utc_instant(&self.collected_from).is_err()
            || culprit_model::parse_utc_instant(&self.collected_until).is_err()
        {
            return Err(locate_error!(
                DeliveryProblem::Integrity.error(),
                "evidence.range_manifest.collection_timestamps"
            ));
        }
        if self.read_metrics.as_ref().is_some_and(|metrics| !D::read_work_is_settled(metrics)) {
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
            || self.batches.len() != D::streams(&self.source).len()
            || !D::source_is_complete(&self.source)
            || !self.reference_coverage.is_valid()
            || !self.reference_coverage.integrity_complete
        {
            return Err(locate_error!(
                DeliveryProblem::Integrity.error(),
                "evidence.range_manifest.capture_and_source_shape"
            ));
        }
        let scope = D::captured_range(&self.source)?.scope_id;
        let streams = D::streams(&self.source);
        let mut batches = BTreeSet::new();
        let mut rows = BTreeSet::new();
        let mut native_rows = std::collections::HashSet::new();
        let mut semantic_rows = BTreeSet::new();
        let mut bytes = 0u64;
        for batch in &self.batches {
            bytes = bytes.checked_add(batch.bytes).ok_or_else(|| locate_error!(DeliveryProblem::Capacity.error()))?;
            if batch.batch_id != batch_id(&self.capture.observation_id, batch.stream)?
                || !streams.contains(&batch.stream)
                || !valid_digest(&batch.batch_id)
                || !valid_digest(&batch.sha256)
                || batch.object != PayloadObject::batch_key(batch.stream, &scope, &batch.sha256)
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
        if let Some(partial) = &self.partial {
            if !partial.is_valid() || streams != [TelemetryStream::CollectorConnections] {
                return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.range_manifest.partial"));
            }
            // Only the size of one object matters here. A capture may fill a whole range, and its record must still
            // fit beside what it left behind, or it could never leave the queue.
            if partial.files.iter().any(|file| file.bytes > MAX_RANGE_BYTES) {
                return Err(locate_error!(DeliveryProblem::Capacity.error()));
            }
        }
        if bytes > MAX_RANGE_BYTES || rows.len() > MAX_RANGE_RECORDS {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        let expected = D::file_feed_advance(&self.source)?;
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
    pub fn digest(&self) -> Result<String> {
        self.validate()?;
        Ok(digest(&serde_json::to_vec(self).map_err(|_| {
            locate_error!(DeliveryProblem::Integrity.error(), "evidence.range_manifest.digest_serialize")
        })?))
    }
    /// Every object to store before this manifest is committed, in the order it is staged.
    pub fn payloads(&self) -> impl Iterator<Item = PayloadObject> {
        let partial = self.partial.iter().flat_map(|partial| &partial.files);
        self.batches.iter().map(PayloadObject::from).chain(partial.map(PayloadObject::from))
    }
    pub fn expected_receipts(&self) -> impl Iterator<Item = &RowReceipt> {
        self.batches.iter().filter(|batch| batch.delivery_required).flat_map(|batch| batch.rows.iter())
    }
}
