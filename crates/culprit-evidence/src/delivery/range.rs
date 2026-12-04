//! Canonical range manifest validation over source-owned fields.
use super::{
    contract::*,
    evidence::{BatchManifest, RowReceipt, StreamAdvance, range_id_for},
};
use culprit_model::{CaptureIdentity, Result, error_detail::DeliveryProblem, locate_error, plan::digest, valid_digest};
use culprit_protocol::{
    MAX_CURSOR_BYTES, NativeRecordIdentity, REPRESENTATION_VERSION, ReferenceCoverage, TelemetryStream, batch_id,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::BTreeSet;

/// Native meaning is supplied by composition. The manifest's serialized form contains no domain tag.
pub trait RangeDomain: Clone + Send + Sync + 'static {
    type Source: Serialize + DeserializeOwned + Clone + std::fmt::Debug + PartialEq + Send + Sync;
    type Investigation: Serialize + DeserializeOwned + Clone + std::fmt::Debug + PartialEq + Send + Sync;
    type ReadMetrics: Serialize + DeserializeOwned + Clone + std::fmt::Debug + PartialEq + Send + Sync;

    fn streams(source: &Self::Source) -> &[TelemetryStream];
    fn source_is_complete(source: &Self::Source) -> bool;
    fn captured_range(source: &Self::Source) -> Result<culprit_protocol::CapturedRange>;
    fn validate_investigation(source: &Self::Source, investigation: &Self::Investigation) -> Result<()>;
    fn read_work_is_settled(metrics: &Self::ReadMetrics) -> bool;
    fn file_feed_advance(source: &Self::Source) -> Result<Option<StreamAdvance>>;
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
        if chrono::DateTime::parse_from_rfc3339(&self.collected_from).is_err()
            || chrono::DateTime::parse_from_rfc3339(&self.collected_until).is_err()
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
        D::captured_range(&self.source)?;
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
    pub fn expected_receipts(&self) -> impl Iterator<Item = &RowReceipt> {
        self.batches.iter().filter(|batch| batch.delivery_required).flat_map(|batch| batch.rows.iter())
    }
}
