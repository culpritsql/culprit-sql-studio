use super::{EvidenceDefinitionLink, EvidenceDomain, copies::ArchivedCopies};
use crate::delivery::range::RangeDomain;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::{CaptureIdentity, OriginalDigest};
use culprit_protocol::TelemetryStream;
pub use culprit_protocol::{CollectedEvidenceMetrics, EvidenceGap, EvidenceGapReason};
use culprit_protocol::{DiagnosticEvidenceRef, ReferenceCoverage};
use culprit_protocol::{ExportedRecord, RetainedRecord};
use serde::{Deserialize, Serialize};

const DEFAULT_RECOVERY_PAYLOAD_OBJECTS: u32 = 8;
const DEFAULT_RECOVERY_PAYLOAD_BYTES: u64 = 64 * 1024 * 1024;
const MAX_RECOVERY_PAYLOAD_OBJECTS: u32 = 128;
const MAX_RECOVERY_PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;

/// Whole immutable recovery objects, not the size of one requested SQL/plan preview.
#[derive(Clone, Copy, Debug)]
pub struct RecoveryPayloadBudget {
    pub max_objects: u32,
    pub max_bytes: u64,
}
impl Default for RecoveryPayloadBudget {
    fn default() -> Self {
        Self { max_objects: DEFAULT_RECOVERY_PAYLOAD_OBJECTS, max_bytes: DEFAULT_RECOVERY_PAYLOAD_BYTES }
    }
}
impl RecoveryPayloadBudget {
    pub fn validate(&self) -> Result<()> {
        if !(1..=MAX_RECOVERY_PAYLOAD_OBJECTS).contains(&self.max_objects)
            || !(1..=MAX_RECOVERY_PAYLOAD_BYTES).contains(&self.max_bytes)
        {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        Ok(())
    }
}

/// Every public family denotes exactly one original telemetry stream.
/// Recovery-only streams do not acquire a public selection by appearing in a manifest.
macro_rules! evidence_families {
    ($($family:ident => $wire:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
        pub enum EvidenceFamily {
            $(#[serde(rename = $wire)] $family),+
        }

        impl EvidenceFamily {
            pub const ALL: &[Self] = &[$(Self::$family),+];

            pub const fn name(self) -> &'static str {
                match self { $(Self::$family => $wire),+ }
            }

            pub const fn stream(self) -> TelemetryStream {
                match self { $(Self::$family => TelemetryStream::$family),+ }
            }

            pub fn from_stream(stream: TelemetryStream) -> Option<Self> {
                match stream {
                    $(TelemetryStream::$family => Some(Self::$family),)+
                    TelemetryStream::DeadlockEvents | TelemetryStream::DiagnosticCheckpoints => None,
                }
            }
        }
    };
}

evidence_families! {
    WaitCounterSamples => "wait-counter-samples",
    ResourceSamples => "resource-samples",
    OperationalSamples => "operational-samples",
    ReplicationSamples => "replication-samples",
    SettingObservations => "setting-observations",
    ActivityObservations => "activity-observations",
    ObjectDefinitions => "object-definitions",
    TuningObservations => "tuning-observations",
    QueryDefinitions => "query-definitions",
    PlanDefinitions => "plan-definitions",
    QueryRuntime => "query-runtime",
    QueryWaits => "query-waits",
    DerivedIncidents => "derived-incidents",
    DerivedFindings => "derived-findings",
    DerivedChanges => "derived-changes",
    CollectorConnections => "collector-connections",
}

impl EvidenceFamily {
    pub fn valid_selection(families: &[Self]) -> bool {
        !families.is_empty()
            && families.len() <= Self::ALL.len()
            && families.iter().enumerate().all(|(index, family)| !families[..index].contains(family))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct EvidenceReadBudget {
    pub page_rows: u32,
    /// Maximum native query response body and decoded row encoding, including publication and audit reads.
    pub page_bytes: u32,
    pub max_rows: u32,
    pub max_queries: u32,
    /// Bounds the native response (including completion frames) and the expanded definitions
    /// across all pages. A session charges the larger of the two totals before its next read.
    pub max_bytes: u64,
    pub max_proof_bytes: u64,
    /// Maximum caller wait for the whole read; native transports retain their own server/HTTP ceilings.
    pub timeout_ms: u32,
    /// Opt-in native payload reads from the independently authorized recovery store. None reads projections only.
    pub recovery_payloads: Option<RecoveryPayloadBudget>,
}
impl Default for EvidenceReadBudget {
    fn default() -> Self {
        Self {
            page_rows: 250,
            page_bytes: 4 * 1024 * 1024,
            max_rows: 10_000,
            max_queries: 128,
            max_bytes: 32 * 1024 * 1024,
            max_proof_bytes: 4 * 1024 * 1024,
            timeout_ms: 60_000,
            recovery_payloads: None,
        }
    }
}
impl EvidenceReadBudget {
    pub fn validate(&self) -> Result<()> {
        if let Some(recovery) = self.recovery_payloads {
            recovery.validate()?;
        }
        if !(1..=10_000).contains(&self.page_rows)
            || !(1024..=12 * 1024 * 1024).contains(&self.page_bytes)
            || !(1..=100_000).contains(&self.max_rows)
            || !(1..=1024).contains(&self.max_queries)
            || self.max_bytes < u64::from(self.page_bytes)
            || self.max_bytes > 256 * 1024 * 1024
            || self.max_proof_bytes == 0
            || self.max_proof_bytes > 16 * 1024 * 1024
            || !(1..=300_000).contains(&self.timeout_ms)
        {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct VerifiedEvidenceRecord<Row: RetainedRecord> {
    pub(super) batch_id: String,
    pub(super) row_ordinal: u32,
    pub(super) native_payload_sha256: OriginalDigest,
    pub(super) row: ExportedRecord<Row>,
}
impl<Row: RetainedRecord> VerifiedEvidenceRecord<Row> {
    pub fn batch_id(&self) -> &str {
        &self.batch_id
    }
    pub fn row_ordinal(&self) -> u32 {
        self.row_ordinal
    }
    pub fn native_payload_sha256(&self) -> &str {
        &self.native_payload_sha256
    }
    pub fn row(&self) -> &ExportedRecord<Row> {
        &self.row
    }
    pub(crate) fn verified_ordinal(&self) -> Result<u32> {
        self.row.verified_ordinal(&self.batch_id, self.row_ordinal, &self.native_payload_sha256)
    }

    /// Structural binding of an already authenticated row. This never authenticates a caller-supplied header.
    pub fn reference(&self, source: &Row::Source, manifest_sha256: &str) -> Result<DiagnosticEvidenceRef> {
        let ordinal = self.verified_ordinal()?;
        DiagnosticEvidenceRef::from_export(source, manifest_sha256, &self.row, ordinal)
    }
}

/// Authenticated metadata for one committed capture, independently of its native rows. Publication absence is
/// explicit; no membership audit, row proof or recovery payload is requested by this metadata-only read.
/// It is intentionally not serializable: domain views project safe previews instead of exposing full source focus.
#[derive(Clone, Debug)]
pub struct EvidenceCaptureMetadata<D: EvidenceDomain> {
    pub(super) range_id: String,
    pub(super) recovery_manifest_sha256: OriginalDigest,
    pub(super) capture_manifest_sha256: OriginalDigest,
    pub(super) source: <D as RangeDomain>::Source,
    pub(super) capture: CaptureIdentity,
    pub(super) collected_from: String,
    pub(super) collected_until: String,
    pub(super) source_queries: u32,
    pub(super) source_read_metrics: Option<<D as RangeDomain>::ReadMetrics>,
    pub(super) gaps: Vec<EvidenceGap>,
    pub(super) metrics: CollectedEvidenceMetrics,
}
impl<D: EvidenceDomain> EvidenceCaptureMetadata<D> {
    pub fn range_id(&self) -> &str {
        &self.range_id
    }
    pub fn recovery_manifest_sha256(&self) -> &str {
        &self.recovery_manifest_sha256
    }
    pub fn capture_manifest_sha256(&self) -> &str {
        &self.capture_manifest_sha256
    }
    pub fn source(&self) -> &D::Source {
        &self.source
    }
    pub fn capture(&self) -> &CaptureIdentity {
        &self.capture
    }
    /// Collector acquisition bounds, not the native source's retained history window.
    pub fn collected_from(&self) -> &str {
        &self.collected_from
    }
    pub fn collected_until(&self) -> &str {
        &self.collected_until
    }
    /// The original source query counter, never a sum of the bounded template list.
    pub fn source_queries(&self) -> u32 {
        self.source_queries
    }
    pub fn source_read_metrics(&self) -> Option<&D::ReadMetrics> {
        self.source_read_metrics.as_ref()
    }
    pub fn gaps(&self) -> &[EvidenceGap] {
        &self.gaps
    }
    pub fn metrics(&self) -> &CollectedEvidenceMetrics {
        &self.metrics
    }
    /// Whether the capture has arrived in the archive. It may still have damaged rows.
    pub fn is_published(&self) -> bool {
        !self.gaps.iter().any(|gap| gap.reason == EvidenceGapReason::NotPublished)
    }
    pub fn is_read_complete(&self) -> bool {
        self.gaps.is_empty()
    }
}

/// A read of the requested families of this exact capture. Native source coverage, freshness, continuity and
/// counter epochs remain separate facts in the source and records.
#[derive(Clone, Debug, Serialize)]
#[serde(bound = "")]
pub struct EvidenceCapture<D: EvidenceDomain> {
    pub(super) range_id: String,
    pub(super) recovery_manifest_sha256: OriginalDigest,
    pub(super) capture_manifest_sha256: OriginalDigest,
    pub(super) source: <D as RangeDomain>::Source,
    pub(super) capture: CaptureIdentity,
    pub(super) reference_coverage: ReferenceCoverage,
    pub(super) captured_rows: Vec<(TelemetryStream, u32)>,
    pub(super) collected_from: String,
    pub(super) collected_until: String,
    pub(super) families: Vec<EvidenceFamily>,
    pub(super) records: Vec<VerifiedEvidenceRecord<D::Row>>,
    #[serde(skip_serializing)]
    pub(super) copies: ArchivedCopies<D::PublicCopy>,
    pub(super) gaps: Vec<EvidenceGap>,
    pub(super) metrics: CollectedEvidenceMetrics,
}
impl<D: EvidenceDomain> EvidenceCapture<D> {
    pub fn range_id(&self) -> &str {
        &self.range_id
    }
    pub fn recovery_manifest_sha256(&self) -> &str {
        &self.recovery_manifest_sha256
    }
    pub fn capture_manifest_sha256(&self) -> &str {
        &self.capture_manifest_sha256
    }
    /// The same capture with another manifest, as if somebody had replaced its file. Every fixture has the same one.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_another_manifest(mut self) -> Self {
        self.capture_manifest_sha256 = culprit_model::plan::digest(self.capture_manifest_sha256.as_bytes()).into();
        self
    }
    pub fn source(&self) -> &D::Source {
        &self.source
    }
    pub fn capture(&self) -> &CaptureIdentity {
        &self.capture
    }
    pub fn reference_coverage(&self) -> &ReferenceCoverage {
        &self.reference_coverage
    }
    /// Original selected stream count, independent of reconstructed bodies and warehouse read gaps.
    /// None means this stream has no selected original batch; Some(0) is an authenticated empty batch.
    pub fn captured_rows(&self, stream: TelemetryStream) -> Option<u32> {
        self.captured_rows.iter().find_map(|(captured, rows)| (*captured == stream).then_some(*rows))
    }
    pub fn collected_from(&self) -> &str {
        &self.collected_from
    }
    pub fn collected_until(&self) -> &str {
        &self.collected_until
    }
    pub fn families(&self) -> &[EvidenceFamily] {
        &self.families
    }
    pub fn records(&self) -> &[VerifiedEvidenceRecord<D::Row>] {
        &self.records
    }
    /// What everybody may read of this row, if its original is private.
    pub fn public_copy(&self, reference: &DiagnosticEvidenceRef) -> Result<Option<&D::PublicCopy>> {
        self.copies.of(reference)
    }
    pub fn gaps(&self) -> &[EvidenceGap] {
        &self.gaps
    }
    pub fn metrics(&self) -> &CollectedEvidenceMetrics {
        &self.metrics
    }
    /// Every requested stored row was reconstructed without readback gaps. Native sources may still have
    /// partial scope or be unavailable; inspect `source().observation` independently.
    pub fn is_read_complete(&self) -> bool {
        self.gaps.is_empty()
    }
}

/// Exact requested records, NOT a complete native family/capture. No OriginalProjection implementation or
/// verified_original conversion exists: callers cannot analyze unselected rows as a healthy complete population.
#[derive(Debug)]
pub struct SelectedEvidenceRecords<D: EvidenceDomain> {
    pub(super) metadata: EvidenceCaptureMetadata<D>,
    pub(super) requested: std::collections::BTreeMap<(String, u32), DiagnosticEvidenceRef>,
    pub(super) definition_links: Vec<EvidenceDefinitionLink<D>>,
    pub(super) records: Vec<VerifiedEvidenceRecord<D::Row>>,
    pub(super) copies: ArchivedCopies<D::PublicCopy>,
    pub(super) gaps: Vec<EvidenceGap>,
    pub(super) metrics: CollectedEvidenceMetrics,
}
impl<D: EvidenceDomain> SelectedEvidenceRecords<D> {
    /// Manifest locators derived only from these authenticated native statement references.
    /// Each linked body still requires read_records and validate_selected before it is an artifact.
    pub fn definition_links(&self) -> &[EvidenceDefinitionLink<D>] {
        &self.definition_links
    }
    pub fn metadata(&self) -> &EvidenceCaptureMetadata<D> {
        &self.metadata
    }
    pub fn records(&self) -> &[VerifiedEvidenceRecord<D::Row>] {
        &self.records
    }
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.requested.values()
    }
    pub fn gaps(&self) -> &[EvidenceGap] {
        &self.gaps
    }
    pub fn metrics(&self) -> &CollectedEvidenceMetrics {
        &self.metrics
    }
    /// Completeness of the explicitly requested positions only, never the original family or native population.
    pub fn is_selection_complete(&self) -> bool {
        self.gaps.is_empty()
    }
    /// What everybody may read of this row, if its original is private.
    pub fn public_copy(&self, reference: &DiagnosticEvidenceRef) -> Result<Option<&D::PublicCopy>> {
        if !self.contains_reference(reference)? {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
        }
        self.copies.of(reference)
    }
    pub fn contains_reference(&self, reference: &DiagnosticEvidenceRef) -> Result<bool> {
        Ok(self.original(reference)?.is_some())
    }
    /// The requested row's own reference, with both digests, whether the reader sent them or not.
    pub fn original(&self, reference: &DiagnosticEvidenceRef) -> Result<Option<&DiagnosticEvidenceRef>> {
        match self.requested.get(&(reference.batch_id.clone(), reference.row_ordinal)) {
            Some(known) if !reference.means(known) => Err(locate_error!(DeliveryProblem::Integrity.error())),
            known => Ok(known),
        }
    }
    pub fn selected(&self, reference: &DiagnosticEvidenceRef) -> Result<Option<&VerifiedEvidenceRecord<D::Row>>> {
        let Some(reference) = self.original(reference)? else {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
        };
        let ordinal =
            reference.row_ordinal.checked_add(1).ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        let index = self.records.binary_search_by(|row| {
            row.batch_id().cmp(reference.batch_id.as_str()).then_with(|| row.row_ordinal().cmp(&ordinal))
        });
        let Ok(index) = index else { return Ok(None) };
        let row = &self.records[index];
        if row.row().capture != self.metadata.capture
            || row.reference(&self.metadata.source, &self.metadata.capture_manifest_sha256)? != *reference
        {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        Ok(Some(row))
    }
}
