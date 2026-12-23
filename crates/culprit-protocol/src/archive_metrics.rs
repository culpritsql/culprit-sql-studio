//! Work and gaps of a bounded archive read, distinct from native source coverage.
use crate::TelemetryStream;
use serde::Serialize;
use ts_rs::TS;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum EvidenceGapReason {
    /// A validated current recovery root cannot establish this exact range as committed. No native absence follows.
    OriginalNotCommitted,
    NotPublished,
    FamilyNotCaptured,
    ProjectionProofUnavailable,
    MissingRows,
    DetailInRecovery,
    NativeRepresentationRequired,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct EvidenceGap {
    pub stream: Option<TelemetryStream>,
    pub batch_id: Option<String>,
    pub row_ordinal: Option<u32>,
    pub reason: EvidenceGapReason,
}
impl EvidenceGap {
    /// Whether everything that is missing only waits for its publication, so a later read shows it.
    pub fn not_visible_yet(gaps: &[Self]) -> bool {
        !gaps.is_empty() && gaps.iter().all(|gap| gap.reason == EvidenceGapReason::NotPublished)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct CollectedEvidenceMetrics {
    /// Rows selected by the authenticated manifest, including rows that were missing or unavailable.
    pub selected_rows: u32,
    pub queries: u32,
    pub pages: u32,
    pub returned_rows: u32,
    pub response_bytes: u64,
    /// Uncompressed size of the compressed definition bodies admitted by the decoder.
    pub expanded_bytes: u64,
    pub proof_bytes: u64,
    pub recovery_objects: u32,
    pub recovery_bytes: u64,
}

/// Available native content, or a gap left by a bounded analytical projection.
pub enum DecodedProjection<Row> {
    Record(Box<Row>),
    Unavailable(EvidenceGapReason),
}

impl<Row> DecodedProjection<Row> {
    /// Bind an available measurement to its native record without changing a recovery gap.
    pub fn map<T>(self, bind: impl FnOnce(Row) -> T) -> DecodedProjection<T> {
        match self {
            Self::Record(row) => DecodedProjection::Record(Box::new(bind(*row))),
            Self::Unavailable(reason) => DecodedProjection::Unavailable(reason),
        }
    }
}

/// One complete derived synthesis output, independently of native/read/delivery budgets.
pub const MAX_DERIVED_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
