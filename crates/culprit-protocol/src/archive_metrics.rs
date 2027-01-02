//! Work and gaps of a bounded archive read, distinct from native source coverage.
use crate::TelemetryStream;
use culprit_model::{i18n::MessageValue, message};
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
    /// The archive has the row, but what everybody may see of it was too large for it. Only the original has it.
    TooLargeForArchive,
    /// What the archive holds isn't what was published, so nothing of it is shown.
    Damaged,
    /// The archive shows the row, but its private original can't be read any more.
    OriginalDamaged,
    /// The archive shows the row, but the recovery store didn't hand out its private original.
    OriginalUnavailable,
}

impl EvidenceGapReason {
    /// The archive has the row, and its digest fits. What the archive leaves out is only in the private original.
    pub fn is_only_private(self) -> bool {
        match self {
            Self::DetailInRecovery | Self::NativeRepresentationRequired => true,
            Self::OriginalNotCommitted
            | Self::NotPublished
            | Self::FamilyNotCaptured
            | Self::ProjectionProofUnavailable
            | Self::MissingRows
            | Self::TooLargeForArchive
            | Self::Damaged
            | Self::OriginalDamaged
            | Self::OriginalUnavailable => false,
        }
    }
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

    /// Whether nothing is missing but what everybody may not see.
    pub fn is_only_private(gaps: &[Self]) -> bool {
        !gaps.is_empty() && gaps.iter().all(|gap| gap.reason.is_only_private())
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
    /// `None` if the answer never asked the archive which captures it has.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub root: Option<ArchiveRootRead>,
}

/// The object that says what the archive has. An answer reads it once and keeps to it. `proof_bytes`
/// doesn't have it, because it isn't the proof of anything that the answer shows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ArchiveRootRead {
    /// A capture that the archive got later can be missing in the answer.
    pub at: String,
    pub bytes: u64,
}

/// Rows of the archive that aren't what was published. A list shows all others and says how many these are.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct DamagedRows {
    pub rows: u32,
    /// When the first and the last of them were recorded, as far as the archive still tells.
    pub from: Option<String>,
    pub until: Option<String>,
}

impl DamagedRows {
    pub fn explanation(&self) -> String {
        let when = match (&self.from, &self.until) {
            (Some(from), Some(until)) if from != until => "between",
            (Some(_), _) => "at",
            (None, _) => "unknown",
        };
        let count = MessageValue::Count(f64::from(self.rows));
        let time = |at: &Option<String>| MessageValue::Timestamp(at.clone().unwrap_or_default());
        message!(
            "window.reader.damaged_rows",
            n = self.rows,
            count = count,
            when = MessageValue::keyword(when),
            from = time(&self.from),
            until = time(&self.until)
        )
        .render()
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Then the archive shows the row, and the reader only says that a detail is in the private original.
    #[test]
    fn only_details_of_the_original_are_missing_if_every_gap_says_so() {
        use EvidenceGapReason::{DetailInRecovery, MissingRows, NativeRepresentationRequired};
        let only = |reasons: &[EvidenceGapReason]| {
            let gap = |reason: &EvidenceGapReason| EvidenceGap {
                stream: None,
                batch_id: None,
                row_ordinal: None,
                reason: *reason,
            };
            EvidenceGap::is_only_private(&reasons.iter().map(gap).collect::<Vec<_>>())
        };
        assert!(only(&[DetailInRecovery, NativeRepresentationRequired]));
        assert!(!only(&[DetailInRecovery, MissingRows]) && !only(&[]));
    }

    /// “Between ten and ten” would look like a mistake.
    #[test]
    fn damaged_rows_of_one_time_name_it_once() {
        let damaged = |from: Option<&str>, until: Option<&str>| {
            DamagedRows { rows: 3, from: from.map(Into::into), until: until.map(Into::into) }.explanation()
        };
        let (first, last) = ("2026-10-01T10:00:00Z", "2026-10-01T11:00:00Z");
        let between = damaged(Some(first), Some(last));
        assert!(between.contains(first) && between.contains(last), "{between}");
        assert_eq!(damaged(Some(first), Some(first)).matches(first).count(), 1);
    }
}
