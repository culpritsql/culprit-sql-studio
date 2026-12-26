//! SQL Server statements records shared by interpretation and presentation.
use culprit_model::ResetMarker;
use culprit_model::SourceOutcome;
use culprit_model::StateSourceCoverage;
use culprit_model::i18n::Message;
use culprit_model::plan::PayloadUnavailable;
use culprit_model::workload::StatementOrigin;
use culprit_model::{
    Counter, Metric, Result,
    error_detail::CollectionStop,
    plan::digest,
    time::{canonical_local_time, valid_local_time},
    valid_digest,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct StatementGrantReference {
    pub snapshot_key: String,
    pub observation_key: String,
    /// Read and native tuple locate a unique original row; consumers do not recreate the opaque hashes.
    pub capture: culprit_model::CaptureIdentity,
    pub identity: CachedStatementIdentity,
}

impl StatementGrantReference {
    /// The keys, the handles and the place of the original row stay. The text of the statement is only in that row.
    pub fn hide_secrets(&mut self) {
        let Self { snapshot_key: _, observation_key: _, capture, identity: _ } = self;
        capture.hide_secrets();
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
pub struct StatementGrantReport {
    pub sources: Vec<SourceOutcome>,
    pub reads: Vec<StatementGrantRead>,
    pub title: Message,
    pub summary: Message,
    pub limitations: Vec<Message>,
    pub entries: Vec<StatementGrantExplanation>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
pub struct StatementGrantRead {
    /// Identifies the original read without pooling overlapping Largest/Hashes selections.
    pub snapshot_key: String,
    pub source_scope_id: String,
    pub coverage: Vec<StateSourceCoverage>,
    /// Whether every selected original row was decoded. Native source coverage remains independent.
    pub read_complete: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
pub struct StatementGrantExplanation {
    /// Together these identify one original row, including its native read bounds and source owner.
    pub snapshot_key: String,
    pub observation_key: String,
    pub identity: CachedStatementIdentity,
    pub title: Message,
    pub explanation: Message,
    pub metrics: Vec<Metric>,
    pub investigation: Message,
    pub verify: Message,
}

#[derive(Clone, Debug, Serialize, Deserialize, TS)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CompletedSpillReport<EvidenceRef, NativeContext> {
    pub context: NativeContext,
    pub sources: Vec<SourceOutcome>,
    pub read_complete: bool,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub definition_context: Option<NativeContext>,
    pub definition_sources: Vec<SourceOutcome>,
    pub definition_read_complete: Option<bool>,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<CompletedSpillEntry<EvidenceRef>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, TS)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CompletedSpillEntry<EvidenceRef> {
    pub observation: CompletedSpillReference<EvidenceRef>,
    pub identity: CachedStatementIdentity,
    pub database_id: u32,
    pub origin: StatementOrigin,
    pub reset: ResetMarker,
    pub monitoring_template_id: Option<String>,
    pub state: CompletedSpillState,
    pub statement_binding: CompletedSpillStatementBinding,
    pub definition: Option<CompletedSpillReference<EvidenceRef>>,
    /// Bounded redacted presentation only. The receipt identifies the original full payload in its own context.
    pub statement_preview: Option<String>,
    /// Presentation truncation of a complete authenticated native body, never warehouse preview completeness.
    pub statement_preview_truncated: bool,
    pub statement_unavailable: Option<PayloadUnavailable>,
    pub title: String,
    pub explanation: String,
    pub metrics: Vec<Metric>,
    pub investigation: String,
    pub verify: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum CompletedSpillState {
    RecordedSpills,
    NoRecordedSpills,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum CompletedSpillStatementBinding {
    NotRequested,
    Matched,
    DefinitionNotObserved,
    SourceUnverified,
    SourceChanged,
}

/// A native read position never pretends to be a sealed outbox/archive receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum CompletedSpillReference<EvidenceRef> {
    NativeRead { read_key: String, observation_key: String },
    Captured { reference: Box<EvidenceRef> },
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct CachedStatementIdentity {
    pub plan_handle: String,
    pub sql_handle: String,
    /// Native UTF-16 byte offsets, not Rust/JavaScript character offsets.
    pub statement_start_bytes: u32,
    pub statement_end_bytes: i32,
    pub created_without_offset: String,
    pub plan_generation: String,
}

impl CachedStatementIdentity {
    /// Only two admitted native statement coordinates can identify the same statement.
    pub fn same_statement(&self, other: &Self) -> bool {
        matches!((self.canonical(), other.canonical()), (Ok(left), Ok(right)) if left == right)
    }

    pub fn key(&self) -> Result<String> {
        serde_json::to_vec(&self.canonical()?)
            .map(|bytes| digest(&bytes))
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }

    fn canonical(&self) -> Result<Self> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let mut canonical = self.clone();
        canonical.plan_handle.make_ascii_lowercase();
        canonical.sql_handle.make_ascii_lowercase();
        canonical.created_without_offset = canonical_local_time(&self.created_without_offset)
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        canonical.plan_generation = self
            .plan_generation
            .parse::<u64>()
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?
            .to_string();
        Ok(canonical)
    }
    /// Zero native handles do not qualify the DMV's placeholder counters as measured work.
    pub fn has_plan_handle(&self) -> bool {
        nonzero_handle(&self.plan_handle)
    }
    /// A zero text token cannot establish original batch or module provenance.
    pub fn has_sql_handle(&self) -> bool {
        nonzero_handle(&self.sql_handle)
    }
    pub fn is_valid(&self) -> bool {
        valid_handle(&self.plan_handle)
            && valid_handle(&self.sql_handle)
            && Counter::from_native_decimal(&self.plan_generation).is_some()
            && valid_local_time(&self.created_without_offset)
            && valid_statement_range(self.statement_start_bytes, self.statement_end_bytes)
    }
}

/// Where a statement stands in its text, which has two bytes for each unit. `-1` is the end of the text.
pub fn valid_statement_range(start: u32, end: i32) -> bool {
    start.is_multiple_of(2) && (end == -1 || u32::try_from(end).is_ok_and(|end| end.is_multiple_of(2) && end >= start))
}

/// A handle that names a text or a plan. The server writes zeros where it has none.
pub fn names_an_entry(handle: &str) -> bool {
    valid_handle(handle) && nonzero_handle(handle)
}

fn valid_handle(value: &str) -> bool {
    value.strip_prefix("0x").is_some_and(|hex| {
        !hex.is_empty()
            && hex.len() <= 128
            && hex.len().is_multiple_of(2)
            && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

fn nonzero_handle(value: &str) -> bool {
    value.strip_prefix("0x").is_some_and(|hex| hex.bytes().any(|byte| byte != b'0'))
}

impl<EvidenceRef> CompletedSpillReference<EvidenceRef> {
    /// Check native positions here. A sealed receipt must satisfy its own protocol owner.
    pub fn is_valid_with(&self, validate_receipt: impl FnOnce(&EvidenceRef) -> bool) -> bool {
        match self {
            Self::NativeRead { read_key, observation_key } => valid_digest(read_key) && valid_digest(observation_key),
            Self::Captured { reference } => validate_receipt(reference),
        }
    }

    pub fn captured(&self) -> Option<&EvidenceRef> {
        match self {
            Self::Captured { reference } => Some(reference),
            Self::NativeRead { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CachedStatementIdentity, names_an_entry, valid_handle, valid_statement_range};

    #[test]
    fn statement_comparison_uses_canonical_coordinates_and_never_equates_two_rejected_keys() {
        let original = CachedStatementIdentity {
            plan_handle: "0xBC".into(),
            sql_handle: "0xAD".into(),
            statement_start_bytes: 0,
            statement_end_bytes: -1,
            created_without_offset: "2026-11-14T12:00:00".into(),
            plan_generation: "8".into(),
        };
        let mut current = original.clone();
        current.plan_handle.make_ascii_lowercase();
        current.created_without_offset.push_str(".000");
        assert!(original.same_statement(&current));
        assert_eq!(original.key().unwrap(), current.key().unwrap());
        current.plan_generation = "9".into();
        assert!(!original.same_statement(&current));
        current.statement_start_bytes = 1;
        assert!(current.key().is_err());
        assert!(!current.same_statement(&current));
    }

    #[test]
    fn a_statement_begins_and_ends_on_a_whole_character_and_never_ends_before_it_begins() {
        for (start, end) in [(0, -1), (6, -1), (0, 0), (6, 6), (6, 8), (0, i32::MAX - 1)] {
            assert!(valid_statement_range(start, end), "{start} to {end}");
        }
        for (start, end) in [(1, -1), (7, 8), (0, 7), (0, i32::MAX), (8, 6), (2, 0), (0, -2), (0, i32::MIN)] {
            assert!(!valid_statement_range(start, end), "{start} to {end}");
        }
    }

    #[test]
    fn a_handle_is_whole_bytes_in_hex_and_names_an_entry_unless_it_is_only_zeros() {
        let longest = format!("0x{}", "aF".repeat(64));
        for handle in ["0x01", "0x020000009c", longest.as_str()] {
            assert!(valid_handle(handle) && names_an_entry(handle), "{handle}");
        }
        for zeros in ["0x00", "0x0000"] {
            assert!(valid_handle(zeros) && !names_an_entry(zeros), "{zeros}");
        }
        let too_long = format!("{longest}01");
        for wrong in ["", "0x", "02", "0x1", "0x012", "0x0g", "0X01", " 0x01", "0x01 0", too_long.as_str()] {
            assert!(!valid_handle(wrong) && !names_an_entry(wrong), "{wrong}");
        }
    }
}
