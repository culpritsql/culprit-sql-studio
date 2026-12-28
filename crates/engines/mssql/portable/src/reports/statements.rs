//! SQL Server statements records shared by interpretation and presentation.
use crate::Handle;
use culprit_model::ResetMarker;
use culprit_model::SourceOutcome;
use culprit_model::StateSourceCoverage;
use culprit_model::i18n::Message;
use culprit_model::plan::PayloadUnavailable;
use culprit_model::workload::StatementOrigin;
use culprit_model::{
    Counter, Metric, NativeValue, OriginalDigest, Result,
    error::{ExpectedValue, FoundValue, RefusedAnswer},
    error_detail::CollectionStop,
    time::{canonical_local_time, valid_local_time},
    valid_digest,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct StatementGrantReport {
    pub sources: Vec<SourceOutcome>,
    pub reads: Vec<StatementGrantRead>,
    pub title: Message,
    pub summary: Message,
    pub limitations: Vec<Message>,
    pub entries: Vec<StatementGrantExplanation>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct StatementGrantRead {
    /// Identifies the original read without pooling overlapping Largest/Hashes selections.
    pub snapshot_key: String,
    pub source_scope_id: String,
    pub coverage: Vec<StateSourceCoverage>,
    /// Whether every selected original row was decoded. Native source coverage remains independent.
    pub read_complete: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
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
    pub plan_handle: Handle,
    pub sql_handle: Handle,
    /// Native UTF-16 byte offsets, not Rust/JavaScript character offsets.
    pub statement_start_bytes: u32,
    pub statement_end_bytes: i32,
    pub created_without_offset: String,
    pub plan_generation: String,
    /// How many statements before it in the same read look the same to a reader who doesn't get their handles. A server can
    /// compile two batches of the same shape within one tick of its clock. [`Twins`] counts them.
    #[serde(default, skip_serializing_if = "is_the_first")]
    #[ts(as = "Option<u32>", optional)]
    pub twin: u32,
}

fn is_the_first(twin: &u32) -> bool {
    *twin == 0
}

/// Names the row of a statement in one read. Another read can give the same name to another statement. So two names have
/// no `==`, and [`CachedStatementIdentity::same_statement`] compares two reads.
#[derive(Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct RowName(String);

impl RowName {
    /// For the key field of a record, and for nothing that compares two reads.
    pub fn into_text(self) -> String {
        self.0
    }

    /// Whether the record with this key is the one of this row.
    pub fn is_key(&self, key: &str) -> bool {
        self.0 == key
    }

    /// Refuses a read that has two rows of one name, because one of them would be taken for the other.
    pub fn each_once<'a>(names: impl IntoIterator<Item = &'a Self>) -> Result<()> {
        let mut seen = BTreeSet::new();
        if names.into_iter().all(|name| seen.insert(&name.0)) {
            return Ok(());
        }
        let answer = RefusedAnswer::column(NAMED_BY, ExpectedValue::Id, FoundValue::OtherValue);
        Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error().with_refused_answer(answer)))
    }
}

/// Where a server says which plan a statement is in.
const NAMED_BY: &str = "sys.dm_exec_query_stats.plan_handle";

/// Numbers the statements of one read, so that each of them has a name of its own.
#[derive(Default)]
pub struct Twins(BTreeMap<String, u32>);

impl Twins {
    pub fn number(&mut self, statement: &mut CachedStatementIdentity) -> Result<()> {
        statement.twin = 0;
        let before = self.0.entry(statement.row_name()?.0).or_default();
        statement.twin = *before;
        *before += 1;
        Ok(())
    }
}

/// Shows that two rows are the same statement of the same plan. It covers the handles. A saved row has a name, which is a
/// text: this is no text, so nobody can take the one for the other.
#[derive(Serialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StatementProof(OriginalDigest);

impl CachedStatementIdentity {
    /// Its fields for a reference to its row. A reader without the originals gets the same names in place of the handles
    /// as in the row.
    pub fn columns(&self) -> BTreeMap<String, NativeValue> {
        let Self {
            plan_handle,
            sql_handle,
            statement_start_bytes,
            statement_end_bytes,
            created_without_offset,
            plan_generation,
            twin,
        } = self;
        let columns: [(&str, NativeValue); 6] = [
            ("plan_handle", plan_handle.clone().into()),
            ("sql_handle", sql_handle.clone().into()),
            ("statement_start_bytes", statement_start_bytes.to_string().into()),
            ("statement_end_bytes", statement_end_bytes.to_string().into()),
            ("created_without_offset", created_without_offset.as_str().into()),
            ("plan_generation", plan_generation.as_str().into()),
        ];
        let twin = (!is_the_first(twin)).then(|| ("twin", twin.to_string().into()));
        columns.into_iter().chain(twin).map(|(name, value)| (name.to_owned(), value)).collect()
    }

    /// Only two admitted native statement coordinates can identify the same statement.
    pub fn same_statement(&self, other: &Self) -> bool {
        matches!((self.proof(), other.proof()), (Ok(left), Ok(right)) if left == right)
    }

    /// Names its row in one read, and is made of what every reader sees.
    pub fn row_name(&self) -> Result<RowName> {
        culprit_model::Digest::id(&self.canonical()?)
            .map(|name| RowName(name.into()))
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }

    /// The name of its row in a read that has it first. The read that this identity comes from can have another before it
    /// that looks the same.
    pub fn row_name_as_the_first(&self) -> Result<RowName> {
        Self { twin: 0, ..self.clone() }.row_name()
    }

    /// Two statements have the same one only if they are the same statement of the same plan.
    pub fn proof(&self) -> Result<StatementProof> {
        culprit_model::Digest::json(&Self { twin: 0, ..self.canonical()? })
            .map(|digest| StatementProof(digest.into()))
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }

    fn canonical(&self) -> Result<Self> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let mut canonical = self.clone();
        canonical.plan_handle = self.plan_handle.canonical();
        canonical.sql_handle = self.sql_handle.canonical();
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
        self.plan_handle.names_an_entry()
    }
    /// A zero text token cannot establish original batch or module provenance.
    pub fn has_sql_handle(&self) -> bool {
        self.sql_handle.names_an_entry()
    }
    pub fn is_valid(&self) -> bool {
        self.plan_handle.is_literal()
            && self.sql_handle.is_literal()
            && Counter::from_native_decimal(&self.plan_generation).is_some()
            && valid_local_time(&self.created_without_offset)
            && valid_statement_range(self.statement_start_bytes, self.statement_end_bytes)
    }
}

/// Where a statement stands in its text, which has two bytes for each unit. `-1` is the end of the text.
pub fn valid_statement_range(start: u32, end: i32) -> bool {
    start.is_multiple_of(2) && (end == -1 || u32::try_from(end).is_ok_and(|end| end.is_multiple_of(2) && end >= start))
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
    use super::{BTreeMap, CachedStatementIdentity, NAMED_BY, RowName, Serialize, Twins, valid_statement_range};
    use culprit_model::{advice_sql::for_any_reader, error::RefusedAnswer};
    use serde_json::Value;

    /// Every value as a text, whatever it is in JSON.
    fn written(row: &impl Serialize) -> BTreeMap<String, String> {
        let Value::Object(columns) = serde_json::to_value(row).unwrap() else { panic!("a row has columns") };
        let as_text = |value: Value| {
            let value = value.get("original").cloned().unwrap_or(value);
            value.as_str().map_or_else(|| value.to_string(), str::to_owned)
        };
        columns.into_iter().map(|(name, value)| (name, as_text(value))).collect()
    }

    #[test]
    fn statement_comparison_uses_canonical_coordinates_and_never_equates_two_rejected_keys() {
        let original = CachedStatementIdentity {
            twin: 0,
            plan_handle: "0xBC".into(),
            sql_handle: "0xAD".into(),
            statement_start_bytes: 0,
            statement_end_bytes: -1,
            created_without_offset: "2026-11-14T12:00:00".into(),
            plan_generation: "8".into(),
        };
        let mut current = original.clone();
        current.plan_handle = "0xbc".into();
        current.created_without_offset.push_str(".000");
        assert!(original.same_statement(&current));
        assert_eq!(original.proof().unwrap(), current.proof().unwrap());
        current.plan_generation = "9".into();
        assert!(!original.same_statement(&current));
        current.statement_start_bytes = 1;
        assert!(current.proof().is_err());
        assert!(!current.same_statement(&current));
    }

    /// The two plans differ in their handle only, which a name leaves out.
    #[test]
    fn a_read_has_each_name_once_and_says_where_two_rows_have_the_same_one() {
        let first = CachedStatementIdentity {
            twin: 0,
            plan_handle: "0x0600bc".into(),
            sql_handle: "0x0200ad".into(),
            statement_start_bytes: 6,
            statement_end_bytes: -1,
            created_without_offset: "2026-11-14T12:00:00.003".into(),
            plan_generation: "8".into(),
        };
        let mut read = [first.clone(), CachedStatementIdentity { plan_handle: "0x0600bd".into(), ..first }];
        let names = |read: &[CachedStatementIdentity]| {
            read.iter().map(|statement| statement.row_name().unwrap()).collect::<Vec<_>>()
        };
        let error = RowName::each_once(&names(&read)).unwrap_err();
        assert!(matches!(error.refused_answer(), Some(RefusedAnswer::Column { column, .. }) if column == NAMED_BY));
        let words = format!("{error:?}");
        assert!(!words.contains("0600b") && !words.contains(&names(&read)[0].clone().into_text()), "{words}");

        let mut twins = Twins::default();
        read.iter_mut().for_each(|statement| twins.number(statement).unwrap());
        RowName::each_once(&names(&read)).unwrap();
        let shared = for_any_reader(|| serde_json::to_value(&read).unwrap());
        assert!(shared[0].get("twin").is_none());
        assert_eq!(shared[1]["twin"], 1);
        let reopened: [CachedStatementIdentity; 2] = serde_json::from_value(shared).unwrap();
        RowName::each_once(&names(&reopened)).unwrap();
        let second = names(&read).pop().unwrap().into_text();
        assert!(!read[1].row_name_as_the_first().unwrap().is_key(&second));
        assert!(read[1].row_name_as_the_first().unwrap().is_key(&names(&read)[0].clone().into_text()));
    }

    /// A reader compares each field of a row with the column of the same name.
    #[test]
    fn the_columns_of_a_row_are_its_fields_as_every_reader_gets_them() {
        let of_a_batch = CachedStatementIdentity {
            twin: 0,
            plan_handle: "0x0600bc".into(),
            sql_handle: "0x0200ad".into(),
            statement_start_bytes: 6,
            statement_end_bytes: -1,
            created_without_offset: "2026-11-14T12:00:00.003".into(),
            plan_generation: "8".into(),
        };
        let of_a_module = CachedStatementIdentity { sql_handle: "0x0300ad".into(), ..of_a_batch.clone() };
        let the_third = CachedStatementIdentity { twin: 2, ..of_a_batch.clone() };
        for statement in [of_a_batch, of_a_module, the_third] {
            assert_eq!(written(&statement), written(&statement.columns()));
            let (fields, columns) = for_any_reader(|| (written(&statement), written(&statement.columns())));
            assert_eq!(fields, columns);
            assert!(columns.values().all(|value| !value.contains("0600bc") && !value.contains("0200ad")));
        }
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
}
