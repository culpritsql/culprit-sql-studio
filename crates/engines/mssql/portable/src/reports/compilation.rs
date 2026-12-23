//! SQL Server compilation records shared by interpretation and presentation.
use culprit_model::Metric;
use culprit_model::SourceState;
use culprit_model::i18n::ReportText;
use culprit_model::identity::NativeQueryIdentity;
use culprit_model::identity::ScanReference;
use culprit_model::plan::PayloadUnavailable;
use culprit_model::workload::StatementOrigin;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CompilationReport<EvidenceRef> {
    pub source_state: Option<SourceState>,
    pub source_reason: Option<ReportText>,
    pub title: ReportText,
    pub summary: String,
    pub limitations: Vec<ReportText>,
    pub entries: Vec<CompilationExplanation<EvidenceRef>>,
    /// The optional definition selection has its own archive coverage. Its runtime history interval is not an
    /// acquisition clock or a compilation population; the SDK retains the complete original capture context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub definition_read: Option<Box<QueryStoreDefinitionRead>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub comparison: Option<CompilationComparisonReport>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum CompilationComparisonIssue {
    NativeContextUnavailable,
    NativeNamespaceUnavailable,
    DifferentSource,
    InvalidObservationOrder,
    SourceUnavailable,
    PartialRead,
    UnmatchedEntries,
    CounterChanged,
    NativeClockConflict,
}

/// Exact count changes have their own native observation bracket. They carry no duration, memory total or
/// execution-population share. Original archived capture proofs are retained by the SDK's enclosing context.
#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CompilationComparisonReport {
    pub baseline: Option<ScanReference>,
    pub observed_from: Option<String>,
    pub observed_until: Option<String>,
    pub missing_before: u32,
    pub missing_after: u32,
    pub issues: Vec<CompilationComparisonIssue>,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<CompilationChange>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CompilationChange {
    /// Each side's exact native observation key; they are equal only within the separately qualified read pair.
    pub observation_key: String,
    pub baseline_observation_key: String,
    pub identity: NativeQueryIdentity,
    pub compilations: String,
    pub last_compile_at: String,
    pub explanation: String,
    pub investigation: String,
    pub verify: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CompilationExplanation<EvidenceRef> {
    pub observation_key: String,
    pub identity: NativeQueryIdentity,
    pub title: String,
    pub explanation: ReportText,
    pub metrics: Vec<Metric>,
    pub investigation: ReportText,
    pub verify: ReportText,
    /// Derived statement authority, separate from the immutable native compiler counters and their origin.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub statement: Option<Box<QueryStoreStatementExplanation<EvidenceRef>>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct QueryStoreDefinitionRead {
    pub namespace: QueryStoreDefinitionNamespace,
    /// Selected authenticated manifest rows, never the entire Query Store query population.
    pub selected_rows: u32,
    pub observed_rows: u32,
    pub read_complete: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum QueryStoreDefinitionNamespace {
    Matched,
    Unverified,
    Changed,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum QueryStoreStatementBinding {
    Captured,
    Matched,
    NotObserved,
    SourceUnverified,
    SourceChanged,
    /// The original runtime reference did not retain a complete native query incarnation.
    IdentityUnavailable,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct QueryStoreStatementExplanation<EvidenceRef> {
    pub binding: QueryStoreStatementBinding,
    pub definition: Option<EvidenceRef>,
    pub origin: StatementOrigin,
    pub monitoring_template_id: Option<String>,
    pub preview: Option<String>,
    /// Presentation truncation of a complete verified body. A warehouse prefix never supplies this authority.
    pub preview_truncated: bool,
    pub unavailable: Option<PayloadUnavailable>,
    /// Rust-rendered availability; surfaces retain the typed reason without duplicating its vocabulary.
    #[ts(as = "Option<String>")]
    pub unavailable_explanation: Option<ReportText>,
    #[ts(as = "String")]
    pub explanation: ReportText,
}
