//! Portable evidence and advice roles carried by a finding.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[ts(rename = "PortableFindingFacts")]
#[engine_owners(api = crate)]
pub struct FindingFacts {
    /// Advice intent selected with the evidence, independent of translated prose or SQL comments.
    #[serde(default, skip_serializing_if = "AdviceFacts::is_empty")]
    pub advice: AdviceFacts,
    /// The evidence's semantic role. Public finding IDs remain opaque identifiers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cause: Option<FindingCause>,
    /// Whether the linked statements establish the finding or merely provide context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub workload_dependency: Option<WorkloadDependency>,
    /// The affected table when the displayed subject is a particular index instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub table: Option<String>,
    /// Exact typed catalog objects establishing this finding, used to link supporting source rows without guessing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub catalog_refs: Vec<CatalogObjectRef>,
    pub histogram_columns: Vec<String>,
    pub index_keys: Vec<String>,
    pub lock_wait: Option<FindingLockWait>,
    pub plan_change: Option<FindingPlanChange>,
    /// Alternate wording from the same diagnosis, used only while composing findings.
    #[serde(skip)]
    #[ts(skip)]
    pub plan_timeline: Option<PlanTimelineWording>,
    pub recommended_plan: Option<FindingPlanRecommendation>,
    /// Recorded performance variation selects an investigation; it does not establish parameter sensitivity.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub runtime_variation: Option<FindingRuntimeVariation>,
    pub bloat: Option<FindingBloat>,
    pub log_write: Option<FindingLogWrite>,
    pub large_rows: Option<FindingLargeRows>,
    /// The files a storage finding is about, including each constituent of a merged log.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub storage_files: Vec<crate::resources::FileReference>,
    /// The cleanup holder's native identity, independent of the database display subject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cleanup_holder: Option<String>,
    /// The native cleanup horizon selected by the diagnosis; data and catalog holds are independent.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cleanup_horizon: Option<crate::resources::CleanupHorizon>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cleanup_retention_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cleanup_visibility_complete: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cleanup_tied_holders: Option<u32>,
    /// Its first verify step says there is nothing to check for now, and why: refine keeps a check's own such step,
    /// and the brief adds no step of its own to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub nothing_to_check: Option<NothingToCheck>,
    // The exact migration statement and its source location. Prose never identifies executable edits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub statement: Option<StatementEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub uncosted_plan_explained: Option<bool>,
    /// Whether and how this finding's `impact.db_time_share` explains query elapsed time for `heavy-query` coverage.
    /// Defaults to `None` so external plugins and observational findings never accidentally suppress `heavy-query`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub explains_elapsed_time: Option<ElapsedTimeExplanation>,
    /// Typed refinement role of this finding, eliminating check-ID string switches in `refine/`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub refine_role: Option<FindingRole>,
    /// Typed action class of `fix.sql`, eliminating ad-hoc SQL string tokenization where the producer knows its action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub fix_kind: Option<FixActionKind>,
    /// Which index advisor group this finding belongs to, even when it offers no executable SQL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub index_advice: Option<IndexAdviceRole>,
    /// Dashboard tile signal slot this finding headlines, eliminating check-ID string switches in `views/dashboard/`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub signal_slot: Option<DashboardSignalSlot>,
    /// Whether this finding concerns where a query's plan spends its work (so brief/export views may fall back to the
    /// plan's working step when no explicit `plan_node` is pinned).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub focuses_plan_view: bool,
    /// Recorded catalog messages for finding fields whose arguments carry classified values (such as engine error text).
    #[serde(default, skip_serializing_if = "FindingMessages::is_empty")]
    pub messages: FindingMessages,
}

/// Recorded catalog messages for finding prose and metric texts so redaction masks arguments by their declared kind.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct FindingMessages {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub title: Option<crate::i18n::Message>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub summary: Option<crate::i18n::Message>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub fix_summary: Option<crate::i18n::Message>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verify: Vec<crate::i18n::Message>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub metric_texts: std::collections::BTreeMap<u32, crate::i18n::MessageValue>,
}

impl FindingMessages {
    pub fn is_empty(&self) -> bool {
        self.title.is_none()
            && self.summary.is_none()
            && self.fix_summary.is_none()
            && self.verify.is_empty()
            && self.metric_texts.is_empty()
    }

    /// Every recorded message must correspond to a real finding field so an orphaned payload cannot survive redaction.
    pub fn validate_counterparts(
        &self,
        has_fix: bool,
        verify_len: usize,
        metrics: &[crate::Metric],
    ) -> std::result::Result<(), FindingMessageError> {
        if !has_fix && self.fix_summary.is_some() {
            return Err(FindingMessageError::OrphanedFixSummary);
        }
        if self.verify.len() > verify_len {
            return Err(FindingMessageError::VerifyOutOfBounds { recorded: self.verify.len(), actual: verify_len });
        }
        for &index in self.metric_texts.keys() {
            let Some(metric) = usize::try_from(index).ok().and_then(|i| metrics.get(i)) else {
                return Err(FindingMessageError::OrphanedMetricText { index, metrics: metrics.len() });
            };
            if metric.text.is_none() {
                return Err(FindingMessageError::OrphanedMetricText { index, metrics: metrics.len() });
            }
        }
        Ok(())
    }
}

/// Typed wire invariant failure when a finding carries a recorded message without a matching finding field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingMessageError {
    /// `facts.messages.fix_summary` is present when `finding.fix` is `None`.
    OrphanedFixSummary,
    /// `facts.messages.verify` has more entries than `finding.verify`.
    VerifyOutOfBounds { recorded: usize, actual: usize },
    /// `facts.messages.metric_texts` references an index without a corresponding text metric.
    OrphanedMetricText { index: u32, metrics: usize },
}

impl std::fmt::Display for FindingMessageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OrphanedFixSummary => f.write_str("recorded fix_summary has no matching fix"),
            Self::VerifyOutOfBounds { recorded, actual } => {
                write!(f, "recorded verify message count ({recorded}) exceeds verify list length ({actual})")
            }
            Self::OrphanedMetricText { index, metrics } => {
                write!(f, "recorded metric_texts entry at index {index} has no matching text metric (len {metrics})")
            }
        }
    }
}

impl std::error::Error for FindingMessageError {}

impl From<FindingMessageError> for crate::Error {
    fn from(_: FindingMessageError) -> Self {
        crate::invalid_source()
    }
}

/// Expose portable recorded finding messages from a finding's `Facts` payload for wire-read validation.
pub trait RecordedFindingMessages {
    fn finding_messages(&self) -> Option<&FindingMessages>;
}

impl RecordedFindingMessages for FindingFacts {
    fn finding_messages(&self) -> Option<&FindingMessages> {
        Some(&self.messages)
    }
}

#[derive(Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct PlanTimelineWording {
    pub query: String,
    pub change: FindingPlanChange,
    pub single_query: String,
    pub named_query: String,
}

/// Dashboard signal tile slot headlined by a finding.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DashboardSignalSlot {
    Deadlocks,
    SlowStorage,
    HeldCleanup,
    ConnectionChurn,
    ReplicaLag,
    LoggedErrors,
    FailingQuery,
    OperationalHealth,
    #[serde(rename = "click-house-health")]
    ColumnarHealth,
}

/// How a finding's `impact.db_time_share` explains query elapsed time for `heavy-query` coverage.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum ElapsedTimeExplanation {
    /// Direct root cause: covers a `heavy-query` finding of any severity when it accounts for >= 50% of its share.
    Direct,
    /// Plan warning or insight: covers `heavy-query` only when its own severity is >= `heavy-query`'s severity.
    AtOwnSeverity,
}

/// Typed refinement role of a finding inside the cross-finding `refine` pipeline.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum FindingRole {
    HeavyQuery,
    ChattyQuery,
    UnstableQuery,
    ParameterSensitive,
    LockTime,
    FilteredScan,
    MissingIndex,
    UnindexedForeignKey,
    PlanRegression,
    Regression,
    MissingHistogram,
    StaleStats,
    TuningAdvice,
    PlanInsights,
    CompilePressure,
    HeldCleanup,
    ReplicaLag,
    TableBloat,
    LogVolume,
    TierLimit,
    ScanHeavy,
    HeapTable,
    OverIndexed,
    LockEscalations,
}

/// Typed action class of a finding's `fix.sql`.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum FixActionKind {
    CreateIndex,
    DropIndex,
    AlterIndex,
    RefreshStatistics,
    ChangeSetting,
    PinPlan,
    EndSession,
    Upkeep,
    RewriteQuery,
    Diagnostic,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum IndexAdviceRole {
    Add,
    Cleanup,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum CatalogObjectRef {
    Table { schema: String, table: String },
    Index { schema: String, table: String, index: String },
    Column { schema: String, table: String, column: String },
    ForeignKey { schema: String, table: String, name: String },
    Constraint { schema: String, table: String, name: String },
    Statistics { schema: String, table: String, name: String },
    Sequence { name: String },
}

/// Observed runtime shape, independent of translated explanations, suspected causes or proposed plan changes.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum FindingRuntimeVariation {
    PlanAverages { faster_plan: String, slower_plan: String },
    RuntimeTail,
}

/// Evidence used to relate findings, independent of a check's public naming convention.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum FindingCause {
    PredicateRewrite,
    Sort,
    Spill,
    IndexRequest,
    AutomaticIndex,
    ForcedPlanScan,
    TableStatistics,
    DeadRows,
    LargeRows,
    HotUpdates,
    PlanCache,
    StatisticsCapture,
    TableRewrite,
    VolatileDefault,
    RequiredColumn,
    ConstraintValidation,
    ForeignKeyIndex,
    PlanningOverhead,
    JitCompilation,
    ResultVolume,
    RowLockContention,
    IndexPageLatchContention,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum WorkloadDependency {
    CurrentStatements,
    Independent,
}

/// An exact SQL source range: zero-based UTF-16 start and exclusive end, plus its one-based line number.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct StatementEvidence {
    pub sql: String,
    pub start: usize,
    pub end: usize,
    pub line: usize,
}

/// Why a finding's verify step says there is nothing to check for now ([`FindingFacts::nothing_to_check`]).
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum NothingToCheck {
    /// The tables it is about are gone.
    Gone,
    /// Its statements stopped, or the optimizer stopped asking: nothing until they come back.
    UntilItReturns,
    /// The table is too small for the change to matter yet.
    WhileSmall,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct FindingLockWait {
    /// Accumulated native lock waiting, not an exclusive part of statement elapsed time.
    pub ms: f64,
    /// SQL shape and the current setting make row versioning worth investigating; lock resources are unproven.
    pub versioning_candidate: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct FindingPlanChange {
    pub from: String,
    pub to: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct FindingPlanRecommendation {
    pub plan: String,
    pub cpu_saved_share: Option<f64>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct FindingBloat {
    pub bytes: f64,
    pub share: f64,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct FindingLogWrite {
    pub bytes: f64,
    pub per_row: Option<f64>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct FindingLargeRows {
    pub rows: f64,
    pub size: f64,
    pub large: f64,
}

/// Where the application change belongs and what evidence must precede it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct AdviceFacts {
    pub disposition: AdviceDisposition,
    pub application: ApplicationAdvice,
    /// The workload change that must precede an increase in allocated capacity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub batch_writes_before_capacity_change: Option<bool>,
    pub diagnostic_cleanup: bool,
    pub upkeep_on_connection_close: bool,
    pub statement_quote: Option<StatementQuote>,
    pub running_totals_explained: bool,
    pub disappears_after_rescan: bool,
}

impl AdviceFacts {
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum AdviceDisposition {
    #[default]
    Change,
    NoChange,
    GatherRuntimeEvidence,
    OptionalUpkeep,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum ApplicationAdvice {
    #[default]
    Unspecified,
    Alternative,
    Preferred,
    SessionSettings,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum StatementQuote {
    Summary,
    Caveat,
}

impl FindingFacts {
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}
