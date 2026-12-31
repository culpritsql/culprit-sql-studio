//! Portable evidence and advice roles carried by a finding.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::LocalizedText;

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
    /// The graph group selected by the check, independent of public ID spelling and display names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub deadlock_group: Option<crate::plan::deadlock::DeadlockGroup>,
    /// The incidents that tell one by one of what the finding says came back, the newest first. Only the newest ones have
    /// room.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<crate::Digest>>", optional)]
    pub incidents: Vec<crate::Digest>,
    pub lock_wait: Option<FindingLockWait>,
    /// The whole statement that the finding is about, as its source recorded it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub recorded_statement: Option<Box<FindingStatement>>,
    /// The hour that the finding is about, if only samples say how long the statement was active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub sampled_hour: Option<Box<crate::workload::sampled::SampledHour>>,
    /// Set only when the finding is an early warning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub outlook: Option<crate::outlook::Outlook>,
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
    /// What the numbers say about the one query of the finding. `None` if they say something else than how much it did, such
    /// as the shape of its plan. Used only while the finding gets its case.
    #[serde(skip)]
    #[ts(skip)]
    pub query_part: Option<QueryPart>,
    /// The share of all recorded run time that this query had, if the finding is about its run time. It has the same use.
    #[serde(skip)]
    #[ts(skip)]
    pub query_share: Option<Box<crate::workload::share::RecordedShare>>,
    /// The statements that needed the most of the storage, if the finding is about it. The first one needed the most. They
    /// had a part in it, and nothing says that one of them is the reason. It has the same use.
    #[serde(skip)]
    #[ts(skip)]
    pub used_storage: Vec<StatementStorage>,
    /// Private source identity used only to issue the original allocation receipt during synthesis.
    #[serde(skip)]
    #[ts(skip)]
    pub storage_point: Option<crate::resources::StoragePointRef>,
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
    /// An inactive finding's last run is only Culprit's first scan of a source that keeps no last run: its statements
    /// may have stopped long before it, so no reader says that they last ran then. Set by the pipeline.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub last_seen_by_first_scan: bool,
    /// Recorded catalog messages for finding fields whose arguments carry classified values (such as engine error text).
    #[serde(default, skip_serializing_if = "FindingMessages::is_empty")]
    pub messages: FindingMessages,
    /// Earlier fast-plan measurements retained to verify recovery after the plan leaves the selected window.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub plan_baseline: Option<crate::reports::digest::PlanBaseline>,
    /// Typed diagnostic rule identifier when a check emits sub-rules (such as `sql-lint:<rule>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub rule_id: Option<String>,
    /// The row of the engine's own read that the check judged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub original_row: Option<Box<OriginalRow>>,
}

/// The one row of an engine's own read that a finding is about. What the row has beyond the finding, such as the whole
/// text of its statement, is only there, so a reader looks the row up by this.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct OriginalRow {
    pub engine: crate::EngineId,
    pub source: crate::SourceId,
    /// The read that has the row.
    pub capture: crate::CaptureIdentity,
    /// The columns that tell the row from the others of its read, as the server gave them.
    pub named_by: std::collections::BTreeMap<String, crate::NativeValue>,
    /// How the engine's own section of the report names the read and the row.
    pub snapshot_key: String,
    pub observation_key: String,
}

impl OriginalRow {
    /// What names the row stays, so that a shared copy of the finding opens the row in the shared copy of the scan. The
    /// text of the statement is only in that row.
    pub fn hide_secrets(&mut self) {
        let Self { engine: _, source: _, capture, named_by: _, snapshot_key: _, observation_key: _ } = self;
        capture.hide_secrets();
    }
}

/// The recipe behind each text of a finding: the catalog message and its typed arguments. Sharing hides private
/// arguments and keeps the fixed words, and it withholds a text that has no recipe.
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
    #[serde(
        default,
        skip_serializing_if = "std::collections::BTreeMap::is_empty",
        serialize_with = "encode_metric_texts",
        deserialize_with = "decode_metric_texts"
    )]
    #[ts(as = "Option<std::collections::BTreeMap<String, crate::i18n::MessageValue>>", optional)]
    pub metric_texts: std::collections::BTreeMap<u32, crate::i18n::MessageValue>,
    /// Recipes of the caveats, labels, costs and notes, which refinement moves between findings. Each is found by the
    /// text it renders.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<crate::i18n::Message>>", optional)]
    pub other: Vec<crate::i18n::Message>,
}

fn format_canonical_u32(mut value: u32, buf: &mut [u8; 10]) -> &str {
    if value == 0 {
        buf[9] = b'0';
        return std::str::from_utf8(&buf[9..]).expect("ASCII digit");
    }
    let mut i = buf.len();
    while value > 0 {
        i -= 1;
        buf[i] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    std::str::from_utf8(&buf[i..]).expect("ASCII digits")
}

fn parse_canonical_metric_index(raw: &str) -> Option<u32> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 10 {
        return None;
    }
    if bytes.len() > 1 && bytes[0] == b'0' {
        return None;
    }
    if !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    raw.parse::<u32>().ok()
}

fn encode_metric_texts<S: serde::Serializer>(
    entries: &std::collections::BTreeMap<u32, crate::i18n::MessageValue>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::{Error as _, SerializeMap as _};
    if entries.len() > crate::runtime_measurement::MAX_STATEMENT_METRICS {
        return Err(S::Error::custom("too many finding metric texts"));
    }
    let mut map = serializer.serialize_map(Some(entries.len()))?;
    for (&index, value) in entries {
        let mut buf = [0u8; 10];
        let key = format_canonical_u32(index, &mut buf);
        map.serialize_entry(key, value)?;
    }
    map.end()
}

fn decode_metric_texts<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<std::collections::BTreeMap<u32, crate::i18n::MessageValue>, D::Error> {
    struct MetricKeySeed {
        remaining: usize,
    }
    struct CanonicalMetricKey;

    impl serde::de::Visitor<'_> for CanonicalMetricKey {
        type Value = u32;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a canonical decimal metric index string")
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
            parse_canonical_metric_index(value).ok_or_else(|| E::custom("invalid finding metric index"))
        }
    }

    impl<'de> serde::de::DeserializeSeed<'de> for MetricKeySeed {
        type Value = u32;

        fn deserialize<K: serde::Deserializer<'de>>(self, deserializer: K) -> Result<Self::Value, K::Error> {
            if self.remaining == 0 {
                return Err(serde::de::Error::custom("too many finding metric texts"));
            }
            deserializer.deserialize_str(CanonicalMetricKey)
        }
    }

    struct MetricTexts;
    impl<'de> serde::de::Visitor<'de> for MetricTexts {
        type Value = std::collections::BTreeMap<u32, crate::i18n::MessageValue>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a bounded map of unique decimal metric indices")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut source: A) -> Result<Self::Value, A::Error> {
            let mut entries = std::collections::BTreeMap::new();
            while let Some(idx) = source.next_key_seed(MetricKeySeed {
                remaining: crate::runtime_measurement::MAX_STATEMENT_METRICS.saturating_sub(entries.len()),
            })? {
                match entries.entry(idx) {
                    std::collections::btree_map::Entry::Vacant(slot) => {
                        slot.insert(source.next_value()?);
                    }
                    std::collections::btree_map::Entry::Occupied(_) => {
                        return Err(serde::de::Error::custom("duplicate finding metric index"));
                    }
                }
            }
            Ok(entries)
        }
    }
    input.deserialize_map(MetricTexts)
}

impl FindingMessages {
    pub fn is_empty(&self) -> bool {
        self.title.is_none()
            && self.summary.is_none()
            && self.fix_summary.is_none()
            && self.verify.is_empty()
            && self.metric_texts.is_empty()
            && self.other.is_empty()
    }

    /// Keep the recipe of a caveat, label, cost or note.
    pub fn keep(&mut self, recipe: impl IntoIterator<Item = crate::i18n::Message>) {
        for recipe in recipe {
            if !self.other.contains(&recipe) {
                self.other.push(recipe);
            }
        }
    }

    /// Word a caveat, label, cost or note, and keep its recipe.
    pub fn say(&mut self, message: crate::i18n::Message) -> String {
        let text = message.render();
        self.keep([message]);
        text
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

    fn finding_rule_id(&self) -> Option<&str> {
        None
    }

    /// Why the finding is an early warning, if it's one.
    fn finding_outlook(&self) -> Option<&crate::outlook::Outlook>;
}

impl<Facts: RecordedFindingMessages> super::Finding<Facts> {
    /// The title with its recipe, for a view that repeats it.
    pub fn recorded_title(&self) -> LocalizedText {
        let title = self.facts.finding_messages().and_then(|messages| messages.title.as_ref());
        recorded_text(&self.title, title)
    }

    /// The label of the impact with its recipe, for a view that repeats it.
    pub fn recorded_impact(&self) -> LocalizedText {
        recorded_text(
            &self.impact.label,
            self.facts.finding_messages().into_iter().flat_map(|messages| &messages.other),
        )
    }
}

/// The text with the one of `recipes` that says exactly the same.
fn recorded_text<'a>(text: &str, recipes: impl IntoIterator<Item = &'a crate::i18n::Message>) -> LocalizedText {
    let recipe = recipes.into_iter().find(|recipe| recipe.matches_rendering(text));
    recipe.map_or_else(
        || LocalizedText::engine(text),
        |recipe| LocalizedText::from_render(text.to_owned(), recipe.clone()),
    )
}

impl RecordedFindingMessages for FindingFacts {
    fn finding_messages(&self) -> Option<&FindingMessages> {
        Some(&self.messages)
    }

    fn finding_rule_id(&self) -> Option<&str> {
        self.rule_id.as_deref()
    }

    fn finding_outlook(&self) -> Option<&crate::outlook::Outlook> {
        self.outlook.as_ref()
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
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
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

impl FindingRole {
    /// Whether the finding compares a query with how it ran before, or with other runs of it.
    pub fn compares_runs(self) -> bool {
        match self {
            Self::Regression | Self::PlanRegression | Self::UnstableQuery => true,
            Self::HeavyQuery
            | Self::ChattyQuery
            | Self::ParameterSensitive
            | Self::LockTime
            | Self::FilteredScan
            | Self::MissingIndex
            | Self::UnindexedForeignKey
            | Self::MissingHistogram
            | Self::StaleStats
            | Self::TuningAdvice
            | Self::PlanInsights
            | Self::CompilePressure
            | Self::HeldCleanup
            | Self::ReplicaLag
            | Self::TableBloat
            | Self::LogVolume
            | Self::TierLimit
            | Self::ScanHeavy
            | Self::HeapTable
            | Self::OverIndexed
            | Self::LockEscalations => false,
        }
    }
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

impl CatalogObjectRef {
    /// The schema and name of the table the object belongs to.
    pub fn table(&self) -> Option<(&str, &str)> {
        match self {
            Self::Table { schema, table }
            | Self::Index { schema, table, .. }
            | Self::Column { schema, table, .. }
            | Self::ForeignKey { schema, table, .. }
            | Self::Constraint { schema, table, .. }
            | Self::Statistics { schema, table, .. } => Some((schema, table)),
            Self::Sequence { .. } => None,
        }
    }
}

impl From<&crate::catalog::TableStat> for CatalogObjectRef {
    fn from(table: &crate::catalog::TableStat) -> Self {
        Self::Table { schema: table.schema.clone(), table: table.name.clone() }
    }
}

impl From<&crate::catalog::IndexStat> for CatalogObjectRef {
    fn from(index: &crate::catalog::IndexStat) -> Self {
        Self::Index { schema: index.schema.clone(), table: index.table.clone(), index: index.name.clone() }
    }
}

impl From<&crate::catalog::ColumnInfo> for CatalogObjectRef {
    fn from(column: &crate::catalog::ColumnInfo) -> Self {
        Self::Column { schema: column.schema.clone(), table: column.table.clone(), column: column.name.clone() }
    }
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

/// What the numbers of a finding say about its one query.
#[derive(Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum QueryPart {
    /// Its source measured that it did the work that the finding is about.
    DidTheWork { basis: crate::workload::family::FamilyBasis },
    /// It failed, or it waited for something that others had. Nothing says that the query is the reason.
    HadTheTrouble,
    /// The server's log shows that it asked for exactly this, and that nothing has taken it back.
    AskedForIt,
}

/// What a statement needed of the storage. `query` is the ID that the report has for it.
#[derive(Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct StatementStorage {
    pub query: String,
    pub used: crate::workload::share::StorageUse,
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
    SynchronousStatisticsRefresh,
    FullBackupAge,
    IntegrityCheckAge,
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

impl StatementEvidence {
    /// Resolve the 1-based line number in `sql` when its UTF-16 slice `[start..end]` still matches `self.sql`.
    pub fn locate_line(&self, sql: &str) -> Option<usize> {
        if self.end < self.start {
            return None;
        }
        let units: Vec<u16> = sql.encode_utf16().skip(self.start).take(self.end - self.start).collect();
        (units.len() == self.end - self.start && String::from_utf16_lossy(&units) == self.sql).then_some(self.line)
    }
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
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct FindingStatement {
    /// All queries that are this statement, with their plans and what each of them did.
    pub statement: crate::workload::family::StatementFamily,
    /// Every kind of work of which it did most, the largest share first.
    pub shares: Vec<crate::workload::share::RecordedShare>,
    /// The same over the hours of the last day that were read as a whole. Also a kind of work of which it did most only in
    /// all of them together, if it had a large part of it in this hour too. The largest share is the first.
    pub over_day: Vec<crate::workload::share::RecordedShare>,
    /// `None` also when nobody compared the hours.
    pub call_pattern: Option<crate::workload::share::CallPattern>,
    /// So many plans of the listed queries aren't in their lists, because a saved finding has no room for them.
    pub omitted_plans: u32,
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
    pub fn deadlock_group(&self) -> Option<&crate::plan::deadlock::DeadlockGroup> {
        self.deadlock_group.as_ref().filter(|_| self.signal_slot == Some(DashboardSignalSlot::Deadlocks))
    }

    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{Message, MessageValue};
    use std::collections::BTreeMap;

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    struct FlattenedFindingFacts {
        #[serde(flatten)]
        base: FindingFacts,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        extra: Option<String>,
    }

    #[test]
    fn finding_messages_metric_texts_round_trip_inside_flattened_parent() {
        let mut metric_texts = BTreeMap::new();
        metric_texts.insert(0, MessageValue::Text("orders".into()));
        metric_texts.insert(3, MessageValue::EngineError("1205 lock wait timeout".into()));
        let messages = FindingMessages {
            title: Some(Message::Text { text: "An update of orders fails".into() }),
            summary: Some(Message::Text { text: "summary".into() }),
            metric_texts,
            ..Default::default()
        };
        let base = FindingFacts { messages, ..Default::default() };
        let wrapped = FlattenedFindingFacts { base, extra: Some("tag".into()) };

        let json = serde_json::to_string(&wrapped).expect("serialize flattened FindingFacts");
        let decoded: FlattenedFindingFacts =
            serde_json::from_str(&json).expect("deserialize flattened FindingFacts with metric_texts");
        assert_eq!(decoded, wrapped);

        let direct_json = serde_json::to_string(&wrapped.base.messages).expect("serialize FindingMessages");
        let direct_decoded: FindingMessages =
            serde_json::from_str(&direct_json).expect("deserialize FindingMessages directly");
        assert_eq!(direct_decoded, wrapped.base.messages);
    }

    #[test]
    fn finding_messages_metric_texts_refuses_invalid_out_of_range_duplicate_and_oversized_keys() {
        assert!(
            serde_json::from_str::<FlattenedFindingFacts>(r#"{"histogram_columns":[],"index_keys":[],"messages":{}}"#)
                .is_ok(),
            "baseline flattened FindingFacts with empty messages must deserialize"
        );
        for bad_json in [
            r#"{"metric_texts":{"abc":{"kind":"text","value":"x"}}}"#,
            r#"{"metric_texts":{"01":{"kind":"text","value":"x"}}}"#,
            r#"{"metric_texts":{"-1":{"kind":"text","value":"x"}}}"#,
            r#"{"metric_texts":{"4294967296":{"kind":"text","value":"x"}}}"#,
            r#"{"metric_texts":{"1":{"kind":"text","value":"a"},"1":{"kind":"text","value":"b"}}}"#,
        ] {
            assert!(
                serde_json::from_str::<FindingMessages>(bad_json).is_err(),
                "direct FindingMessages must refuse {bad_json}"
            );
            let flattened_json = format!(r#"{{"histogram_columns":[],"index_keys":[],"messages":{bad_json}}}"#);
            assert!(
                serde_json::from_str::<FlattenedFindingFacts>(&flattened_json).is_err(),
                "flattened FindingFacts must refuse {bad_json}"
            );
        }

        let limit = crate::runtime_measurement::MAX_STATEMENT_METRICS;
        let entries: Vec<String> = (0..=limit).map(|i| format!(r#""{i}":{{"kind":"text","value":"v{i}"}}"#)).collect();
        let oversized = format!(r#"{{"metric_texts":{{{}}}}}"#, entries.join(","));
        assert!(
            serde_json::from_str::<FindingMessages>(&oversized).is_err(),
            "direct FindingMessages must refuse more than {limit} metric_texts entries"
        );
        let oversized_flattened = format!(r#"{{"histogram_columns":[],"index_keys":[],"messages":{oversized}}}"#);
        assert!(
            serde_json::from_str::<FlattenedFindingFacts>(&oversized_flattened).is_err(),
            "flattened FindingFacts must refuse more than {limit} metric_texts entries"
        );
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum CapturedKey {
        Str(String),
        U32(u32),
        Other,
    }

    #[derive(Debug)]
    struct TestSerdeError(String);
    impl std::fmt::Display for TestSerdeError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }
    impl std::error::Error for TestSerdeError {}
    impl serde::ser::Error for TestSerdeError {
        fn custom<T: std::fmt::Display>(msg: T) -> Self {
            Self(msg.to_string())
        }
    }
    impl serde::de::Error for TestSerdeError {
        fn custom<T: std::fmt::Display>(msg: T) -> Self {
            Self(msg.to_string())
        }
    }

    /// Minimal non-JSON key-preserving serializer for `FindingMessages` (`metric_texts` only):
    /// distinguishes `serialize_str` from `serialize_u32` so non-JSON format asymmetry is caught.
    fn capture_metric_texts_non_json(
        messages: &FindingMessages,
    ) -> std::result::Result<Vec<(CapturedKey, serde_json::Value)>, TestSerdeError> {
        struct StructSer;
        struct StructState {
            captured: Vec<(CapturedKey, serde_json::Value)>,
        }
        struct MapValueSer;
        struct MapState {
            entries: Vec<(CapturedKey, serde_json::Value)>,
            pending_key: Option<CapturedKey>,
        }
        struct KeySer;

        impl serde::Serializer for KeySer {
            type Ok = CapturedKey;
            type Error = TestSerdeError;
            type SerializeSeq = serde::ser::Impossible<CapturedKey, TestSerdeError>;
            type SerializeTuple = serde::ser::Impossible<CapturedKey, TestSerdeError>;
            type SerializeTupleStruct = serde::ser::Impossible<CapturedKey, TestSerdeError>;
            type SerializeTupleVariant = serde::ser::Impossible<CapturedKey, TestSerdeError>;
            type SerializeMap = serde::ser::Impossible<CapturedKey, TestSerdeError>;
            type SerializeStruct = serde::ser::Impossible<CapturedKey, TestSerdeError>;
            type SerializeStructVariant = serde::ser::Impossible<CapturedKey, TestSerdeError>;

            fn serialize_bool(self, _: bool) -> std::result::Result<CapturedKey, TestSerdeError> {
                Ok(CapturedKey::Other)
            }
            fn serialize_i8(self, _: i8) -> std::result::Result<CapturedKey, TestSerdeError> {
                Ok(CapturedKey::Other)
            }
            fn serialize_i16(self, _: i16) -> std::result::Result<CapturedKey, TestSerdeError> {
                Ok(CapturedKey::Other)
            }
            fn serialize_i32(self, _: i32) -> std::result::Result<CapturedKey, TestSerdeError> {
                Ok(CapturedKey::Other)
            }
            fn serialize_i64(self, _: i64) -> std::result::Result<CapturedKey, TestSerdeError> {
                Ok(CapturedKey::Other)
            }
            fn serialize_u8(self, v: u8) -> std::result::Result<CapturedKey, TestSerdeError> {
                Ok(CapturedKey::U32(u32::from(v)))
            }
            fn serialize_u16(self, v: u16) -> std::result::Result<CapturedKey, TestSerdeError> {
                Ok(CapturedKey::U32(u32::from(v)))
            }
            fn serialize_u32(self, v: u32) -> std::result::Result<CapturedKey, TestSerdeError> {
                Ok(CapturedKey::U32(v))
            }
            fn serialize_u64(self, _: u64) -> std::result::Result<CapturedKey, TestSerdeError> {
                Ok(CapturedKey::Other)
            }
            fn serialize_f32(self, _: f32) -> std::result::Result<CapturedKey, TestSerdeError> {
                Ok(CapturedKey::Other)
            }
            fn serialize_f64(self, _: f64) -> std::result::Result<CapturedKey, TestSerdeError> {
                Ok(CapturedKey::Other)
            }
            fn serialize_char(self, v: char) -> std::result::Result<CapturedKey, TestSerdeError> {
                Ok(CapturedKey::Str(v.to_string()))
            }
            fn serialize_str(self, v: &str) -> std::result::Result<CapturedKey, TestSerdeError> {
                Ok(CapturedKey::Str(v.to_owned()))
            }
            fn serialize_bytes(self, _: &[u8]) -> std::result::Result<CapturedKey, TestSerdeError> {
                Ok(CapturedKey::Other)
            }
            fn serialize_none(self) -> std::result::Result<CapturedKey, TestSerdeError> {
                Ok(CapturedKey::Other)
            }
            fn serialize_some<T: ?Sized + Serialize>(self, _: &T) -> std::result::Result<CapturedKey, TestSerdeError> {
                Ok(CapturedKey::Other)
            }
            fn serialize_unit(self) -> std::result::Result<CapturedKey, TestSerdeError> {
                Ok(CapturedKey::Other)
            }
            fn serialize_unit_struct(self, _: &'static str) -> std::result::Result<CapturedKey, TestSerdeError> {
                Ok(CapturedKey::Other)
            }
            fn serialize_unit_variant(
                self,
                _: &'static str,
                _: u32,
                _: &'static str,
            ) -> std::result::Result<CapturedKey, TestSerdeError> {
                Ok(CapturedKey::Other)
            }
            fn serialize_newtype_struct<T: ?Sized + Serialize>(
                self,
                _: &'static str,
                v: &T,
            ) -> std::result::Result<CapturedKey, TestSerdeError> {
                v.serialize(self)
            }
            fn serialize_newtype_variant<T: ?Sized + Serialize>(
                self,
                _: &'static str,
                _: u32,
                _: &'static str,
                _: &T,
            ) -> std::result::Result<CapturedKey, TestSerdeError> {
                Ok(CapturedKey::Other)
            }
            fn serialize_seq(self, _: Option<usize>) -> std::result::Result<Self::SerializeSeq, TestSerdeError> {
                Err(TestSerdeError("unexpected seq key".into()))
            }
            fn serialize_tuple(self, _: usize) -> std::result::Result<Self::SerializeTuple, TestSerdeError> {
                Err(TestSerdeError("unexpected tuple key".into()))
            }
            fn serialize_tuple_struct(
                self,
                _: &'static str,
                _: usize,
            ) -> std::result::Result<Self::SerializeTupleStruct, TestSerdeError> {
                Err(TestSerdeError("unexpected tuple struct key".into()))
            }
            fn serialize_tuple_variant(
                self,
                _: &'static str,
                _: u32,
                _: &'static str,
                _: usize,
            ) -> std::result::Result<Self::SerializeTupleVariant, TestSerdeError> {
                Err(TestSerdeError("unexpected tuple variant key".into()))
            }
            fn serialize_map(self, _: Option<usize>) -> std::result::Result<Self::SerializeMap, TestSerdeError> {
                Err(TestSerdeError("unexpected map key".into()))
            }
            fn serialize_struct(
                self,
                _: &'static str,
                _: usize,
            ) -> std::result::Result<Self::SerializeStruct, TestSerdeError> {
                Err(TestSerdeError("unexpected struct key".into()))
            }
            fn serialize_struct_variant(
                self,
                _: &'static str,
                _: u32,
                _: &'static str,
                _: usize,
            ) -> std::result::Result<Self::SerializeStructVariant, TestSerdeError> {
                Err(TestSerdeError("unexpected struct variant key".into()))
            }
        }

        impl serde::ser::SerializeMap for MapState {
            type Ok = Vec<(CapturedKey, serde_json::Value)>;
            type Error = TestSerdeError;
            fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> std::result::Result<(), TestSerdeError> {
                self.pending_key = Some(key.serialize(KeySer)?);
                Ok(())
            }
            fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> std::result::Result<(), TestSerdeError> {
                let key = self.pending_key.take().ok_or_else(|| TestSerdeError("missing key".into()))?;
                let val = serde_json::to_value(value).map_err(|e| TestSerdeError(e.to_string()))?;
                self.entries.push((key, val));
                Ok(())
            }
            fn end(self) -> std::result::Result<Self::Ok, TestSerdeError> {
                Ok(self.entries)
            }
        }

        impl serde::Serializer for MapValueSer {
            type Ok = Vec<(CapturedKey, serde_json::Value)>;
            type Error = TestSerdeError;
            type SerializeSeq = serde::ser::Impossible<Self::Ok, TestSerdeError>;
            type SerializeTuple = serde::ser::Impossible<Self::Ok, TestSerdeError>;
            type SerializeTupleStruct = serde::ser::Impossible<Self::Ok, TestSerdeError>;
            type SerializeTupleVariant = serde::ser::Impossible<Self::Ok, TestSerdeError>;
            type SerializeMap = MapState;
            type SerializeStruct = serde::ser::Impossible<Self::Ok, TestSerdeError>;
            type SerializeStructVariant = serde::ser::Impossible<Self::Ok, TestSerdeError>;

            fn serialize_map(self, _: Option<usize>) -> std::result::Result<MapState, TestSerdeError> {
                Ok(MapState { entries: Vec::new(), pending_key: None })
            }
            fn serialize_bool(self, _: bool) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_i8(self, _: i8) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_i16(self, _: i16) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_i32(self, _: i32) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_i64(self, _: i64) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_u8(self, _: u8) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_u16(self, _: u16) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_u32(self, _: u32) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_u64(self, _: u64) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_f32(self, _: f32) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_f64(self, _: f64) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_char(self, _: char) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_str(self, _: &str) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_bytes(self, _: &[u8]) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_none(self) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_some<T: ?Sized + Serialize>(self, _: &T) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_unit(self) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_unit_struct(self, _: &'static str) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_unit_variant(
                self,
                _: &'static str,
                _: u32,
                _: &'static str,
            ) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_newtype_struct<T: ?Sized + Serialize>(
                self,
                _: &'static str,
                _: &T,
            ) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_newtype_variant<T: ?Sized + Serialize>(
                self,
                _: &'static str,
                _: u32,
                _: &'static str,
                _: &T,
            ) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_seq(self, _: Option<usize>) -> std::result::Result<Self::SerializeSeq, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_tuple(self, _: usize) -> std::result::Result<Self::SerializeTuple, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_tuple_struct(
                self,
                _: &'static str,
                _: usize,
            ) -> std::result::Result<Self::SerializeTupleStruct, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_tuple_variant(
                self,
                _: &'static str,
                _: u32,
                _: &'static str,
                _: usize,
            ) -> std::result::Result<Self::SerializeTupleVariant, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_struct(
                self,
                _: &'static str,
                _: usize,
            ) -> std::result::Result<Self::SerializeStruct, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
            fn serialize_struct_variant(
                self,
                _: &'static str,
                _: u32,
                _: &'static str,
                _: usize,
            ) -> std::result::Result<Self::SerializeStructVariant, TestSerdeError> {
                Err(TestSerdeError("expected map".into()))
            }
        }

        impl serde::ser::SerializeStruct for StructState {
            type Ok = Vec<(CapturedKey, serde_json::Value)>;
            type Error = TestSerdeError;
            fn serialize_field<T: ?Sized + Serialize>(
                &mut self,
                key: &'static str,
                value: &T,
            ) -> std::result::Result<(), TestSerdeError> {
                if key == "metric_texts" {
                    self.captured = value.serialize(MapValueSer)?;
                }
                Ok(())
            }
            fn end(self) -> std::result::Result<Self::Ok, TestSerdeError> {
                Ok(self.captured)
            }
        }

        impl serde::Serializer for StructSer {
            type Ok = Vec<(CapturedKey, serde_json::Value)>;
            type Error = TestSerdeError;
            type SerializeSeq = serde::ser::Impossible<Self::Ok, TestSerdeError>;
            type SerializeTuple = serde::ser::Impossible<Self::Ok, TestSerdeError>;
            type SerializeTupleStruct = serde::ser::Impossible<Self::Ok, TestSerdeError>;
            type SerializeTupleVariant = serde::ser::Impossible<Self::Ok, TestSerdeError>;
            type SerializeMap = serde::ser::Impossible<Self::Ok, TestSerdeError>;
            type SerializeStruct = StructState;
            type SerializeStructVariant = serde::ser::Impossible<Self::Ok, TestSerdeError>;

            fn serialize_struct(self, _: &'static str, _: usize) -> std::result::Result<StructState, TestSerdeError> {
                Ok(StructState { captured: Vec::new() })
            }
            fn serialize_bool(self, _: bool) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_i8(self, _: i8) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_i16(self, _: i16) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_i32(self, _: i32) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_i64(self, _: i64) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_u8(self, _: u8) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_u16(self, _: u16) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_u32(self, _: u32) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_u64(self, _: u64) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_f32(self, _: f32) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_f64(self, _: f64) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_char(self, _: char) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_str(self, _: &str) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_bytes(self, _: &[u8]) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_none(self) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_some<T: ?Sized + Serialize>(self, _: &T) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_unit(self) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_unit_struct(self, _: &'static str) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_unit_variant(
                self,
                _: &'static str,
                _: u32,
                _: &'static str,
            ) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_newtype_struct<T: ?Sized + Serialize>(
                self,
                _: &'static str,
                _: &T,
            ) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_newtype_variant<T: ?Sized + Serialize>(
                self,
                _: &'static str,
                _: u32,
                _: &'static str,
                _: &T,
            ) -> std::result::Result<Self::Ok, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_seq(self, _: Option<usize>) -> std::result::Result<Self::SerializeSeq, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_tuple(self, _: usize) -> std::result::Result<Self::SerializeTuple, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_tuple_struct(
                self,
                _: &'static str,
                _: usize,
            ) -> std::result::Result<Self::SerializeTupleStruct, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_tuple_variant(
                self,
                _: &'static str,
                _: u32,
                _: &'static str,
                _: usize,
            ) -> std::result::Result<Self::SerializeTupleVariant, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_map(self, _: Option<usize>) -> std::result::Result<Self::SerializeMap, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
            fn serialize_struct_variant(
                self,
                _: &'static str,
                _: u32,
                _: &'static str,
                _: usize,
            ) -> std::result::Result<Self::SerializeStructVariant, TestSerdeError> {
                Err(TestSerdeError("expected struct".into()))
            }
        }

        messages.serialize(StructSer)
    }

    struct KeyTrackingStats {
        keys_read: std::cell::Cell<usize>,
        requested_owned_string: std::cell::Cell<bool>,
    }

    fn decode_metric_texts_non_json(
        entries: &[(CapturedKey, serde_json::Value)],
        stats: &KeyTrackingStats,
    ) -> std::result::Result<BTreeMap<u32, MessageValue>, TestSerdeError> {
        struct KeyDe<'a> {
            key: &'a CapturedKey,
            stats: &'a KeyTrackingStats,
        }
        impl<'de> serde::Deserializer<'de> for KeyDe<'de> {
            type Error = TestSerdeError;
            fn deserialize_any<V: serde::de::Visitor<'de>>(
                self,
                visitor: V,
            ) -> std::result::Result<V::Value, TestSerdeError> {
                self.stats.keys_read.set(self.stats.keys_read.get() + 1);
                match self.key {
                    CapturedKey::Str(s) => visitor.visit_borrowed_str(s),
                    CapturedKey::U32(n) => visitor.visit_u32(*n),
                    CapturedKey::Other => Err(TestSerdeError("other key".into())),
                }
            }
            fn deserialize_str<V: serde::de::Visitor<'de>>(
                self,
                visitor: V,
            ) -> std::result::Result<V::Value, TestSerdeError> {
                self.deserialize_any(visitor)
            }
            fn deserialize_string<V: serde::de::Visitor<'de>>(
                self,
                visitor: V,
            ) -> std::result::Result<V::Value, TestSerdeError> {
                self.stats.requested_owned_string.set(true);
                self.deserialize_any(visitor)
            }
            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char bytes byte_buf option unit
                unit_struct newtype_struct seq tuple tuple_struct map struct enum identifier ignored_any
            }
        }
        struct MapDe<'a> {
            entries: &'a [(CapturedKey, serde_json::Value)],
            pos: usize,
            stats: &'a KeyTrackingStats,
        }
        impl<'de> serde::de::MapAccess<'de> for MapDe<'de> {
            type Error = TestSerdeError;
            fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(
                &mut self,
                seed: K,
            ) -> std::result::Result<Option<K::Value>, TestSerdeError> {
                let Some((key, _)) = self.entries.get(self.pos) else {
                    return Ok(None);
                };
                seed.deserialize(KeyDe { key, stats: self.stats }).map(Some)
            }
            fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(
                &mut self,
                seed: V,
            ) -> std::result::Result<V::Value, TestSerdeError> {
                let (_, val) = &self.entries[self.pos];
                self.pos += 1;
                seed.deserialize(val).map_err(|e| TestSerdeError(e.to_string()))
            }
        }
        struct RootDe<'a> {
            entries: &'a [(CapturedKey, serde_json::Value)],
            stats: &'a KeyTrackingStats,
        }
        impl<'de> serde::Deserializer<'de> for RootDe<'de> {
            type Error = TestSerdeError;
            fn deserialize_any<V: serde::de::Visitor<'de>>(
                self,
                visitor: V,
            ) -> std::result::Result<V::Value, TestSerdeError> {
                visitor.visit_map(MapDe { entries: self.entries, pos: 0, stats: self.stats })
            }
            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes byte_buf option unit
                unit_struct newtype_struct seq tuple tuple_struct map struct enum identifier ignored_any
            }
        }
        decode_metric_texts(RootDe { entries, stats })
    }

    #[test]
    fn finding_messages_metric_texts_rejects_plus_whitespace_empty_oversized_and_bounds_key_reads() {
        let oversized_key = format!("1{}", "0".repeat(1024));
        let oversized_json = format!(r#"{{"metric_texts":{{"{oversized_key}":{{"kind":"text","value":"x"}}}}}}"#);
        for bad_json in [
            r#"{"metric_texts":{"+1":{"kind":"text","value":"x"}}}"#,
            r#"{"metric_texts":{" 1":{"kind":"text","value":"x"}}}"#,
            r#"{"metric_texts":{"1 ":{"kind":"text","value":"x"}}}"#,
            r#"{"metric_texts":{"":{"kind":"text","value":"x"}}}"#,
            oversized_json.as_str(),
        ] {
            assert!(
                serde_json::from_str::<FindingMessages>(bad_json).is_err(),
                "direct FindingMessages must refuse {bad_json}"
            );
            let flattened_json = format!(r#"{{"histogram_columns":[],"index_keys":[],"messages":{bad_json}}}"#);
            assert!(
                serde_json::from_str::<FlattenedFindingFacts>(&flattened_json).is_err(),
                "flattened FindingFacts must refuse {bad_json}"
            );
        }

        // R43a-H4: keys must be decoded via borrowed `&str` (`deserialize_str`), never owned `String`,
        // and entry #65 must fail before reading key #65.
        let limit = crate::runtime_measurement::MAX_STATEMENT_METRICS;
        let valid_entries: Vec<(CapturedKey, serde_json::Value)> = (0..limit)
            .map(|i| (CapturedKey::Str(i.to_string()), serde_json::json!({"kind": "text", "value": format!("v{i}")})))
            .collect();
        let stats = KeyTrackingStats { keys_read: 0.into(), requested_owned_string: false.into() };
        let decoded = decode_metric_texts_non_json(&valid_entries, &stats)
            .expect("exact limit entries must decode via borrowed str");
        assert_eq!(decoded.len(), limit);
        assert!(!stats.requested_owned_string.get(), "decode_metric_texts must not request owned String keys");
        assert_eq!(stats.keys_read.get(), limit);

        let mut too_many = valid_entries;
        too_many.push((
            CapturedKey::Str(format!("1{}", "0".repeat(1024))),
            serde_json::json!({"kind": "text", "value": "overflow"}),
        ));
        let stats_over = KeyTrackingStats { keys_read: 0.into(), requested_owned_string: false.into() };
        assert!(
            decode_metric_texts_non_json(&too_many, &stats_over).is_err(),
            "more than MAX_STATEMENT_METRICS entries must fail"
        );
        assert_eq!(stats_over.keys_read.get(), limit, "entry #65 must fail before reading key #65");
        assert!(!stats_over.requested_owned_string.get());
    }

    #[test]
    fn finding_messages_metric_texts_serialization_and_deserialization_agree_across_generated_maps_and_formats() {
        let limit = crate::runtime_measurement::MAX_STATEMENT_METRICS;
        let sample_value = |seed: u32| -> MessageValue {
            match seed % 8 {
                0 => MessageValue::Text(format!("table_{seed}")),
                1 => MessageValue::EngineError(format!("err_{seed}")),
                2 => MessageValue::Number(f64::from(seed) + 0.5),
                3 => MessageValue::Count(f64::from(seed)),
                4 => MessageValue::Duration(f64::from(seed) * 1.25),
                5 => MessageValue::Bytes(f64::from(seed) * 1024.0),
                6 => MessageValue::Digits(format!("{seed}000000000")),
                _ => MessageValue::DateSpan { from: "2026-01-01".into(), to: "2026-01-02".into() },
            }
        };

        // Property sweep over deterministic representable maps (0..=MAX_STATEMENT_METRICS entries,
        // including boundary u32 indices 0, 9, 10, 99, u32::MAX - 1, u32::MAX).
        let boundary_keys: [u32; 8] = [0, 1, 9, 10, 99, 1000, u32::MAX - 1, u32::MAX];
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u32 = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            ((state.wrapping_mul(0x2545_F491_4F6C_DD1D)) >> 32) as u32
        };

        for (case_idx, size) in
            [0usize, 1, 2, 3, 7, 8, 15, 31, 32, 63, limit, 1, 5, 16, 48, limit].into_iter().enumerate()
        {
            let mut metric_texts = BTreeMap::new();
            if case_idx == 0 {
                // empty
            } else if size == boundary_keys.len() {
                for &k in &boundary_keys {
                    metric_texts.insert(k, sample_value(k));
                }
            } else {
                let mut i = 0u32;
                while metric_texts.len() < size {
                    let key = if i < 2 && case_idx % 2 == 1 {
                        boundary_keys[(case_idx + i as usize) % boundary_keys.len()]
                    } else {
                        next_u32()
                    };
                    metric_texts.entry(key).or_insert_with(|| sample_value(i.wrapping_add(case_idx as u32)));
                    i = i.wrapping_add(1);
                }
            }

            let msgs = FindingMessages { metric_texts, ..Default::default() };

            // 1. Direct JSON round-trip.
            let json = serde_json::to_string(&msgs).expect("valid map must serialize to JSON");
            let decoded: FindingMessages = serde_json::from_str(&json).expect("valid JSON must deserialize");
            assert_eq!(decoded, msgs, "direct JSON mismatch on case {case_idx} (len={size})");

            // 2. Flattened JSON round-trip.
            let base = FindingFacts { messages: msgs.clone(), ..Default::default() };
            let wrapped = FlattenedFindingFacts { base, extra: Some(format!("c{case_idx}")) };
            let flat_json = serde_json::to_string(&wrapped).expect("valid flattened map must serialize");
            let flat_decoded: FlattenedFindingFacts =
                serde_json::from_str(&flat_json).expect("valid flattened JSON must deserialize");
            assert_eq!(flat_decoded, wrapped, "flattened JSON mismatch on case {case_idx} (len={size})");

            // 3. Non-JSON key-preserving format round-trip (catches integer-key serialization asymmetry).
            let captured = capture_metric_texts_non_json(&msgs).expect("valid map must serialize to non-JSON format");
            assert_eq!(captured.len(), size);
            for (k, _) in &captured {
                assert!(
                    matches!(k, CapturedKey::Str(_)),
                    "non-JSON serializer must emit canonical string keys, got {k:?}"
                );
            }
            let stats = KeyTrackingStats { keys_read: 0.into(), requested_owned_string: false.into() };
            let non_json_decoded =
                decode_metric_texts_non_json(&captured, &stats).expect("non-JSON serialized map must deserialize");
            assert_eq!(non_json_decoded, msgs.metric_texts, "non-JSON round-trip mismatch on case {case_idx}");
            assert!(!stats.requested_owned_string.get());
        }

        // Oversized representable Rust maps (> MAX_STATEMENT_METRICS) must fail serialization too,
        // matching deserialization's cap across JSON and non-JSON formats.
        for over_size in [limit + 1, limit + 16] {
            let metric_texts: BTreeMap<u32, MessageValue> =
                (0..over_size as u32).map(|i| (i, MessageValue::Text(format!("v{i}")))).collect();
            let msgs = FindingMessages { metric_texts, ..Default::default() };
            assert!(
                serde_json::to_string(&msgs).is_err(),
                "serializing FindingMessages with {over_size} entries must fail"
            );
            let base = FindingFacts { messages: msgs.clone(), ..Default::default() };
            let wrapped = FlattenedFindingFacts { base, extra: None };
            assert!(
                serde_json::to_string(&wrapped).is_err(),
                "serializing flattened FindingFacts with {over_size} entries must fail"
            );
            assert!(
                capture_metric_texts_non_json(&msgs).is_err(),
                "non-JSON serialization with {over_size} entries must fail"
            );
        }
    }

    #[test]
    fn statement_evidence_locates_only_the_original_utf16_slice() {
        let header = "-- 😀\nSELECT 1;\n";
        let stmt = "CREATE INDEX idx_orders ON orders (created_at);";
        let sql = format!("{header}{stmt}\n");
        let start = header.encode_utf16().count();
        let evidence = StatementEvidence { sql: stmt.into(), start, end: start + stmt.encode_utf16().count(), line: 3 };
        assert_eq!(evidence.locate_line(&sql), Some(3));
        assert_eq!(evidence.locate_line(&format!("-- shift\n{sql}")), None);
    }

    #[test]
    fn finding_rule_id_falls_back_to_check() {
        let check = crate::CheckId::parse("sql-lint").unwrap();
        let id = crate::FindingId::new(&check, "blocking-index:orders").unwrap();
        let mut finding = crate::finding::Finding {
            id,
            check,
            category: crate::finding::Category::Indexes,
            severity: crate::Severity::Medium,
            actionability: Default::default(),
            confidence: crate::finding::Confidence::High,
            title: "title".into(),
            summary: "summary".into(),
            subject: crate::finding::Subject { kind: crate::finding::SubjectKind::Table, name: "orders".into() },
            impact: Default::default(),
            metrics: Vec::new(),
            queries: Vec::new(),
            fix: None,
            verify: Vec::new(),
            verification_basis: Default::default(),
            caveats: Vec::new(),
            last_seen: None,
            inactive: false,
            facts: FindingFacts::default(),
        };
        assert_eq!(finding.rule_id(), "sql-lint");
        finding.facts.rule_id = Some("sql-lint:blocking-index".into());
        assert_eq!(finding.rule_id(), "sql-lint:blocking-index");
    }
}
