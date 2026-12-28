//! Findings, check declarations and the portable parts of a report.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{Capability, CheckId, EngineId, FindingId, Fix, Metric, MetricKey, Severity, catalog::TableDdl, t};

mod brief;
mod facts;
pub use brief::{BriefRules, FixStatementClass};
pub use facts::*;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum Category {
    Indexes,
    Queries,
    Maintenance,
    Configuration,
    Posture,
}

impl Category {
    pub fn label(self) -> String {
        match self {
            Category::Indexes => t!("core.finding.category.indexes"),
            Category::Queries => t!("core.finding.category.queries"),
            Category::Maintenance => t!("core.finding.category.maintenance"),
            Category::Configuration => t!("core.finding.category.configuration"),
            Category::Posture => t!("core.finding.category.posture"),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

/// What a person can do with a finding, independently of its severity. Historical and informational evidence stays
/// available, but contributes neither an opportunity nor an alert.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum Actionability {
    NeedsAttention,
    #[default]
    OptionalImprovement,
    Information,
    History,
}

impl Actionability {
    pub fn is_actionable(self) -> bool {
        matches!(self, Self::NeedsAttention | Self::OptionalImprovement)
    }

    /// What it asks of a person, in the current language.
    pub fn label(self) -> String {
        match self {
            Self::NeedsAttention => t!("core.finding.actionability.needs_attention"),
            Self::OptionalImprovement => t!("core.finding.actionability.optional_improvement"),
            Self::Information => t!("core.finding.actionability.information"),
            Self::History => t!("core.finding.actionability.history"),
        }
    }
}

/// What a later scan can establish. A cumulative observation cannot disappear as proof of a fix: resetting or
/// losing its counters can remove it too. Embedding checks can opt into the same verification contract.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum VerificationBasis {
    #[default]
    Rescan,
    CounterChange,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum SubjectKind {
    Query,
    Table,
    Index,
    Database,
    Setting,
    /// A server, pool, cluster or node, with every database there.
    Server,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct Subject {
    pub kind: SubjectKind,
    pub name: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct Impact {
    /// 0–100, the ranking key across all findings.
    pub score: f64,
    /// Share of total database time spent in the affected queries, 0–1.
    pub db_time_share: Option<f64>,
    /// Database time per day spent in the affected queries.
    pub time_ms_per_day: Option<f64>,
    /// Short human label for the impact column, e.g. "31% of database time" or "6.1 GB unused".
    pub label: String,
    // Stable identity for a label that refinement can update. Empty for a custom label.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label_key: String,
}

impl Impact {
    pub fn set_label(&mut self, label: impl Into<String>) {
        self.label = label.into();
        self.label_key.clear();
    }

    pub fn set_keyed_label(&mut self, key: &str, label: impl Into<String>) {
        self.set_label(label);
        self.label_key = key.into();
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct QueryRef {
    pub id: String,
    pub plan_node: Option<u32>,
    pub note: Option<String>,
}

fn empty_facts<Facts: Default + PartialEq>(facts: &Facts) -> bool {
    facts == &Facts::default()
}

#[derive(Serialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(bound(serialize = "Facts: Serialize + Default + PartialEq"))]
#[ts(rename = "PortableFinding")]
#[engine_owners(api = crate)]
pub struct Finding<Facts = FindingFacts> {
    pub id: FindingId,
    pub check: CheckId,
    pub category: Category,
    pub severity: Severity,
    pub actionability: Actionability,
    pub confidence: Confidence,
    pub title: String,
    pub summary: String,
    pub subject: Subject,
    pub impact: Impact,
    pub metrics: Vec<Metric>,
    pub queries: Vec<QueryRef>,
    pub fix: Option<Fix>,
    pub verify: Vec<String>,
    pub verification_basis: VerificationBasis,
    pub caveats: Vec<String>,
    /// When the affected queries last ran, for query findings.
    pub last_seen: Option<crate::UtcInstant>,
    /// The affected queries stopped running well before the end of the window: a deploy may have fixed or replaced them.
    pub inactive: bool,
    #[serde(default, skip_serializing_if = "empty_facts")]
    pub facts: Facts,
}

#[derive(Deserialize)]
#[serde(bound(deserialize = "Facts: Deserialize<'de> + Default"))]
struct FindingWire<Facts> {
    id: FindingId,
    check: CheckId,
    category: Category,
    severity: Severity,
    actionability: Actionability,
    confidence: Confidence,
    title: String,
    summary: String,
    subject: Subject,
    impact: Impact,
    metrics: Vec<Metric>,
    queries: Vec<QueryRef>,
    fix: Option<Fix>,
    verify: Vec<String>,
    verification_basis: VerificationBasis,
    caveats: Vec<String>,
    last_seen: Option<crate::UtcInstant>,
    inactive: bool,
    #[serde(default)]
    facts: Facts,
}

impl<'de, Facts> Deserialize<'de> for Finding<Facts>
where
    Facts: Deserialize<'de> + Default + RecordedFindingMessages,
{
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = FindingWire::<Facts>::deserialize(deserializer)?;
        let finding = Self {
            id: wire.id,
            check: wire.check,
            category: wire.category,
            severity: wire.severity,
            actionability: wire.actionability,
            confidence: wire.confidence,
            title: wire.title,
            summary: wire.summary,
            subject: wire.subject,
            impact: wire.impact,
            metrics: wire.metrics,
            queries: wire.queries,
            fix: wire.fix,
            verify: wire.verify,
            verification_basis: wire.verification_basis,
            caveats: wire.caveats,
            last_seen: wire.last_seen,
            inactive: wire.inactive,
            facts: wire.facts,
        };
        finding.validate_messages().map_err(serde::de::Error::custom)?;
        Ok(finding)
    }
}

impl<Facts> Finding<Facts> {
    /// Verify that every recorded message in `facts.messages` has a counterpart field on this finding.
    pub fn validate_messages(&self) -> std::result::Result<(), FindingMessageError>
    where
        Facts: RecordedFindingMessages,
    {
        if let Some(messages) = self.facts.finding_messages() {
            messages.validate_counterparts(self.fix.is_some(), self.verify.len(), &self.metrics)?;
        }
        Ok(())
    }
    /// Keep a worded finding intact when the host attaches its own facts.
    pub fn map_facts<Output>(self, map: impl FnOnce(Facts) -> Output) -> Finding<Output> {
        Finding {
            id: self.id,
            check: self.check,
            category: self.category,
            severity: self.severity,
            actionability: self.actionability,
            confidence: self.confidence,
            title: self.title,
            summary: self.summary,
            subject: self.subject,
            impact: self.impact,
            metrics: self.metrics,
            queries: self.queries,
            fix: self.fix,
            verify: self.verify,
            verification_basis: self.verification_basis,
            caveats: self.caveats,
            last_seen: self.last_seen,
            inactive: self.inactive,
            facts: map(self.facts),
        }
    }

    /// JSON has no other numbers, so any other one can't be saved.
    pub fn has_finite_numbers(&self) -> bool {
        let Impact { score, db_time_share, time_ms_per_day, .. } = &self.impact;
        score.is_finite()
            && db_time_share.is_none_or(f64::is_finite)
            && time_ms_per_day.is_none_or(f64::is_finite)
            && self.metrics.iter().all(|metric| metric.value.is_finite())
    }

    pub fn is_actionable(&self) -> bool {
        !self.inactive && self.actionability.is_actionable()
    }

    /// Each check measures another kind of work, so only the numbers of the same one can be compared.
    pub fn is_measured_like<Other>(&self, other: &Finding<Other>) -> bool {
        self.check == other.check
    }

    /// A check's explicit decision that its evidence supplies context and no justified change.
    pub fn informational(&mut self) {
        self.actionability = Actionability::Information;
    }

    /// Select by a validated metric key, keeping the shared Metric wire declaration.
    pub fn metric(&self, key: &MetricKey) -> Option<&Metric> {
        self.metrics.iter().find(|metric| metric.is(key.as_str()))
    }

    /// Typed diagnostic rule identifier (`facts.rule_id` when populated, falling back to `self.check`).
    pub fn rule_id(&self) -> &str
    where
        Facts: RecordedFindingMessages,
    {
        self.facts.finding_rule_id().unwrap_or_else(|| self.check.as_str())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CheckInfo {
    pub id: CheckId,
    pub title: String,
    pub category: Category,
    #[engine_owners(ignore = "check applicability is restricted by CheckEngines, not an evidence owner")]
    pub engines: Vec<EngineId>,
    pub requires: Vec<Capability>,
    pub description: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct LockedCheck {
    pub check: CheckInfo,
    pub missing: Vec<Capability>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct Summary {
    pub opportunities: u32,
    pub by_category: Vec<CategoryCount>,
    pub by_severity: Vec<SeverityCount>,
    /// Share of database time touched by the three highest-ranked query findings.
    pub top_share: Option<f64>,
    pub headline: String,
    /// Why the scan has no statement statistics ("Query Store is OFF on this database."), `None` when it has them: one
    /// sentence every surface shows instead of deciding for itself which capability explains it.
    pub no_workload: Option<String>,
    /// One assessment per query in workload order. Absent only when there is no workload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub workload_assessment: Option<crate::workload::assessment::WorkloadAssessment>,
    /// What the schema view says under an index, from the evidence the index checks use: whether no reads makes it
    /// unused (a week of counters, not too new, not needed for a key, uniqueness or a foreign key), and what covers it.
    /// The app renders these instead of judging the counters itself.
    pub index_notes: Vec<IndexNote>,
    /// The period the index usage counters cover, as the notes say it ("in the 12 days since the server last
    /// restarted"); empty when the scan has no index usage.
    pub index_counting: String,
    /// Whether an index can serve each foreign key, as the unindexed-foreign-key check decides it.
    pub foreign_key_indexes: Vec<ForeignKeyIndex>,
    /// What the recorded file timings say, as the dashboard's storage tile says it. `None` when the scan has no files.
    pub storage: Option<StorageReading>,
    /// The queries that matter which started using another plan inside the window, biggest share first: what the
    /// dashboard's database-time tile lists and the workload chart flags.
    pub new_plans: Vec<NewPlan>,
    /// Rebuilt or captured table DDL scripts, owned by the Rust dialect so the UI maintains no parallel SQL builder.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub table_ddls: Vec<TableDdl>,
    /// Captured query-plan accesses to catalog indexes, heaviest queries first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub index_usage: Vec<PlanIndexUse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub no_workload_capability: Option<Capability>,
    #[serde(default)]
    pub takeaway: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub headline_message: Option<crate::i18n::Message>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub takeaway_message: Option<crate::i18n::Message>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub no_workload_message: Option<crate::i18n::Message>,
}

impl Summary {
    pub fn render_recorded_messages(&mut self) {
        if let Some(message) = &self.no_workload_message {
            self.no_workload = Some(message.render());
        }
        if let Some(message) = &self.headline_message {
            self.headline = message.render();
        }
        if let Some(message) = &self.takeaway_message {
            self.takeaway = Some(message.render());
        }
        for ddl in &mut self.table_ddls {
            ddl.render_recorded_messages();
        }
    }
}

/// One captured query plan's use of an unambiguous index, with the original catalog spelling.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct PlanIndexUse {
    pub schema: String,
    pub table: String,
    pub index: String,
    pub query_id: String,
    pub ops: Vec<String>,
}

/// One line under an index in the schema view ([`Summary::index_notes`]).
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct IndexNote {
    pub schema: String,
    pub table: String,
    pub index: String,
    /// How much it matters: high for an index the checks call unused, medium for one that is disabled or covered by
    /// another, low for an explanation (it backs a foreign key, enforces uniqueness, may be new).
    pub tone: Severity,
    pub text: String,
    /// The finding that says the same, to open from the note.
    pub finding: Option<FindingId>,
}

/// What a scan's file timings establish about storage, in one sentence ([`Summary::storage`]).
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct StorageReading {
    pub status: crate::reports::dashboard::TileStatus,
    pub text: String,
}

/// A plan a query started using inside the window ([`Summary::new_plans`]).
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct NewPlan {
    /// The statement's id in the workload.
    pub query: String,
    pub plan: String,
    /// When the plan first ran (RFC 3339).
    pub at: String,
    /// The query's share of database time, 0..1.
    pub share: f64,
}

/// Whether an index serves a foreign key ([`Summary::foreign_key_indexes`]).
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ForeignKeyIndex {
    pub schema: String,
    pub table: String,
    /// The foreign key's name.
    pub name: String,
    /// `None` where the index catalog can't establish it (a source failed, or native sharding metadata is missing).
    pub indexed: Option<bool>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CategoryCount {
    pub category: Category,
    pub count: u32,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct SeverityCount {
    pub severity: Severity,
    pub count: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(check: &str, subject: &str) -> Finding<()> {
        let check = CheckId::parse(check).unwrap();
        Finding {
            id: FindingId::new(&check, subject).unwrap(),
            check,
            category: Category::Queries,
            severity: Severity::Low,
            actionability: Default::default(),
            confidence: Confidence::High,
            title: String::new(),
            summary: String::new(),
            subject: Subject { kind: SubjectKind::Table, name: subject.into() },
            impact: Default::default(),
            metrics: vec![Metric::new("Rows", 1.0, crate::Unit::Count)],
            queries: Vec::new(),
            fix: None,
            verify: Vec::new(),
            verification_basis: Default::default(),
            caveats: Vec::new(),
            last_seen: None,
            inactive: false,
            facts: (),
        }
    }

    #[test]
    fn only_findings_from_the_same_check_measure_the_same_work() {
        let earlier = finding("table.size", "orders");
        let later = finding("table.size", "invoices").map_facts(|_| 12_u64);
        assert!(earlier.is_measured_like(&later));
        assert!(!earlier.is_measured_like(&finding("table.writes", "orders")));
    }

    #[test]
    fn a_finding_with_a_number_that_is_not_finite_is_known() {
        type Change = fn(&mut Finding<()>, f64);
        let changes: [Change; 4] = [
            |one, value| one.impact.score = value,
            |one, value| one.impact.db_time_share = Some(value),
            |one, value| one.impact.time_ms_per_day = Some(value),
            |one, value| one.metrics[0].value = value,
        ];
        let usual = finding("fixture", "orders");
        assert!(usual.has_finite_numbers(), "a number that is absent is no problem");
        for change in changes {
            for (value, is_finite) in [(0.0, true), (f64::MAX, true), (f64::NAN, false), (f64::INFINITY, false)] {
                let mut one = usual.clone();
                change(&mut one, value);
                assert_eq!(one.has_finite_numbers(), is_finite, "{value}");
            }
        }
    }

    #[test]
    fn check_applicability_does_not_claim_an_evidence_owner() {
        let info = CheckInfo {
            id: CheckId::parse("extended.check").unwrap(),
            engines: vec![EngineId::from_static("test-engine")],
            title: String::new(),
            category: Category::Queries,
            requires: Vec::new(),
            description: String::new(),
        };
        let mut claims = Vec::new();
        crate::OwnerVisitor::walk(&info, &mut |id: &EngineId| {
            claims.push(id.clone());
            false
        })
        .unwrap();
        assert!(claims.is_empty());
    }

    #[test]
    fn what_a_finding_asks_tiles_and_plan_warnings_are_labelled() {
        use crate::plan::PlanWarning;
        use crate::reports::dashboard::TileKey;

        for (a, label) in [
            (Actionability::NeedsAttention, "Needs attention"),
            (Actionability::OptionalImprovement, "Optional improvement"),
            (Actionability::Information, "Information"),
            (Actionability::History, "History"),
        ] {
            assert_eq!(a.label(), label);
        }
        for (key, label) in [
            (TileKey::DbTime, "Database time"),
            (TileKey::Findings, "Findings"),
            (TileKey::TopQueries, "Top queries"),
            (TileKey::Waits, "Where time goes"),
            (TileKey::Now, "Right now"),
            (TileKey::Health, "Health"),
            (TileKey::Deadlocks, "Deadlocks"),
            (TileKey::Indexes, "Indexes"),
            (TileKey::Plans, "Plans"),
            (TileKey::Statistics, "Query statistics"),
            (TileKey::Storage, "Storage"),
            (TileKey::Connections, "Connections"),
            (TileKey::Replication, "Replication"),
            (TileKey::Failures, "Failing queries"),
        ] {
            assert_eq!(key.label(), label);
        }
        for (w, label) in [
            (PlanWarning::ImplicitConversion, "Implicit conversion"),
            (PlanWarning::Spill, "Spills to disk"),
            (PlanWarning::NoJoinPredicate, "No join predicate"),
            (PlanWarning::MissingStatistics, "Missing statistics"),
            (PlanWarning::MemoryGrant, "Memory grant issue"),
            (PlanWarning::Misestimate, "Row estimate off"),
            (PlanWarning::ResidualPredicate, "Filters after reading"),
        ] {
            assert_eq!(w.label(), label);
        }
    }

    // What a finding's category and actionability are called, word for word: they come from locales/en.json.
    #[test]
    fn categories_and_actionability_are_named_in_english() {
        assert_eq!(
            [Category::Indexes, Category::Queries, Category::Maintenance, Category::Configuration, Category::Posture,]
                .map(|c| c.label()),
            ["Indexes", "Queries", "Maintenance", "Configuration", "Health"]
        );
        assert_eq!(
            [
                Actionability::NeedsAttention,
                Actionability::OptionalImprovement,
                Actionability::Information,
                Actionability::History
            ]
            .map(|a| a.label()),
            ["Needs attention", "Optional improvement", "Information", "History"]
        );
    }
}
