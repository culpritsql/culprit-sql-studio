//! Engine-supplied portable plan-analysis and agent-brief policies, resolved through an open registry
//! keyed by admitted engine handles rather than a closed engine-id table.

use crate::query_health::StatementPolicy;
use crate::table_advice::NativeTableAdvice;
use std::collections::BTreeMap;

use culprit_model::finding::BriefRules;
use culprit_model::i18n::CatalogKey;
use culprit_model::plan::{PlanRuleId, PortablePlan};
use culprit_model::{Engine, EngineId, GrammarProfile, PlanPolicy, RosterBuildError};
use culprit_protocol::CountedSource;

use crate::SharedCheck;
use crate::connection_churn::ConnectionChurnRule;
use crate::index_remedy::{ExistingIndexAdvice, ExistingIndexChange};
use crate::plan_catalog::PlanCatalog;
use crate::plan_rule_labels::{InsightRule, PORTABLE_RULES, RuleLabel};
use crate::recorded_statement::RecordedStatements;
use crate::statistics::{StatisticsAssessment, StatisticsCatalog};

pub type ExplainForeignKeyIndex = fn(query_count: usize, query: &str, child: &str, index: &str) -> String;

/// Omit large-object columns from a suggested index `INCLUDE` list when the engine copies included values into index pages.
pub type OmitLargeIncludes = fn(
    catalog: &[culprit_model::catalog::ColumnInfo],
    lob_bytes: Option<f64>,
    overflow_bytes: Option<f64>,
    schema: &str,
    table: &str,
    include: &mut Vec<String>,
) -> Option<culprit_model::i18n::Message>;

/// Optional wording for native index verification, per-connection enforcement
/// and transaction constraints on concurrent index creation.
#[derive(Clone, Copy)]
pub struct ForeignKeyWords {
    pub explain: Option<ExplainForeignKeyIndex>,
    /// What to say about this many keys when only the connections that ask for it check them.
    pub opt_in: Option<fn(usize) -> String>,
    pub concurrent_create: Option<fn() -> String>,
}

impl ForeignKeyWords {
    pub const NONE: Self = Self { explain: None, opt_in: None, concurrent_create: None };
}

/// The plan operation and the named relation come from the same engine grammar.
pub struct StatisticsMaintenance {
    pub operation: &'static str,
    pub target: String,
}

/// Engine-declared plan-advice and plan-catalog enrichment decisions.
#[derive(Clone)]
pub struct PlanAnalysisPolicy {
    /// Engine-specific plan rules downgraded when the enclosing statement is historical or immaterial.
    pub advice_downgrade_rules: &'static [PlanRuleId],
    /// Only these additional rules can contribute native interpretations to findings.
    pub insight_rules: &'static [InsightRule],
    /// Native expression names omitted from lookup projections because they are not catalog columns.
    pub synthetic_column_prefixes: &'static [&'static str],
    /// Recognize a statistics refresh using the engine's statement grammar.
    pub statistics_maintenance: fn(&str) -> Option<StatisticsMaintenance>,
    /// Add what the engine's catalog says about a plan and the plan leaves out.
    pub complete_plan: fn(&mut PortablePlan, PlanPolicy, &PlanCatalog<'_>),
    /// The kind of a part that the engine's own facts name for a table, see `OwnTable::parts` in the model.
    pub part_table_kind: Option<&'static str>,
    /// Native table kinds retained when no current catalog record overrides the captured plan.
    pub preserved_table_kinds: &'static [&'static str],
}

impl PlanAnalysisPolicy {
    pub const DEFAULT: Self = Self {
        advice_downgrade_rules: &[],
        insight_rules: &[],
        synthetic_column_prefixes: &[],
        statistics_maintenance: |_| None,
        complete_plan: |_, _, _| {},
        part_table_kind: None,
        preserved_table_kinds: &[],
    };

    /// Unknown and ambiguous declarations have no authority to produce a finding.
    /// This also rejects a native declaration shadowing a portable rule.
    pub fn insight(&self, id: &PlanRuleId) -> Option<&'static InsightRule> {
        let mut matches = PORTABLE_RULES.iter().chain(self.insight_rules).filter(|rule| &rule.id == id);
        let rule = matches.next()?;
        matches.next().is_none().then_some(rule)
    }

    pub fn statistics_maintenance_operation(&self, statement: &str) -> Option<&'static str> {
        (self.statistics_maintenance)(statement).map(|observation| observation.operation)
    }

    pub fn query_handle_of<P, C, V, W>(
        &self,
        query: &culprit_model::workload::QueryStat<P, C, V, W>,
        grammar: &GrammarProfile,
    ) -> crate::statement_handle::Handle {
        crate::statement_handle::query_handle_of_with(query, grammar, |text| self.maintenance_target(text))
    }

    pub fn statement_handle_of(&self, statement: &str, grammar: &GrammarProfile) -> crate::statement_handle::Handle {
        crate::statement_handle::statement_handle_of_with(statement, grammar, |text| self.maintenance_target(text))
    }

    fn maintenance_target(&self, statement: &str) -> Option<String> {
        (self.statistics_maintenance)(statement).map(|observation| observation.target)
    }
}

/// Static value supplied by an engine for portable plan-analysis and agent-brief rules.
pub struct EngineAnalysisPolicy {
    pub id: &'static EngineId,
    /// The shared checks whose evidence this engine collects.
    pub opt_in_checks: &'static [SharedCheck],
    /// How the engine judges new connections, if it runs that check.
    pub connection_churn: Option<&'static ConnectionChurnRule>,
    pub statements: StatementPolicy,
    /// How to tell which queries of a recorded interval are the same statement. `None` when Culprit reads no history from
    /// the engine that says so.
    pub recorded_statements: Option<&'static dyn RecordedStatements>,
    pub large_value_advice: Option<&'static NativeTableAdvice>,
    /// How to keep values that must stay in less room, for the checks of large rows and of what statements write to the log.
    pub large_value_storage: Option<CatalogKey<'static>>,
    /// How to turn on security auditing with what this engine has for it.
    pub audit_log: Option<CatalogKey<'static>>,
    pub assess_statistics: fn(StatisticsCatalog<'_>) -> StatisticsAssessment,
    pub foreign_key_words: ForeignKeyWords,
    /// What an index of such a kind of table costs beside its writes, and how its statements run.
    pub new_index_cost: fn(Option<&str>) -> Option<CatalogKey<'static>>,
    /// How to make the server write a checksum with each page.
    pub turn_on_page_checksums: Option<CatalogKey<'static>>,
    pub modify_existing_index: fn(&ExistingIndexChange<'_>) -> ExistingIndexAdvice,
    pub plan: &'static PlanAnalysisPolicy,
    pub brief_rules: &'static BriefRules,
    pub non_config_settings: &'static [&'static str],
    pub short_plan_rule_labels: &'static [RuleLabel],
    pub connection_detail_signals: &'static [&'static str],
    pub omit_large_included_columns: Option<OmitLargeIncludes>,
    pub dead_explains_bloat: Option<f64>,
}

impl EngineAnalysisPolicy {
    pub const fn default_for(id: &'static EngineId) -> Self {
        Self {
            id,
            opt_in_checks: &[],
            connection_churn: None,
            statements: StatementPolicy::EMPTY,
            recorded_statements: None,
            large_value_advice: None,
            large_value_storage: None,
            audit_log: None,
            assess_statistics: |_| StatisticsAssessment::default(),
            foreign_key_words: ForeignKeyWords::NONE,
            new_index_cost: |_| None,
            turn_on_page_checksums: None,
            modify_existing_index: |change| change.unsupported(),
            plan: &PlanAnalysisPolicy::DEFAULT,
            brief_rules: &BriefRules::EMPTY,
            non_config_settings: &[],
            short_plan_rule_labels: &[],
            connection_detail_signals: &[],
            omit_large_included_columns: None,
            dead_explains_bloat: None,
        }
    }
}

/// Open registry of engine-supplied plan-analysis and brief policies.
/// Any engine—including an out-of-tree engine—can register its own policy without editing Core.
#[derive(Clone, Default)]
pub struct AnalysisPolicies {
    entries: BTreeMap<&'static str, &'static EngineAnalysisPolicy>,
}

impl AnalysisPolicies {
    pub fn new(
        entries: impl IntoIterator<Item = &'static EngineAnalysisPolicy>,
    ) -> std::result::Result<Self, RosterBuildError> {
        let mut map = BTreeMap::new();
        for entry in entries {
            let id = entry.id;
            if map.insert(id.as_str(), entry).is_some() {
                return Err(RosterBuildError::DuplicateId(id.clone()));
            }
        }
        Ok(Self { entries: map })
    }

    pub fn with_entry(mut self, entry: &'static EngineAnalysisPolicy) -> std::result::Result<Self, RosterBuildError> {
        let id = entry.id;
        if self.entries.insert(id.as_str(), entry).is_some() {
            return Err(RosterBuildError::DuplicateId(id.clone()));
        }
        Ok(self)
    }

    pub fn get(&self, engine: Engine) -> Option<&'static EngineAnalysisPolicy> {
        self.entries.get(engine.id().as_str()).copied()
    }

    pub fn opt_in_checks(&self, engine: Engine) -> &'static [SharedCheck] {
        self.entries.get(engine.id().as_str()).map_or(&[], |entry| entry.opt_in_checks)
    }

    pub fn foreign_key_words(&self, engine: Engine) -> ForeignKeyWords {
        self.entries.get(engine.id().as_str()).map_or(ForeignKeyWords::NONE, |policy| policy.foreign_key_words)
    }

    pub fn new_index_cost(
        &self,
        server: culprit_model::ResolvedServer<'_>,
        table_kind: Option<&str>,
    ) -> Option<culprit_model::i18n::Message> {
        let key = (self.entries.get(server.engine().id().as_str())?.new_index_cost)(table_kind)?;
        Some(culprit_model::i18n::Message::catalog(key, &[]))
    }

    pub fn modify_existing_index(
        &self,
        server: &culprit_model::ServerInfo,
        engine: Engine,
        index: &culprit_model::catalog::IndexStat,
        requested: &[String],
    ) -> ExistingIndexAdvice {
        let Ok(server) = culprit_model::ResolvedServer::open(server, engine) else {
            return ExistingIndexAdvice::Refused(culprit_model::t!("view.plan_advice.index.definitions_unavailable"));
        };
        let change = ExistingIndexChange::new(server, index, requested);
        self.entries
            .get(engine.id().as_str())
            .map_or_else(|| change.unsupported(), |entry| (entry.modify_existing_index)(&change))
    }

    pub fn statements_for(&self, engine: Engine) -> StatementPolicy {
        self.entries.get(engine.id().as_str()).map_or(StatementPolicy::EMPTY, |entry| entry.statements)
    }

    pub fn recorded_statements(&self, engine: Engine) -> Option<&'static dyn RecordedStatements> {
        self.entries.get(engine.id().as_str())?.recorded_statements
    }

    pub fn counted_source(&self, engine: &EngineId) -> Option<&'static CountedSource> {
        self.entries.get(engine.as_str())?.recorded_statements?.counted_source()
    }

    pub fn large_value_advice(&self, engine: Engine) -> Option<&'static NativeTableAdvice> {
        self.entries.get(engine.id().as_str()).and_then(|entry| entry.large_value_advice)
    }

    pub fn assess_statistics(&self, engine: Engine, base: &culprit_model::SnapshotBase) -> StatisticsAssessment {
        let fields = base.fields();
        let owner = engine.id();
        if fields.server.engine != owner {
            return StatisticsAssessment::default();
        }
        let Some(entry) = self.entries.get(owner.as_str()) else {
            return StatisticsAssessment::default();
        };
        (entry.assess_statistics)(StatisticsCatalog {
            tables: &fields.tables,
            settings: &fields.settings,
            statistics: &fields.statistics,
        })
    }

    pub fn plan_for_engine(&self, engine: Engine) -> &'static PlanAnalysisPolicy {
        self.plan_for_id(&engine.id())
    }

    pub fn plan_for_policy(&self, policy: PlanPolicy) -> &'static PlanAnalysisPolicy {
        self.plan_for_id(policy.id)
    }

    fn plan_for_id(&self, id: &EngineId) -> &'static PlanAnalysisPolicy {
        self.entries.get(id.as_str()).map_or(&PlanAnalysisPolicy::DEFAULT, |entry| entry.plan)
    }

    pub fn brief_rules_for(&self, engine: Engine) -> &'static BriefRules {
        self.entries.get(engine.id().as_str()).map_or(&BriefRules::EMPTY, |entry| entry.brief_rules)
    }

    pub fn non_config_settings_for(&self, engine: Engine) -> &'static [&'static str] {
        self.entries.get(engine.id().as_str()).map_or(&[], |entry| entry.non_config_settings)
    }

    pub fn short_plan_rule_labels_for(&self, engine: Engine) -> &'static [RuleLabel] {
        self.entries.get(engine.id().as_str()).map_or(&[], |entry| entry.short_plan_rule_labels)
    }

    pub fn connection_detail_signals_for(&self, engine: Engine) -> &'static [&'static str] {
        self.entries.get(engine.id().as_str()).map_or(&[], |entry| entry.connection_detail_signals)
    }

    pub fn omit_large_included_columns(
        &self,
        id: &EngineId,
        catalog: &[culprit_model::catalog::ColumnInfo],
        (lob_bytes, overflow_bytes): (Option<f64>, Option<f64>),
        (schema, table): (&str, &str),
        include: &mut Vec<String>,
    ) -> Option<culprit_model::i18n::Message> {
        let omit = self.entries.get(id.as_str()).and_then(|entry| entry.omit_large_included_columns)?;
        omit(catalog, lob_bytes, overflow_bytes, schema, table, include)
    }

    pub fn dead_explains_bloat_for(&self, engine: Engine) -> Option<f64> {
        self.dead_explains_bloat_for_id(&engine.id())
    }

    pub fn dead_explains_bloat_for_id(&self, id: &EngineId) -> Option<f64> {
        self.entries.get(id.as_str()).and_then(|entry| entry.dead_explains_bloat)
    }

    pub fn log_lock_waits(
        &self,
        server: &culprit_model::ServerInfo,
        settings: &[culprit_model::catalog::Setting],
        slower_than: Option<f64>,
        profile: &culprit_model::Profile,
    ) -> crate::lock_advice::LockHolder {
        use culprit_model::LockCapture;
        let Ok(policy) = profile.server_policy(server) else {
            return crate::lock_advice::LockHolder { lead: String::new(), sql: None };
        };
        match profile.lock_history(policy).capture {
            LockCapture::Existing(message) => {
                crate::lock_advice::LockHolder { lead: culprit_model::i18n::t(message, &[]), sql: None }
            }
            LockCapture::LogLockWaits | LockCapture::SlowQueryLog => {
                self.entries.get(profile.id.as_str()).and_then(|entry| entry.statements.log_lock_waits).map_or_else(
                    || crate::lock_advice::LockHolder { lead: String::new(), sql: None },
                    |capture| capture(server, settings, slower_than, profile),
                )
            }
        }
    }

    /// Brief rules for all policies in this set, deduplicated by pointer identity.
    pub fn all_brief_rules(&self) -> Vec<&'static BriefRules> {
        let mut all: Vec<&'static BriefRules> = Vec::new();
        for entry in self.entries.values() {
            let rules = entry.brief_rules;
            if !all.iter().any(|existing| std::ptr::eq(*existing, rules)) {
                all.push(rules);
            }
        }
        all
    }

    /// Brief rules for all policies in this set, ordered with `owner` first so its syntax wins.
    pub fn brief_rules_with_owner(&self, owner: Engine) -> (&'static BriefRules, Vec<&'static BriefRules>) {
        let owner_rules = self.brief_rules_for(owner);
        let mut all = vec![owner_rules];
        for entry in self.entries.values() {
            let rules = entry.brief_rules;
            if !all.iter().any(|existing| std::ptr::eq(*existing, rules)) {
                all.push(rules);
            }
        }
        (owner_rules, all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan_rule_labels::InsightRole;
    use crate::test_support::profile::engine as fixture_engine;
    use culprit_model::{PortablePlanRule, Roster, catalog_key, finding::FindingCause};

    static SEVENTH_ID: EngineId = EngineId::from_static("seventh");
    static SEVENTH_DOWNGRADE: [PlanRuleId; 1] = [PlanRuleId::from_static("seventh-downgrade")];
    static SEVENTH_PLAN: PlanAnalysisPolicy = PlanAnalysisPolicy {
        advice_downgrade_rules: &SEVENTH_DOWNGRADE,
        synthetic_column_prefixes: &["computed_"],
        insight_rules: &[InsightRule::new(
            PlanRuleId::from_static("seventh-missing-index"),
            catalog_key!("insight.missing_index_hint.rule"),
            InsightRole::Cause(FindingCause::IndexRequest),
        )],
        statistics_maintenance: |sql| {
            sql.strip_prefix("REFRESH STATS ")
                .map(|target| super::StatisticsMaintenance { operation: "Refresh Stats", target: target.to_owned() })
        },
        part_table_kind: Some("time_shard"),
        preserved_table_kinds: &["time_shard"],
        ..PlanAnalysisPolicy::DEFAULT
    };
    static SEVENTH_BRIEF: BriefRules = BriefRules { total_wait_metrics: &["seventh.wait.total"], ..BriefRules::EMPTY };
    static SEVENTH_POLICY: EngineAnalysisPolicy = EngineAnalysisPolicy {
        plan: &SEVENTH_PLAN,
        brief_rules: &SEVENTH_BRIEF,
        non_config_settings: &["seventh.measured_bytes"],
        ..EngineAnalysisPolicy::default_for(&SEVENTH_ID)
    };

    #[test]
    fn ambiguous_and_unknown_insight_declarations_cannot_create_findings() {
        static CONFLICTS: PlanAnalysisPolicy = PlanAnalysisPolicy {
            insight_rules: &[
                InsightRule::new(
                    PortablePlanRule::Spill.id(),
                    catalog_key!("insight.spill.rule"),
                    InsightRole::Standalone,
                ),
                InsightRule::new(
                    PlanRuleId::from_static("duplicate"),
                    catalog_key!("insight.spill.rule"),
                    InsightRole::Covered,
                ),
                InsightRule::new(
                    PlanRuleId::from_static("duplicate"),
                    catalog_key!("insight.spill.rule"),
                    InsightRole::Standalone,
                ),
            ],
            ..PlanAnalysisPolicy::DEFAULT
        };
        assert!(CONFLICTS.insight(&PortablePlanRule::Spill.id()).is_none());
        assert!(CONFLICTS.insight(&PlanRuleId::from_static("duplicate")).is_none());
        assert!(CONFLICTS.insight(&PlanRuleId::from_static("unknown")).is_none());
        assert_eq!(CONFLICTS.insight(&PortablePlanRule::SlowCompile.id()).unwrap().role, InsightRole::TimedRoot);
    }

    #[test]
    fn custom_engine_supplies_plan_and_brief_policies_without_core_dispatch() {
        let base_engine = fixture_engine();
        let profile = Box::leak(Box::new(culprit_model::Profile {
            id: &SEVENTH_ID,
            debug_name: "Seventh",
            ..*base_engine.spec()
        }));
        let roster = Roster::new([&*profile], &[&SEVENTH_ID]).unwrap();
        let admitted = roster.require(&SEVENTH_ID).unwrap();

        let policies = AnalysisPolicies::new([&SEVENTH_POLICY]).unwrap();
        assert!(policies.statements_for(admitted).failures.is_none());
        assert!(policies.large_value_advice(admitted).is_none());
        assert!(policies.recorded_statements(admitted).is_none());
        assert!(policies.large_value_advice(base_engine).is_none());
        assert!(!(policies.statements_for(admitted).read_versioning_disabled)(&[]));
        assert!(policies.statements_for(base_engine).failures.is_none());
        assert!((policies.statements_for(admitted).image_compression)(&[]).is_none());
        assert!((policies.statements_for(base_engine).image_compression)(&[]).is_none());
        let plan = policies.plan_for_engine(admitted);
        assert_eq!(plan.advice_downgrade_rules, &SEVENTH_DOWNGRADE);
        let hint = PlanRuleId::from_static("seventh-missing-index");
        assert_eq!(plan.insight(&hint).unwrap().role, InsightRole::Cause(FindingCause::IndexRequest));
        assert_eq!(plan.statistics_maintenance_operation("REFRESH STATS t"), Some("Refresh Stats"));
        assert_eq!(plan.statistics_maintenance_operation("SELECT 1"), None);
        assert_eq!(
            plan.statement_handle_of("REFRESH STATS t", admitted.grammar()),
            crate::statement_handle::Handle::StatisticsRefresh("t".into())
        );
        assert_ne!(
            policies.plan_for_engine(base_engine).statement_handle_of("REFRESH STATS t", base_engine.grammar()),
            plan.statement_handle_of("REFRESH STATS t", admitted.grammar())
        );
        assert_eq!(plan.part_table_kind, Some("time_shard"));
        assert_eq!(plan.preserved_table_kinds, &["time_shard"]);
        assert_eq!(policies.plan_for_policy(admitted.plan_policy()).part_table_kind, Some("time_shard"));
        assert_eq!(policies.plan_for_engine(admitted).synthetic_column_prefixes, &["computed_"]);

        let (owner_rules, all) = policies.brief_rules_with_owner(admitted);
        assert_eq!(owner_rules.total_wait_metrics, &["seventh.wait.total"]);
        assert_eq!(all.len(), 1);
        assert!(std::ptr::eq(all[0], &SEVENTH_BRIEF));

        // Unregistered engines receive neutral defaults cleanly.
        let default_plan = policies.plan_for_engine(base_engine);
        assert!(default_plan.advice_downgrade_rules.is_empty());
        assert!(default_plan.synthetic_column_prefixes.is_empty());
        assert!(default_plan.insight(&hint).is_none());
        assert_eq!(default_plan.insight(&PortablePlanRule::ScanFilter.id()).unwrap().role, InsightRole::Covered);
        assert!(default_plan.part_table_kind.is_none());
        assert!(default_plan.preserved_table_kinds.is_empty());

        assert!(matches!(
            policies.with_entry(&SEVENTH_POLICY),
            Err(RosterBuildError::DuplicateId(id)) if id == SEVENTH_ID
        ));
    }
}
