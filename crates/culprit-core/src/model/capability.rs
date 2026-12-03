use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{Engine, wire_name};

/// What an engine can answer (see [`Engine::abilities`]).
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct EngineAbilities {
    /// Sessions, blocking and the Live view.
    pub sessions: bool,
    /// Sampling what the server waits on right now.
    pub wait_sample: bool,
    /// Deadlocks it records (graphs or a counter).
    pub deadlocks: bool,
    /// Running a statement once and reporting what each step actually did (rows, timings).
    pub measures_runs: bool,
    /// Row and cost estimates in its plans.
    pub plan_estimates: bool,
    /// Statements that change data, from the editor.
    pub writes: bool,
    /// Two periods of statement history to compare (What changed).
    pub periods: bool,
    /// The actual plan of a statement's most recent run, kept by the engine (SQL Server 2019+).
    pub last_actual_plan: bool,
    /// Live per-step counters of a running statement, sent every time (SQL Server); elsewhere the plan only when asked.
    pub operator_progress: bool,
    /// A sign-in: a password, a token. A file opened from disk takes none.
    pub sign_in: bool,
}

/// One of an engine's [`EngineAbilities`], to ask about it or for the reason it lacks it ([`crate::EngineSpec::refusal`]).
#[cfg_attr(doc, doc = "\n[`crate::EngineSpec::refusal`]: crate::Profile::refusal")]
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum Ability {
    Sessions,
    WaitSample,
    Deadlocks,
    MeasuresRuns,
    PlanEstimates,
    Writes,
    Periods,
    LastActualPlan,
    OperatorProgress,
    SignIn,
}

impl Ability {
    pub const ALL: [Ability; 10] = [
        Ability::Sessions,
        Ability::WaitSample,
        Ability::Deadlocks,
        Ability::MeasuresRuns,
        Ability::PlanEstimates,
        Ability::Writes,
        Ability::Periods,
        Ability::LastActualPlan,
        Ability::OperatorProgress,
        Ability::SignIn,
    ];
}

impl EngineAbilities {
    pub fn has(&self, ability: Ability) -> bool {
        match ability {
            Ability::Sessions => self.sessions,
            Ability::WaitSample => self.wait_sample,
            Ability::Deadlocks => self.deadlocks,
            Ability::MeasuresRuns => self.measures_runs,
            Ability::PlanEstimates => self.plan_estimates,
            Ability::Writes => self.writes,
            Ability::Periods => self.periods,
            Ability::LastActualPlan => self.last_actual_plan,
            Ability::OperatorProgress => self.operator_progress,
            Ability::SignIn => self.sign_in,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum Capability {
    ClickHouseQueryLog,
    QueryStore,
    PlanCache,
    PgStatStatements,
    PerformanceSchema,
    QueryPlans,
    GenericPlans,
    TableStats,
    IndexUsage,
    MissingIndexes,
    Statistics,
    WaitStats,
    ResourceUsage,
    Sessions,
    Showplan,
    SlowLog,
    /// The statements and their times from a log the application's framework writes, for an engine that keeps none.
    QueryLog,
}

impl Capability {
    /// The label in `engine`'s own words: estimated plans are SHOWPLAN on SQL Server and EXPLAIN elsewhere.
    pub fn label_for(self, engine: Engine) -> String {
        self.label_for_profile(engine.spec())
    }

    /// The capability label selected by the admitted engine.
    pub fn label_for_in(self, engine: crate::ResolvedEngine) -> String {
        self.label_for_profile(engine.spec())
    }

    fn label_for_profile(self, profile: &crate::Profile) -> String {
        match self {
            Capability::Showplan => crate::i18n::t(profile.estimated_plans_label(), &[]),
            _ => self.label(),
        }
    }

    /// Its stable id, as it serializes (`query-store`).
    pub fn id(self) -> String {
        wire_name(&self)
    }

    /// A source of statement statistics: without it a scan has no workload, and its reason says why.
    pub fn is_workload_source(self) -> bool {
        matches!(
            self,
            Capability::QueryStore
                | Capability::PlanCache
                | Capability::ClickHouseQueryLog
                | Capability::PgStatStatements
                | Capability::PerformanceSchema
                | Capability::SlowLog
                | Capability::QueryLog
        )
    }

    /// What it is, as a person reads it, in the current language.
    pub fn label(self) -> String {
        match self {
            Capability::ClickHouseQueryLog => crate::t!("provider.clickhouse.history"),
            Capability::QueryStore => crate::t!("core.model.capability.query_store"),
            Capability::PlanCache => crate::t!("core.model.capability.plan_cache"),
            Capability::PgStatStatements => crate::t!("core.model.capability.pg_stat_statements"),
            Capability::PerformanceSchema => crate::t!("core.model.capability.performance_schema"),
            Capability::QueryPlans => crate::t!("core.model.capability.query_plans"),
            Capability::GenericPlans => crate::t!("core.model.capability.generic_plans"),
            Capability::TableStats => crate::t!("core.model.capability.table_stats"),
            Capability::IndexUsage => crate::t!("core.model.capability.index_usage"),
            Capability::MissingIndexes => crate::t!("core.model.capability.missing_indexes"),
            Capability::Statistics => crate::t!("core.model.capability.statistics"),
            Capability::WaitStats => crate::t!("core.model.capability.wait_stats"),
            Capability::ResourceUsage => crate::t!("core.model.capability.resource_usage"),
            Capability::Sessions => crate::t!("core.model.capability.sessions"),
            Capability::Showplan => crate::t!("core.model.capability.showplan"),
            Capability::SlowLog => crate::t!("core.model.capability.slow_log"),
            Capability::QueryLog => crate::t!("core.model.capability.query_log"),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
pub struct MissingCapability {
    pub capability: Capability,
    pub reason: crate::LocalizedText,
    pub fix: Option<crate::LocalizedText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub action: Option<CapabilityAction>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
pub struct CapabilityAction {
    pub sql: String,
    pub detail: Option<crate::LocalizedText>,
}

impl MissingCapability {
    pub fn new(capability: Capability, reason: impl Into<crate::i18n::Message>) -> Self {
        Self { capability, reason: crate::LocalizedText::new(reason), fix: None, action: None }
    }

    pub fn with_fix(mut self, fix: impl Into<crate::i18n::Message>) -> Self {
        self.fix = Some(crate::LocalizedText::new(fix));
        self
    }

    pub fn sql(capability: Capability, reason: impl Into<crate::i18n::Message>, sql: impl Into<String>) -> Self {
        let sql = sql.into();
        Self::new(capability, reason).with_fix(sql.clone()).with_action(sql, None)
    }

    pub fn with_action(mut self, sql: impl Into<String>, detail: Option<crate::i18n::Message>) -> Self {
        self.action = Some(CapabilityAction { sql: sql.into(), detail: detail.map(crate::LocalizedText::new) });
        self
    }

    pub fn render_messages(&mut self) {
        self.reason.render();
        if let Some(fix) = &mut self.fix {
            fix.render();
        }
        if let Some(detail) = self.action.as_mut().and_then(|action| action.detail.as_mut()) {
            detail.render();
        }
    }
}
