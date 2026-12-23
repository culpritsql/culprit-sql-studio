use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{i18n::CatalogKey, wire_name};

/// What an engine can answer (see [`Engine::abilities`]).
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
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
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum Capability {
    /// Terminal database statement events, including failures, for the observed workload.
    TerminalQueryLog,
    /// Retained interval-bucketed workload history kept by the server.
    #[serde(rename = "query-store")]
    IntervalHistory,
    PlanCache,
    StatementStats,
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
    EstimatedPlans,
    SlowLog,
    /// The statements and their times from a log the application's framework writes, for an engine that keeps none.
    QueryLog,
}

impl Capability {
    pub const ALL: [Capability; 17] = [
        Capability::TerminalQueryLog,
        Capability::IntervalHistory,
        Capability::PlanCache,
        Capability::StatementStats,
        Capability::PerformanceSchema,
        Capability::QueryPlans,
        Capability::GenericPlans,
        Capability::TableStats,
        Capability::IndexUsage,
        Capability::MissingIndexes,
        Capability::Statistics,
        Capability::WaitStats,
        Capability::ResourceUsage,
        Capability::Sessions,
        Capability::EstimatedPlans,
        Capability::SlowLog,
        Capability::QueryLog,
    ];

    /// Label a known capability using the admitted owner's native wording where required.
    pub fn label_for_in(self, engine: crate::Engine) -> String {
        self.label_for_profile(Some(engine.spec()))
    }

    /// Label a saved capability from a native contribution, or from the shared vocabulary alone.
    pub fn label_for_profile(self, profile: Option<&crate::Profile>) -> String {
        self.label_key(profile).map_or_else(|| self.id(), |key| crate::i18n::t(key, &[]))
    }

    /// The message that labels it. An engine that never offers a capability may have none.
    pub(crate) fn label_key(self, profile: Option<&crate::Profile>) -> Option<CatalogKey<'static>> {
        profile
            .and_then(|profile| {
                if self == Self::EstimatedPlans {
                    Some(profile.estimated_plans_label())
                } else {
                    profile
                        .capabilities
                        .capability_labels
                        .iter()
                        .find_map(|&(capability, label)| (capability == self).then_some(label))
                }
            })
            .or_else(|| self.shared_label_key())
    }

    /// Its stable id, as it serializes (`query-store`).
    pub fn id(self) -> String {
        wire_name(&self)
    }

    /// A source of statement statistics: without it a scan has no workload, and its reason says why.
    pub fn is_workload_source(self) -> bool {
        matches!(
            self,
            Capability::IntervalHistory
                | Capability::PlanCache
                | Capability::TerminalQueryLog
                | Capability::StatementStats
                | Capability::PerformanceSchema
                | Capability::SlowLog
                | Capability::QueryLog
        )
    }

    /// Shared labels are independent of any installed engine.
    pub fn shared_label_key(self) -> Option<CatalogKey<'static>> {
        Some(match self {
            Self::PlanCache => crate::catalog_key!("core.model.capability.plan_cache"),
            Self::QueryPlans => crate::catalog_key!("core.model.capability.query_plans"),
            Self::GenericPlans => crate::catalog_key!("core.model.capability.generic_plans"),
            Self::TableStats => crate::catalog_key!("core.model.capability.table_stats"),
            Self::IndexUsage => crate::catalog_key!("core.model.capability.index_usage"),
            Self::MissingIndexes => crate::catalog_key!("core.model.capability.missing_indexes"),
            Self::Statistics => crate::catalog_key!("core.model.capability.statistics"),
            Self::WaitStats => crate::catalog_key!("core.model.capability.wait_stats"),
            Self::ResourceUsage => crate::catalog_key!("core.model.capability.resource_usage"),
            Self::Sessions => crate::catalog_key!("core.model.capability.sessions"),
            Self::SlowLog => crate::catalog_key!("core.model.capability.slow_log"),
            Self::QueryLog => crate::catalog_key!("core.model.capability.query_log"),
            Self::TerminalQueryLog
            | Self::StatementStats
            | Self::PerformanceSchema
            | Self::IntervalHistory
            | Self::EstimatedPlans => return None,
        })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub struct MissingCapability {
    pub capability: Capability,
    pub reason: crate::LocalizedText,
    pub fix: Option<crate::LocalizedText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub action: Option<CapabilityAction>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub struct CapabilityAction {
    #[ts(as = "String")]
    pub sql: crate::AdviceSql,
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

    /// Keep a SQL-only repair in the action. Duplicating it as prose would bypass disclosure policy.
    pub fn sql(capability: Capability, reason: impl Into<crate::i18n::Message>, sql: crate::AdviceSql) -> Self {
        Self::new(capability, reason).with_action(sql, None)
    }

    pub fn with_action(mut self, sql: crate::AdviceSql, detail: Option<crate::i18n::Message>) -> Self {
        self.action = Some(CapabilityAction { sql, detail: detail.map(crate::LocalizedText::new) });
        self
    }

    /// Plain-text surfaces prefer the explanatory fix when it already describes the action.
    pub fn present_fix(
        &self,
        disclosure: crate::AdviceDisclosure,
        profile: &crate::Profile,
    ) -> crate::Result<Option<String>> {
        if let Some(fix) = &self.fix {
            return Ok(Some(fix.text().to_owned()));
        }
        self.action
            .as_ref()
            .map(|action| crate::present_advice(&action.sql, disclosure, profile.dialect(), profile.grammar()))
            .transpose()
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The names of a list, as the generated type of its enum writes them.
    fn listed<T: Serialize>(name: &str, all: &[T]) -> String {
        let names: Vec<_> = all.iter().map(|variant| format!("{:?}", wire_name(variant))).collect();
        format!("type {name} = {};", names.join(" | "))
    }

    /// One that isn't in its list would reach the app without its words, or without the reason why an engine lacks it.
    #[test]
    fn the_lists_of_capabilities_and_abilities_have_every_variant() {
        let config = ts_rs::Config::default();
        assert_eq!(Capability::decl(&config), listed("Capability", &Capability::ALL));
        assert_eq!(Ability::decl(&config), listed("Ability", &Ability::ALL));
    }
}
