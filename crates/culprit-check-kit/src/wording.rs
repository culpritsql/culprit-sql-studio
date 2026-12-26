use culprit_model::{
    Engine, Environment, Fix, ResolvedServer, ServerInfo, SettingChange, UtcInstant, catalog::IndexStat,
};

use crate::{
    Scan, Tense,
    engine_policy::{EngineAnalysisPolicy, PlanAnalysisPolicy},
    evidence::RateBasis,
    index_remedy::{ExistingIndexAdvice, ExistingIndexChange},
};

/// Explicit inputs for wording a decision. Findings, scores, and the snapshot remain with analysis.
///
/// ```compile_fail
/// use culprit_check_kit::Wording;
///
/// fn read_catalog_during_wording(wording: &Wording<'_>) {
///     let _ = wording.base();
/// }
/// ```
///
/// ```compile_fail
/// use culprit_check_kit::Wording;
/// use culprit_model::Severity;
///
/// fn change_the_verdict(wording: &mut Wording<'_>) {
///     wording.verdict.severity = Severity::High;
/// }
/// ```
pub struct Wording<'s> {
    server: &'s ServerInfo,
    environment: Environment,
    taken_at: &'s UtcInstant,
    engine: Engine,
    plan_rules: &'static PlanAnalysisPolicy,
    policy: Option<&'static EngineAnalysisPolicy>,
    rate_basis: RateBasis,
    tense: Tense,
}

/// The table that gets an index.
pub struct IndexTarget<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub kind: Option<&'a str>,
    pub partitions: Vec<crate::index_findings::partitions::TablePartition<'a>>,
}

impl<'s> Wording<'s> {
    pub(crate) fn for_decision(scan: &Scan<'s>, rate_basis: RateBasis, tense: Tense) -> Self {
        Self {
            server: scan.server(),
            environment: scan.environment(),
            taken_at: scan.taken_at(),
            engine: scan.engine(),
            plan_rules: scan.plan_rules(),
            policy: scan.policy(),
            rate_basis,
            tense,
        }
    }

    pub fn server(&self) -> &'s ServerInfo {
        self.server
    }
    pub fn environment(&self) -> Environment {
        self.environment
    }
    pub fn taken_at(&self) -> &'s UtcInstant {
        self.taken_at
    }
    pub fn rate_basis(&self) -> RateBasis {
        self.rate_basis
    }
    pub fn tense(&self) -> Tense {
        self.tense
    }

    pub fn profile(&self) -> &'static culprit_model::Profile {
        self.engine.spec()
    }

    /// Describe only the statement supplied by the diagnosis, under its admitted owner.
    pub fn query_handle_of<P, C, V, W>(
        &self,
        query: &culprit_model::workload::QueryStat<P, C, V, W>,
    ) -> crate::statement_handle::Handle {
        self.plan_rules.query_handle_of(query, self.engine.grammar())
    }

    pub fn statement_handle_of(&self, text: &str) -> crate::statement_handle::Handle {
        self.plan_rules.statement_handle_of(text, self.engine.grammar())
    }

    pub fn qualified_name(&self, parts: &[&str]) -> String {
        self.engine.dialect().qualified(parts).unwrap_or_else(|_| "…".to_owned())
    }

    pub fn create_index(
        &self,
        target: IndexTarget<'_>,
        keys: &[String],
        include: &[String],
        filter: Option<&str>,
    ) -> Option<culprit_model::AdviceSql> {
        target.create(ResolvedServer::open(self.server, self.engine).ok()?, keys, include, filter)
    }

    /// How the engine makes an index usable again that no query can use as it is.
    pub fn bring_back(&self, index: &IndexStat) -> Option<Fix> {
        let server = ResolvedServer::open(self.server, self.engine).ok()?;
        match (self.policy?.modify_existing_index)(&ExistingIndexChange::new(server, index, &[])) {
            ExistingIndexAdvice::Applicable(fix) => Some(fix),
            ExistingIndexAdvice::Refused(_) => None,
        }
    }

    pub fn setting_change(&self, name: &str, value: &culprit_model::SettingValue<'_>) -> SettingChange {
        crate::settings::setting_change(self.server, name, value, self.profile())
    }
}
