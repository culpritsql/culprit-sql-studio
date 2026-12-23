use culprit_model::{
    Engine, Environment, ServerInfo, SettingChange, UtcInstant,
    sql::scanner::{RawSpan, ScanOptions, scan_spans},
};

use crate::{Scan, Tense, evidence::RateBasis};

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
    plan_rules: &'static crate::engine_policy::PlanAnalysisPolicy,
    rate_basis: RateBasis,
    tense: Tense,
}

pub struct IndexTarget<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub kind: Option<&'a str>,
}

impl<'s> Wording<'s> {
    pub(crate) fn for_decision(scan: &Scan<'s>, rate_basis: RateBasis, tense: Tense) -> Self {
        Self {
            server: scan.server(),
            environment: scan.environment(),
            taken_at: scan.taken_at(),
            engine: scan.engine(),
            plan_rules: scan.plan_rules(),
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

    pub fn quote_identifier(&self, name: &str) -> String {
        self.engine.dialect().quote(name).unwrap_or_else(|_| "…".to_owned())
    }

    pub fn qualified_name(&self, parts: &[&str]) -> String {
        self.engine.dialect().qualified(parts).unwrap_or_else(|_| "…".to_owned())
    }

    /// The first unquoted word after leading trivia, using the admitted SQL grammar.
    pub fn first_statement_word<'a>(&self, sql: &'a str) -> Option<&'a str> {
        let mut word = None;
        scan_spans(sql, ScanOptions::for_fingerprint(self.engine.grammar()), |span| match span {
            RawSpan::Whitespace(_) | RawSpan::LineComment { .. } | RawSpan::BlockComment { closed: true, .. } => true,
            RawSpan::Word(raw) => {
                word = Some(raw);
                false
            }
            _ => false,
        });
        word
    }

    pub fn create_index(
        &self,
        target: IndexTarget<'_>,
        keys: &[String],
        include: &[String],
        filter: Option<&str>,
    ) -> Option<culprit_model::AdviceSql> {
        target.create(culprit_model::ResolvedServer::open(self.server, self.engine).ok()?, keys, include, filter)
    }

    pub fn setting_change(&self, name: &str, value: &culprit_model::SettingValue<'_>) -> SettingChange {
        crate::settings::setting_change(self.server, name, value, self.profile())
    }
}
