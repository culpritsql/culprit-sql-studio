//! Host registrations for admitted analysis policies and native evidence.

pub(crate) mod cached_statement;
pub(crate) mod cleanup;
pub(crate) mod counter_sets;
pub(crate) mod diagnostic_inputs;
pub(crate) mod evidence;
pub(crate) mod incidents;
mod inputs;
#[cfg(test)]
mod lookup_observer;
pub(crate) mod machines;
pub mod own_catalog;
mod own_policies;
#[cfg_attr(
    not(engine_answers = "every"),
    expect(dead_code, reason = "The generic native adapter has no callers in a host without native engines.")
)]
pub(crate) mod place;
pub(crate) mod pressure;
pub(crate) mod promised_rows;
pub(crate) mod publication;
pub(crate) mod remote_reads;
pub(crate) mod replication;
pub(crate) mod settings;
pub(crate) mod signals;
mod statement_reports;
pub(crate) mod statements;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod value_admission_tests;
pub(crate) mod wait_counters;
pub(crate) mod waits;

pub(crate) use culprit_portable_roster::PlanView;
pub use inputs::{ResolvedReport, ResolvedSnapshot};
pub use own_policies::own_policies;
pub(crate) use own_policies::{every_engine, owns_generic_section, permits_generic_section};
pub(crate) use statement_reports::{RankStatements, RetainedStatements, SavedCounters, statement_report};

/// Open registry of built-in engine plan-analysis and brief policies. Callers with out-of-tree engines
/// can extend this set with [`culprit_check_kit::engine_policy::AnalysisPolicies::with_entry`] or build their own.
pub fn builtin_analysis_policies() -> &'static culprit_check_kit::engine_policy::AnalysisPolicies {
    own_policies::analysis_policies()
}

/// Native presentations receive the snapshot, its measurements and findings together.
/// Core constructs this input only from the report's admitted engine.
#[non_exhaustive]
pub struct OperationalDashboard<'a> {
    pub source: &'a crate::ResolvedSnapshot<'a>,
    pub readings: culprit_checks::views::dashboard::evidence::DashboardReadings<'a>,
    pub findings: culprit_checks::views::dashboard::evidence::DashboardFindings<'a>,
}

impl OperationalDashboard<'_> {
    /// The tiles that every scan can fill, and those that its engine fills instead.
    pub(crate) fn tiles(&self) -> culprit_checks::views::dashboard::health::OperationalTiles {
        let engine = self.source.engine().id();
        let policy = own_policies(&engine).dashboard.as_ref();
        let shared = self
            .readings
            .tiles(&self.findings, policy.unwrap_or(&culprit_check_kit::own_policies::DashboardPolicy::UNREADABLE));
        match place::engine_of(&engine) {
            Some(own) => shared.with_own(&self.findings, own.tiles(self)),
            None => shared,
        }
    }
}
