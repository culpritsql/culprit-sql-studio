//! Host registrations for admitted analysis policies and native evidence.

// List only the policies the engine implements itself. Shared implementations
// and policies constructed for each request use explicit methods.
macro_rules! provide_policies {
    ($($selector:ident: $policy:ident),+ $(,)?) => {
        $(
            fn $selector(&self) -> &dyn $crate::engines::$policy {
                self
            }
        )+
    };
}
use provide_policies;

/// What this engine has nothing of its own for. Shared code then treats it like an engine Culprit has no code for.
macro_rules! decline_policies {
    ($($selector:ident: $policy:ident),+ $(,)?) => {
        $(
            fn $selector(&self) -> &dyn $crate::engines::$policy {
                &$crate::engines::native::Portable
            }
        )+
    };
}
use decline_policies;

pub(crate) mod cleanup;
pub(crate) mod counter_sets;
mod inputs;
#[cfg(test)]
mod lookup_observer;
pub(crate) mod mssql;
pub(crate) mod mysql;
mod native;
pub(crate) mod own_catalog;
mod own_policies;
pub(crate) mod place;
pub(crate) mod postgres;
pub(crate) mod replication;
mod statement_reports;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod value_admission_tests;
pub(crate) mod yugabyte;

pub(crate) use culprit_portable_roster::PlanView;
pub use inputs::{ResolvedReport, ResolvedSnapshot};
pub use native::{
    CommitLogIncreases, DigestEventComparer, NativeCachedPlans, NativeCheckEvidence, NativeChecks,
    NativeCommitPipeline, NativeDiagnosticInputs, NativeDigest, NativeDigestIndexes, NativeEngineSpec, NativeHistory,
    NativeIncidentReports, NativeOperationalPublication, NativePageSummarizer, NativePressure, NativeQueryHistory,
    NativeRequests, NativeRetainedSettings, NativeSamples, NativeScan, NativeSettings, NativeSnapshotRedaction,
    NativeSourceScope, NativeStatementCounters, PreparedSettings, RetainedJobContext, SharingGap, native_spec,
};
pub(crate) use native::{EngineEvidence, native_spec_for_id, recorded_capability_label};
pub use own_policies::own_policies;
pub(crate) use own_policies::{every_engine, owns_generic_section, permits_generic_section};
pub(crate) use statement_reports::{RankStatements, RetainedStatements, SavedCounters, statement_report};

/// Open registry of built-in engine plan-analysis and brief policies. Callers with out-of-tree engines
/// can extend this set with [`culprit_check_kit::engine_policy::AnalysisPolicies::with_entry`] or build their own.
pub fn builtin_analysis_policies() -> &'static culprit_check_kit::engine_policy::AnalysisPolicies {
    native::analysis_policies()
}

pub(crate) mod admission_ids {
    pub(crate) use culprit_portable_roster::engine_ids::CLICKHOUSE;
    pub(crate) use culprit_portable_roster::engine_ids::{MSSQL, MYSQL, POSTGRES};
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
