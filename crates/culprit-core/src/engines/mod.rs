//! Host registrations for admitted analysis policies and native evidence.

use culprit_model::key;

pub(crate) mod clickhouse;
pub(crate) use clickhouse::CLICKHOUSE_OPERATIONAL_READ;
mod inputs;
#[cfg(test)]
mod lookup_observer;
pub(crate) mod mssql;
pub(crate) mod mysql;
mod native;
pub(crate) mod postgres;
pub(crate) mod sqlite;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod value_admission_tests;
pub(crate) mod yugabyte;

pub(crate) use culprit_portable_roster::PlanView;
pub use inputs::{ResolvedReport, ResolvedSnapshot};
// Host fixture composition uses the owner’s production statement identity.
pub(crate) use native::native_spec_for_id;
pub use native::recorded_capability_label;
pub use native::{NativeEngineSpec, native_spec};

/// Native projection for a plain snapshot that does not carry a settings-format header.
pub type PlainSettingProjection =
    fn(&culprit_protocol::settings::SettingObservation) -> Option<culprit_model::catalog::Setting>;

static BUILTIN_ANALYSIS_POLICIES: std::sync::OnceLock<culprit_check_kit::engine_policy::AnalysisPolicies> =
    std::sync::OnceLock::new();

/// Open registry of built-in engine plan-analysis and brief policies. Callers with out-of-tree engines
/// can extend this set with [`culprit_check_kit::engine_policy::AnalysisPolicies::with_entry`] or build their own.
pub fn builtin_analysis_policies() -> &'static culprit_check_kit::engine_policy::AnalysisPolicies {
    BUILTIN_ANALYSIS_POLICIES.get_or_init(|| {
        culprit_check_kit::engine_policy::AnalysisPolicies::new([
            &mssql::ANALYSIS_POLICY as &'static dyn culprit_check_kit::engine_policy::EngineAnalysisPolicyProvider,
            &postgres::ANALYSIS_POLICY,
            &yugabyte::ANALYSIS_POLICY,
            &mysql::ANALYSIS_POLICY,
            &sqlite::ANALYSIS_POLICY,
            &clickhouse::ANALYSIS_POLICY,
        ])
        .expect("built-in engine analysis policies must have unique ids")
    })
}

pub(crate) mod admission_ids {
    pub(crate) use culprit_portable_roster::engine_ids::CLICKHOUSE;
    pub(crate) use culprit_portable_roster::engine_ids::{MSSQL, MYSQL, POSTGRES, YUGABYTE};
}

/// The owner's portable profile for code that is already inside a native boundary.
pub(crate) mod native_policy {
    pub(crate) fn mssql() -> &'static culprit_model::Profile {
        &culprit_mssql_portable::PROFILE
    }
}

/// Native presentations receive the snapshot, its measurements and findings together.
/// Core constructs this input only from the report's admitted engine.
#[non_exhaustive]
pub struct OperationalDashboard<'a> {
    pub source: &'a crate::ResolvedSnapshot<'a>,
    pub readings: culprit_checks::views::dashboard::evidence::DashboardReadings<'a>,
    pub findings: culprit_checks::views::dashboard::evidence::DashboardFindings<'a>,
}
