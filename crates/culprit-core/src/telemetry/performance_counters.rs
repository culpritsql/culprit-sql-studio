//! Backend-native counter vocabulary and selection live once; a name never substitutes for its native type.
#[cfg(test)]
export_bindings!(RecordedPerformanceCounters,);

use super::{CapturedOperationalRead, Deserialize, Serialize, TS};
mod mssql;
pub use mssql::{
    database_performance_context, database_performance_header_is_valid, database_performance_sample_fits_source,
    resource_governor_fits_source,
};

/// A saved scan retains the indivisible original or an explicit population-specific evidence gap.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub enum RecordedPerformanceCounters {
    Captured { read: Box<CapturedOperationalRead> },
    Unavailable { reason: culprit_model::i18n::Message },
}

pub use culprit_mssql::resources::performance::{
    DATABASE_PERFORMANCE_COUNTER_PROFILE, DATABASE_PERFORMANCE_NAME_PROPERTY, DATABASE_PERFORMANCE_NAME_UNITS,
    MSSQL_COMMON_COUNTER_PROFILE, MSSQL_RESOURCE_GOVERNOR_COUNTER_KIND, MSSQL_RESOURCE_GOVERNOR_COUNTER_PROFILE,
    MSSQL_RESOURCE_GOVERNOR_REQUEST_PROPERTY, MssqlResourceGovernorCounterContext, MssqlResourceGovernorCounterSet,
    PERFORMANCE_COUNTER_CLOCK_PROPERTY, PERFORMANCE_COUNTER_PROFILE, PERFORMANCE_COUNTER_PROFILE_PROPERTY,
    PERFORMANCE_COUNTER_ROWS_PROPERTY, PERFORMANCE_COUNTER_WITHHELD_PROPERTY, PerformanceCounterFamily,
    PerformanceCounterInstances, PerformanceCounterProfile, PerformanceCounterSpec, database_performance_candidate,
    database_performance_name_is_admissible, resource_governor_candidate, resource_governor_counter_set,
    resource_governor_requested_rows, validate_database_performance_identity,
};

#[cfg(test)]
mod tests;
