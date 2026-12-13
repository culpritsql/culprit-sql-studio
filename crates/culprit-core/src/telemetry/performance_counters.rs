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

#[cfg(test)]
mod tests;
