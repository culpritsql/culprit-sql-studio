//! Bind the native CPU profile to the host snapshot envelope.

use crate::telemetry::{CounterNature, CounterUnit, MeasurementValue, NativeCounterSet};
use culprit_model::valid_digest;
use culprit_protocol::{CollectionStop, NativeReadContext, canonical_time};
mod native;
pub use culprit_mssql::resources::processor::{
    MAX_MSSQL_CPU_OBSERVATIONS, MAX_MSSQL_CPU_POOLS, MAX_MSSQL_PROCESSOR_OBSERVATIONS, MSSQL_CPU_HISTORY_KIND,
    MSSQL_CPU_HISTORY_OBJECT, MSSQL_CPU_HISTORY_SOURCE, MSSQL_CPU_POOL_KIND, MSSQL_CPU_POOL_OBJECT,
    MSSQL_CPU_POOLS_SOURCE, MSSQL_CPU_PROFILE_SOURCE, MSSQL_PROCESS_CPU_COUNTERS, MSSQL_PROCESS_CPU_KIND,
    MSSQL_PROCESS_CPU_OBJECT, MssqlCpuHistoryPoint, MssqlCpuPoolPoint, MssqlProcessCpuPoint, cpu_history_candidate,
    cpu_pool_candidate,
};
pub use native::{cpu_profile_header_is_valid, cpu_profile_observation_fits};

#[cfg(test)]
mod tests;
