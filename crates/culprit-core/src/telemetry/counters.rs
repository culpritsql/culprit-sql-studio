//! A native scalar counter carries its meaning separately from its name and current value.
use super::*;
mod mssql;
#[cfg(test)]
mod ratios;
#[cfg(test)]
mod schedulers;
pub use culprit_mssql::resources::MSSQL_SCHEDULER_OBJECT;
pub use culprit_mssql::resources::native_fields::{
    MssqlNativeField, MssqlNativeFieldKind, MssqlNativeFieldRoster, MssqlNativeFieldValue,
};
pub use culprit_mssql::resources::schedulers::{
    MAX_MSSQL_SCHEDULERS, MSSQL_SCHEDULER_FIELDS, MssqlSchedulerPoint, scheduler_candidate,
};
pub use mssql::{
    MAX_MSSQL_CPU_OBSERVATIONS, MAX_MSSQL_CPU_POOLS, MAX_MSSQL_PROCESSOR_OBSERVATIONS, MSSQL_CPU_HISTORY_KIND,
    MSSQL_CPU_HISTORY_OBJECT, MSSQL_CPU_HISTORY_SOURCE, MSSQL_CPU_NODES_SOURCE, MSSQL_CPU_POOL_KIND,
    MSSQL_CPU_POOL_OBJECT, MSSQL_CPU_POOLS_SOURCE, MSSQL_CPU_PROFILE_SOURCE, MSSQL_MEMORY_NODES_SOURCE,
    MSSQL_NUMA_NODES_SOURCE, MSSQL_PROCESS_CPU_COUNTERS, MSSQL_PROCESS_CPU_KIND, MSSQL_PROCESS_CPU_OBJECT,
    MssqlCpuHistoryPoint, MssqlCpuPoolPoint, MssqlNumaNodeKind, MssqlNumaNodePoint, MssqlProcessCpuPoint,
    cpu_history_candidate, cpu_pool_candidate, cpu_profile_header_is_valid, cpu_profile_observation_fits,
    numa_node_candidate, numa_node_header_is_valid,
};

pub use culprit_model::native_counters::{
    CounterNature, CounterRatioGap, CounterRatioIssue, CounterRatioKind, CounterRatioSupport, CounterUnit,
    MAX_NATIVE_COUNTERS, NativeCounterRatio, NativeCounterSample, NativeCounterSet,
};
