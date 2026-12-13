//! Validate source-native counter payloads before Core binds the row to its original read.

use super::numa_nodes::{MssqlNumaNodePoint, numa_node_candidate};
use super::performance::{database_performance_candidate, resource_governor_candidate};
use super::processor::{
    MSSQL_CPU_HISTORY_SOURCE, MSSQL_CPU_POOLS_SOURCE, MSSQL_PROCESS_CPU_KIND, MssqlCpuHistoryPoint, MssqlCpuPoolPoint,
    MssqlProcessCpuPoint, PROCESSOR_TOPOLOGY_SOURCE, cpu_history_candidate, cpu_pool_candidate,
};
use crate::resources::numa_nodes::NumaNodeRead;
use culprit_model::native_counters::NativeCounterSet;

pub fn counter_set_has_valid_payload(sample: &NativeCounterSet) -> bool {
    sample.is_valid()
        && (!cpu_pool_candidate(sample) || MssqlCpuPoolPoint::from_sample(sample).is_ok())
        && (!cpu_history_candidate(sample) || MssqlCpuHistoryPoint::from_sample(sample).is_ok())
        && (!resource_governor_candidate(sample) || super::performance::PROFILE.validate(sample).is_ok())
        && (sample.identity.qualifiers.get("kind").map(String::as_str) != Some(MSSQL_PROCESS_CPU_KIND)
            || MssqlProcessCpuPoint::from_sample(sample).is_ok())
}

pub fn counter_set_matches_source(sample: &NativeCounterSet, source: &str) -> bool {
    if cpu_pool_candidate(sample) {
        source == MSSQL_CPU_POOLS_SOURCE
    } else if cpu_history_candidate(sample) {
        source == MSSQL_CPU_HISTORY_SOURCE
    } else if numa_node_candidate(sample) {
        MssqlNumaNodePoint::from_sample(sample).is_ok_and(|point| source == point.kind().source())
    } else if resource_governor_candidate(sample) {
        source == crate::read_sources::resources::PERFORMANCE_COUNTERS.id
    } else if sample.identity.qualifiers.get("kind").map(String::as_str) == Some(MSSQL_PROCESS_CPU_KIND) {
        source == PROCESSOR_TOPOLOGY_SOURCE
    } else {
        counter_set_has_valid_payload(sample)
    }
}

/// Which original read can authorize this counter set when it has no enclosing native row scope.
pub enum CounterReadBinding {
    ProcessorProfile,
    NumaNode,
    DatabasePerformance,
    ResourceGovernor,
    ProcessCpu,
    Portable,
}

pub fn counter_read_binding(sample: &NativeCounterSet) -> CounterReadBinding {
    if cpu_pool_candidate(sample) || cpu_history_candidate(sample) {
        CounterReadBinding::ProcessorProfile
    } else if numa_node_candidate(sample) {
        CounterReadBinding::NumaNode
    } else if database_performance_candidate(sample) {
        CounterReadBinding::DatabasePerformance
    } else if resource_governor_candidate(sample) {
        CounterReadBinding::ResourceGovernor
    } else if sample.identity.qualifiers.get("kind").map(String::as_str) == Some(MSSQL_PROCESS_CPU_KIND) {
        CounterReadBinding::ProcessCpu
    } else {
        CounterReadBinding::Portable
    }
}
