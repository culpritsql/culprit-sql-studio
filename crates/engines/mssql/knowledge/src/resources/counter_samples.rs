//! Validate source-native counter payloads before Core binds the row to its original read.

use super::numa_nodes::{MssqlNumaNodePoint, numa_node_candidate};
use super::performance::{database_performance_candidate, resource_governor_candidate};
use super::processor::{
    MSSQL_CPU_HISTORY_SOURCE, MSSQL_CPU_POOLS_SOURCE, MssqlCpuHistoryPoint, MssqlCpuPoolPoint, MssqlProcessCpuPoint,
    PROCESSOR_TOPOLOGY_SOURCE, cpu_history_candidate, cpu_pool_candidate, process_cpu_candidate,
};
use crate::resources::numa_nodes::NumaNodeRead;
use culprit_model::native_counters::NativeCounterSet;

fn counter_set_has_valid_payload(sample: &NativeCounterSet) -> bool {
    sample.is_valid()
        && (!cpu_pool_candidate(sample) || MssqlCpuPoolPoint::from_sample(sample).is_ok())
        && (!cpu_history_candidate(sample) || MssqlCpuHistoryPoint::from_sample(sample).is_ok())
        && (!resource_governor_candidate(sample) || super::performance::PROFILE.validate(sample).is_ok())
        && (!process_cpu_candidate(sample) || MssqlProcessCpuPoint::from_sample(sample).is_ok())
}

pub fn counter_set_matches_source(sample: &NativeCounterSet, source: &str) -> bool {
    if !counter_set_has_valid_payload(sample) {
        return false;
    }
    if cpu_pool_candidate(sample) {
        source == MSSQL_CPU_POOLS_SOURCE
    } else if cpu_history_candidate(sample) {
        source == MSSQL_CPU_HISTORY_SOURCE
    } else if numa_node_candidate(sample) {
        MssqlNumaNodePoint::from_sample(sample).is_ok_and(|point| source == point.kind().source())
    } else if resource_governor_candidate(sample) {
        source == crate::read_sources::resources::PERFORMANCE_COUNTERS.id
    } else if process_cpu_candidate(sample) {
        source == PROCESSOR_TOPOLOGY_SOURCE
    } else {
        true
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
    } else if process_cpu_candidate(sample) {
        CounterReadBinding::ProcessCpu
    } else {
        CounterReadBinding::Portable
    }
}
