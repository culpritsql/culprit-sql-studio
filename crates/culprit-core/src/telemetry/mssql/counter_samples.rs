//! SQL Server native counter-set sample payload and source qualification.
use super::{
    MSSQL_PROCESS_CPU_KIND, MssqlNumaNodePoint, MssqlProcessCpuPoint, NativeCounterSet, cpu_history_candidate,
    cpu_pool_candidate, numa_node_candidate, resource_governor_candidate,
};
use crate::telemetry::{MSSQL_CPU_HISTORY_SOURCE, MSSQL_CPU_POOLS_SOURCE, MssqlCpuHistoryPoint, MssqlCpuPoolPoint};

pub(crate) fn counter_set_has_valid_payload(sample: &NativeCounterSet) -> bool {
    sample.is_valid()
        && (!cpu_pool_candidate(sample) || MssqlCpuPoolPoint::from_sample(sample).is_ok())
        && (!cpu_history_candidate(sample) || MssqlCpuHistoryPoint::from_sample(sample).is_ok())
        && (!resource_governor_candidate(sample)
            || culprit_mssql::resources::performance::PROFILE.validate(sample).is_ok())
        && (sample.identity.qualifiers.get("kind").map(String::as_str) != Some(MSSQL_PROCESS_CPU_KIND)
            || MssqlProcessCpuPoint::from_sample(sample).is_ok())
}

pub(crate) fn counter_set_matches_source(sample: &NativeCounterSet, source: &str) -> bool {
    if cpu_pool_candidate(sample) {
        source == MSSQL_CPU_POOLS_SOURCE
    } else if cpu_history_candidate(sample) {
        source == MSSQL_CPU_HISTORY_SOURCE
    } else if numa_node_candidate(sample) {
        MssqlNumaNodePoint::from_sample(sample).is_ok_and(|point| source == point.kind().source())
    } else if resource_governor_candidate(sample) {
        source == crate::source_id::PERFORMANCE_COUNTERS
    } else if sample.identity.qualifiers.get("kind").map(String::as_str) == Some(MSSQL_PROCESS_CPU_KIND) {
        source == crate::source_id::PROCESSOR_TOPOLOGY
    } else {
        counter_set_has_valid_payload(sample)
    }
}
