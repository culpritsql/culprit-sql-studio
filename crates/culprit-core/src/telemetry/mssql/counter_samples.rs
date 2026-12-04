//! SQL Server native counter-set sample payload and source qualification.
use super::*;

impl NativeCounterSet {
    pub fn is_valid_sample_payload(&self) -> bool {
        self.is_valid()
            && (!cpu_pool_candidate(self) || MssqlCpuPoolPoint::from_sample(self).is_ok())
            && (!cpu_history_candidate(self) || MssqlCpuHistoryPoint::from_sample(self).is_ok())
            && (!resource_governor_candidate(self)
                || crate::engines::native_spec_for_id(&crate::engine_ids::MSSQL)
                    .performance_counters()
                    .is_some_and(|profile| profile.validate(self).is_ok()))
            && (self.identity.qualifiers.get("kind").map(String::as_str) != Some(MSSQL_PROCESS_CPU_KIND)
                || MssqlProcessCpuPoint::from_sample(self).is_ok())
    }

    pub fn matches_sample_source(&self, source: &str) -> bool {
        if cpu_pool_candidate(self) {
            source == MSSQL_CPU_POOLS_SOURCE
        } else if cpu_history_candidate(self) {
            source == MSSQL_CPU_HISTORY_SOURCE
        } else if numa_node_candidate(self) {
            MssqlNumaNodePoint::from_sample(self).is_ok_and(|point| source == point.kind().source())
        } else if resource_governor_candidate(self) {
            source == crate::source_id::PERFORMANCE_COUNTERS
        } else if self.identity.qualifiers.get("kind").map(String::as_str) == Some(MSSQL_PROCESS_CPU_KIND) {
            source == crate::source_id::PROCESSOR_TOPOLOGY
        } else {
            self.is_valid_sample_payload()
        }
    }
}
