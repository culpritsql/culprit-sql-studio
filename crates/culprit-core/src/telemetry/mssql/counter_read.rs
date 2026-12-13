//! Bind source-native counter families to the original collection envelope.
use crate::telemetry::{
    CollectionDescription, database_performance_sample_fits_source, numa_node_header_is_valid,
    resource_governor_fits_source,
};
use culprit_model::Result;
use culprit_model::native_counters::NativeCounterSet;
use culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS;
use culprit_mssql::resources::{
    counter_samples::{CounterReadBinding, counter_read_binding},
    numa_nodes::{MssqlNumaNodePoint, NumaNodeRead},
    processor::{MssqlProcessCpuPoint, PROCESSOR_TOPOLOGY_SOURCE},
};

impl CollectionDescription {
    pub(in crate::telemetry) fn accepts_unscoped_counter_set(
        &self,
        sample: &NativeCounterSet,
        source: &str,
    ) -> Result<bool> {
        Ok(match counter_read_binding(sample) {
            CounterReadBinding::ProcessorProfile => false,
            CounterReadBinding::NumaNode => {
                numa_node_header_is_valid(self)
                    && MssqlNumaNodePoint::from_sample(sample).is_ok_and(|point| source == point.kind().source())
            }
            CounterReadBinding::DatabasePerformance => database_performance_sample_fits_source(sample, self),
            CounterReadBinding::ResourceGovernor => {
                source == PERFORMANCE_COUNTERS.id && resource_governor_fits_source(sample, self)
            }
            CounterReadBinding::ProcessCpu => {
                source == PROCESSOR_TOPOLOGY_SOURCE
                    && MssqlProcessCpuPoint::from_original(sample, &self.snapshot_read_context()?).is_ok()
            }
            CounterReadBinding::Portable => true,
        })
    }
}
