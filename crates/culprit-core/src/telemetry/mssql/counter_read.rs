//! Bind source-native counter families to the original collection envelope.
use crate::telemetry::{
    CollectionDescription, database_performance_sample_fits_source, numa_node_header_is_valid,
    resource_governor_fits_source,
};
use culprit_model::Result;
use culprit_model::native_counters::NativeCounterSet;
use culprit_mssql::resources::counter_samples::CounterReadBinding;
use culprit_protocol::ObservedSample;

impl CollectionDescription {
    pub(in crate::telemetry) fn accepts_unscoped_counter_set(
        &self,
        sample: &NativeCounterSet,
        observed: &ObservedSample<'_>,
    ) -> Result<bool> {
        let Some(binding) = CounterReadBinding::from_observation(sample, observed) else { return Ok(false) };
        Ok(match binding {
            CounterReadBinding::CpuPool(_) | CounterReadBinding::CpuHistory(_) => false,
            CounterReadBinding::NumaNode => numa_node_header_is_valid(self),
            CounterReadBinding::DatabasePerformance => database_performance_sample_fits_source(sample, self),
            CounterReadBinding::ResourceGovernor => resource_governor_fits_source(sample, self),
            CounterReadBinding::ProcessCpu(point) => point.fits(&self.snapshot_read_context()?),
            CounterReadBinding::Portable => true,
        })
    }
}
