//! Bind source-native counter families to the original collection envelope.
use crate::telemetry::{
    CollectionDescription, SnapshotDataset, database_performance_sample_fits_source, numa_node_header_is_valid,
    resource_governor_fits_source,
};
use culprit_model::native_counters::NativeCounterSet;
use culprit_model::{ObservationBounds, Result};
use culprit_mssql::resources::counter_samples::CounterReadBinding;
use culprit_protocol::ObservedSample;

impl CollectionDescription {
    pub(crate) fn accepts_unscoped_counter_set(
        &self,
        sample: &NativeCounterSet,
        observed: &ObservedSample<'_>,
    ) -> Result<bool> {
        if self.target.engine() != culprit_mssql::ID {
            return Ok(false);
        }
        let Some(binding) = CounterReadBinding::from_observation(sample, observed) else { return Ok(false) };
        Ok(match binding {
            CounterReadBinding::CpuPool(_) | CounterReadBinding::CpuHistory(_) => false,
            CounterReadBinding::NumaNode => numa_node_header_is_valid(self),
            CounterReadBinding::DatabasePerformance => database_performance_sample_fits_source(sample, self),
            CounterReadBinding::ResourceGovernor => resource_governor_fits_source(sample, self),
            CounterReadBinding::InstancePerformance => instance_performance_fits_source(sample, self),
            CounterReadBinding::ProcessCpu(point) => point.fits(&self.snapshot_read_context()?),
            CounterReadBinding::Portable => true,
        })
    }
}

fn instance_performance_fits_source(sample: &NativeCounterSet, source: &CollectionDescription) -> bool {
    if source.observation.snapshot_dataset() != Some(SnapshotDataset::Operational) {
        return false;
    }
    let profile = &culprit_mssql::resources::performance::PROFILE;
    let Ok(observed_at) = profile.observed_at(sample) else { return false };
    let Some(snapshot) = source.observation.snapshot() else { return true };
    let Some(bounds) = ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until) else {
        return false;
    };
    observed_at.is_none_or(|at| bounds.contains(at))
        && sample.ratios.iter().all(|ratio| ratio.observed_at.as_deref().is_none_or(|at| bounds.contains(at)))
}
