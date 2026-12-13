//! Same-row resource details retain role and measurements without publishing a physical member identifier.
use crate::ResourceSample;
use culprit_model::StampLookup;
use culprit_model::{error::Result, error_detail::CollectionStop};

pub(super) fn redact(mut samples: Vec<ResourceSample>, lookup: &StampLookup<'_>) -> Result<Vec<ResourceSample>> {
    if samples.iter().any(|sample| !sample.has_consistent_measurement()) {
        return Err(CollectionStop::InvalidPage.error());
    }
    for sample in &mut samples {
        if let Some(measurement) = &mut sample.measurement {
            culprit_model::redact::redact_resource_measurement_fields(
                &mut measurement.replica_id,
                &mut measurement.metrics,
                lookup,
            );
        }
    }
    samples
        .iter()
        .all(ResourceSample::has_consistent_measurement)
        .then_some(samples)
        .ok_or_else(|| CollectionStop::InvalidPage.error())
}
