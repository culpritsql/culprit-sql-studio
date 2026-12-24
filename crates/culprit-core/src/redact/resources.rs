//! Same-row resource details retain role and measurements without publishing a physical member identifier.
use crate::ResourceSample;
use culprit_model::error::Result;

pub(super) fn redact(samples: Vec<ResourceSample>) -> Result<Vec<ResourceSample>> {
    culprit_model::redact::redact_resource_samples(samples)
}
