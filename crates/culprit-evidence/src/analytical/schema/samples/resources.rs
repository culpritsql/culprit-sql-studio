//! A metric describes the subject exactly when its native scope matches the authenticated collection scope.
//! Verify the copied claim even when there is no separate native sample to compare.
use super::{ReadCell, Resource, cell};
use culprit_model::{
    MeasurementScope, Result, error_detail::DeliveryProblem, locate_error, resources::ResourceMetricSample,
};
use serde::Deserialize;
use serde_json::{Value, json};

const DESCRIBES_SUBJECT: &str = "describes_subject";

impl Resource {
    pub fn project_metrics(metrics: &[ResourceMetricSample], scope: MeasurementScope) -> Result<Value> {
        let values = metrics
            .iter()
            .map(|metric| {
                let mut value = cell(metric)?;
                value[DESCRIBES_SUBJECT] = json!(metric.describes_subject(scope));
                Ok(value)
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Value::Array(values))
    }
}

impl Resource<ReadCell<'_>> {
    pub fn verified_metrics(&self, scope: MeasurementScope) -> Result<Vec<ResourceMetricSample>> {
        self.metrics
            .value()?
            .as_array()
            .ok_or_else(|| locate_error!(invalid()))?
            .iter()
            .map(|value| {
                let metric = ResourceMetricSample::deserialize(value).map_err(|_| locate_error!(invalid()))?;
                if value.get(DESCRIBES_SUBJECT).and_then(Value::as_bool) != Some(metric.describes_subject(scope)) {
                    return Err(locate_error!(invalid(), "evidence.resource_sample.projection_matches_original"));
                }
                Ok(metric)
            })
            .collect()
    }
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
