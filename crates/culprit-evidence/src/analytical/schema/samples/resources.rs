//! A metric describes the subject exactly when its native scope matches the authenticated collection scope.
//! Verify the copied claim even when there is no separate native sample to compare.
use super::{ReadCell, Resource, cell};
use culprit_model::{
    MeasurementScope, Result,
    error_detail::DeliveryProblem,
    locate_error,
    resources::{ResourceMeasurement, ResourceMetricSample},
    time::canonical_time,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};

const DESCRIBES_SUBJECT: &str = "describes_subject";

impl Resource {
    pub fn from_measurement(
        sample: &ResourceMeasurement<impl Serialize>,
        scope: MeasurementScope,
        original: Option<&impl Serialize>,
    ) -> Result<Self> {
        Ok(Self {
            sample_at: cell(&sample.at)?,
            data_io_accounting: cell(&sample.data_io_accounting)?,
            replica_id: cell(&sample.replica_id)?,
            replica_role: cell(&sample.replica_role)?,
            metrics: Self::project_metrics(&sample.metrics, scope)?,
            native_sample: cell(&original)?,
        })
    }

    /// The binding verifies any native original against the decoded common columns.
    pub fn decode<Role: DeserializeOwned, Native: DeserializeOwned>(
        values: &Map<String, Value>,
        scope: MeasurementScope,
    ) -> Result<(ResourceMeasurement<Role>, Option<Native>)> {
        let fields = Self::read(values);
        let sample = ResourceMeasurement {
            at: canonical_time(fields.sample_at.text()?).map_err(|_| locate_error!(invalid()))?,
            replica_id: fields.replica_id.optional_text()?.map(str::to_owned),
            replica_role: fields.replica_role.decode()?,
            metrics: fields.verified_metrics(scope)?,
            data_io_accounting: fields.data_io_accounting.decode()?,
        };
        Ok((sample, fields.native_sample.decode()?))
    }

    fn project_metrics(metrics: &[ResourceMetricSample], scope: MeasurementScope) -> Result<Value> {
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
    fn verified_metrics(&self, scope: MeasurementScope) -> Result<Vec<ResourceMetricSample>> {
        self.metrics
            .value()?
            .as_array()
            .ok_or_else(|| locate_error!(invalid()))?
            .iter()
            .map(|value| {
                let metric = ResourceMetricSample::deserialize(value).map_err(|_| locate_error!(invalid()))?;
                if value.get(DESCRIBES_SUBJECT).and_then(Value::as_bool) != Some(metric.describes_subject(scope)) {
                    return Err(locate_error!(invalid(), "evidence.resource_sample.subject_matches_scope"));
                }
                Ok(metric)
            })
            .collect()
    }
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analytical::schema::ProjectedRow;
    use culprit_model::resources::{DataIoAccounting, ResourceLimitBasis, ResourceStatistic, ResourceUnit};

    #[test]
    fn portable_resource_projection_preserves_unknowns_and_rechecks_the_authenticated_scope() {
        let sample = ResourceMeasurement {
            at: "2020-01-01T06:00:15.000000000Z".into(),
            replica_id: None,
            replica_role: Some(json!({"role": "observed"})),
            data_io_accounting: DataIoAccounting::Unknown,
            metrics: vec![ResourceMetricSample {
                key: "cpu".into(),
                scope: MeasurementScope::Server,
                unit: ResourceUnit::Percent,
                statistic: ResourceStatistic::Mean,
                period_ms: None,
                limit_basis: ResourceLimitBasis::InstanceLimit,
                value: None,
            }],
        };
        let mut output = ProjectedRow::default();
        let scope = MeasurementScope::Database;
        Resource::from_measurement(&sample, scope, None::<&Value>).unwrap().append_to(&mut output).unwrap();
        let mut values = cell(&output).unwrap();
        assert_eq!(values["Metrics"][0][DESCRIBES_SUBJECT], false);
        let fields = values.as_object_mut().unwrap();
        let decoded = Resource::decode::<Value, Value>(fields, scope).unwrap();
        assert_eq!(decoded, (sample, None));
        assert!(Resource::decode::<Value, Value>(fields, MeasurementScope::Server).is_err());
        assert_eq!(fields.remove("NativeSample"), Some(Value::Null));
        assert!(Resource::decode::<Value, Value>(fields, scope).is_err());
    }
}
