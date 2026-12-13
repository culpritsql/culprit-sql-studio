//! Preserve exact identity, units and native fragments across both analytical projection directions.
use super::{ProjectedRow, Runtime, StatementIdentity, Waits, cell};
use culprit_model::{
    Result,
    runtime_measurement::{NativeMeasurementKey, RuntimeMeasurement, RuntimeMetricUnit, WaitMeasurement},
};
use culprit_protocol::{DecodedProjection as Decoded, EvidenceGapReason};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};

fn identity(key: &NativeMeasurementKey, output: &mut ProjectedRow) -> Result<()> {
    StatementIdentity {
        native_row_id: cell(&key.native.id)?,
        native_dimensions: cell(&key.native.qualifiers)?,
        native_cohort: cell(&key.cohort)?,
        native_references: cell(&key.references)?,
        query_definition_id: cell(&key.references.query.as_ref().map(|reference| &reference.definition_id))?,
        plan_definition_id: cell(&key.references.plan.as_ref().map(|reference| &reference.definition_id))?,
    }
    .append_to(output)
}

impl Runtime {
    pub fn project(row: &RuntimeMeasurement<impl Serialize>, output: &mut ProjectedRow) -> Result<()> {
        identity(&row.key, output)?;
        Self {
            executions: cell(&row.executions)?,
            metrics: cell(&row.metrics)?,
            page_server_reads: cell(&row.page_server_reads)?,
            first_execution_at: cell(&row.first_execution_at)?,
            last_execution_at: cell(&row.last_execution_at)?,
        }
        .append_to(output)
    }

    pub fn decode<PageStatistics>(values: &Map<String, Value>) -> Result<Decoded<RuntimeMeasurement<PageStatistics>>>
    where
        RuntimeMeasurement<PageStatistics>: DeserializeOwned,
    {
        let row = Self::read(values);
        Ok(measurement(json!({
            "key": measurement_key(values)?,
            "executions": row.executions.value()?,
            "metrics": row.metrics.value()?,
            "page_server_reads": row.page_server_reads.value()?,
            "first_execution_at": row.first_execution_at.value()?,
            "last_execution_at": row.last_execution_at.value()?,
        })))
    }
}
impl Waits {
    pub fn project(row: &WaitMeasurement, output: &mut ProjectedRow) -> Result<()> {
        identity(&row.key, output)?;
        Self {
            wait_category: cell(&row.category)?,
            time_unit: cell(unit_name(row.unit))?,
            total_wait: cell(&row.total)?,
            average_wait: cell(&row.average)?,
            minimum_wait: cell(&row.minimum)?,
            maximum_wait: cell(&row.maximum)?,
            last_wait: cell(&row.last)?,
            wait_standard_deviation: cell(&row.standard_deviation)?,
            wait_category_description: cell(&row.category_description)?,
            execution_outcome_description: cell(&row.outcome_description)?,
        }
        .append_to(output)
    }

    pub fn decode(values: &Map<String, Value>) -> Result<Decoded<WaitMeasurement>> {
        let row = Self::read(values);
        Ok(measurement(json!({
            "key": measurement_key(values)?,
            "category": row.wait_category.value()?,
            "unit": {"kind": row.time_unit.text()?},
            "total": row.total_wait.value()?,
            "average": row.average_wait.value()?,
            "minimum": row.minimum_wait.value()?,
            "maximum": row.maximum_wait.value()?,
            "last": row.last_wait.value()?,
            "standard_deviation": row.wait_standard_deviation.value()?,
            "category_description": row.wait_category_description.value()?,
            "outcome_description": row.execution_outcome_description.value()?,
        })))
    }
}
fn unit_name(unit: RuntimeMetricUnit) -> &'static str {
    match unit {
        RuntimeMetricUnit::Picoseconds => "picoseconds",
        RuntimeMetricUnit::Nanoseconds => "nanoseconds",
        RuntimeMetricUnit::Microseconds => "microseconds",
        RuntimeMetricUnit::Milliseconds => "milliseconds",
        RuntimeMetricUnit::Seconds => "seconds",
        RuntimeMetricUnit::Count => "count",
        RuntimeMetricUnit::Bytes => "bytes",
        RuntimeMetricUnit::Pages { .. } => "pages",
        RuntimeMetricUnit::Ratio => "ratio",
    }
}

fn measurement_key(values: &Map<String, Value>) -> Result<Value> {
    let row = StatementIdentity::read(values);
    Ok(json!({
        "native": {"id": row.native_row_id.text()?, "qualifiers": row.native_dimensions.value()?},
        "references": row.native_references.value()?,
        "cohort": row.native_cohort.value()?,
    }))
}

fn measurement<T: DeserializeOwned>(data: Value) -> Decoded<T> {
    match serde_json::from_value(data) {
        Ok(value) => Decoded::Record(Box::new(value)),
        Err(_) => Decoded::Unavailable(EvidenceGapReason::NativeRepresentationRequired),
    }
}

#[cfg(test)]
mod tests;
