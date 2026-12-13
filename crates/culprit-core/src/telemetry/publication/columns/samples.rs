//! Sample fields are taken from the admitted measurements, including explicit unknowns.
use super::cell;
use crate::telemetry::{ResourceSampleRecord, SettingObservation};
use culprit_evidence::analytical::schema::{ProjectedRow, samples};
use culprit_model::{Result, resources::ResourceMetricSample};
use culprit_protocol::CollectionTarget;
use serde_json::{Value, json};

pub(super) fn settings(row: &SettingObservation, output: &mut ProjectedRow) -> Result<()> {
    samples::Setting {
        native_source: cell(&row.source)?,
        setting_namespace: cell(&row.namespace)?,
        setting_name: cell(&row.name)?,
        measurement_scope: cell(&row.scope)?,
        setting_nature: cell(&row.nature)?,
        configured_value: cell(&row.value)?,
        active_value: cell(&row.value_in_use)?,
        secondary_value: cell(&row.value_for_secondary)?,
        native_unit: cell(&row.unit)?,
        native_context: cell(&row.native_context)?,
        native_value_source: cell(&row.native_source)?,
        pending_restart: cell(&row.pending_restart)?,
        native_is_default: cell(&row.native_is_default)?,
        default_value: cell(&row.default_value)?,
        default_source: cell(&row.default_source)?,
    }
    .append_to(output)
}

pub(super) fn resources(
    row: &ResourceSampleRecord,
    target: &CollectionTarget,
    output: &mut ProjectedRow,
) -> Result<()> {
    let sample = row.analytical_measurement();
    let native_sample = match row {
        ResourceSampleRecord::ManagedInstance(_) => cell(row)?,
        ResourceSampleRecord::Portable(_) => Value::Null,
    };
    samples::Resource {
        sample_at: cell(&sample.at)?,
        data_io_accounting: cell(&sample.data_io_accounting)?,
        replica_id: cell(&sample.replica_id)?,
        replica_role: cell(&sample.replica_role)?,
        metrics: resource_metrics(&sample.metrics, target)?,
        native_sample,
    }
    .append_to(output)
}

fn resource_metrics(metrics: &[ResourceMetricSample], target: &CollectionTarget) -> Result<Value> {
    let values = metrics
        .iter()
        .map(|metric| {
            let mut value = cell(metric)?;
            value["describes_subject"] = json!(metric.describes_subject(target.measurement_scope()));
            Ok(value)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Value::Array(values))
}
