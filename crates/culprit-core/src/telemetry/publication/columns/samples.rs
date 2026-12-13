//! Sample fields are taken from the admitted measurements, including explicit unknowns.
use super::cell;
use crate::telemetry::ResourceSampleRecord;
use culprit_evidence::analytical::schema::{ProjectedRow, samples};
use culprit_model::Result;
use culprit_protocol::CollectionTarget;
use serde_json::Value;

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
        metrics: samples::Resource::project_metrics(&sample.metrics, target.measurement_scope())?,
        native_sample,
    }
    .append_to(output)
}
