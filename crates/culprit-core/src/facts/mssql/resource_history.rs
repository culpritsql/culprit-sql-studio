//! Publish native database and pool samples under the population that supplied their measurements.
use crate::telemetry::{DataIoAccounting, ResourceMeasurement};
use culprit_mssql::resources::history::ResourceHistorySample;

pub fn bind_resource_sample(sample: ResourceHistorySample) -> ResourceMeasurement {
    match sample {
        ResourceHistorySample::Database(sample) => super::database_resource_measurement(&sample),
        ResourceHistorySample::Pool(sample) => {
            let (at, metrics) = sample.into_parts();
            ResourceMeasurement {
                at,
                metrics,
                data_io_accounting: DataIoAccounting::Unknown,
                replica_id: None,
                replica_role: None,
            }
        }
    }
}
