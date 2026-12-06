use super::*;
use culprit_mssql_knowledge::resources::pool::history::PoolResourceSample;

pub(super) fn project(row: &Rec, pricing: PoolPricing) -> Result<ResourceMeasurement> {
    let (at, metrics) = PoolResourceSample::decode(row, pricing)?.into_parts();
    // Pool statistics cannot establish a deployment or replica profile from the connected member.
    let sample = ResourceMeasurement {
        replica_role: None,
        data_io_accounting: DataIoAccounting::Unknown,
        at,
        replica_id: None,
        metrics,
    };
    sample.is_valid().then_some(sample).ok_or_else(invalid_data)
}
