//! Connected-instance optional-read safety. Queues/flags are native point facts, not Azure utilization,
//! database pressure grades, owner attribution or source-cost approval. The caller owns identity and shutdown.
use super::admission::{unless_it_goes_anyway, without_sample};
pub use crate::resources::instance::pressure::InstancePressurePoint;
use crate::resources::instance::pressure::instance_pressure_sql;
use crate::session::{ReadResult, SqlServerSession};
use culprit_model::MeasurementScope::Server;
use culprit_protocol::CollectionStop;

pub async fn read_instance_pressure<R: SqlServerSession>(reader: &mut R) -> ReadResult<InstancePressurePoint> {
    let rows = reader.query(&instance_pressure_sql(), vec![], 1).await.map_err(|error| match error.stop() {
        Some(CollectionStop::RowLimit) => without_sample(Server, None),
        _ => error,
    })?;
    let [row] = rows.as_slice() else {
        return Err(without_sample(Server, None));
    };
    InstancePressurePoint::decode(row).map_err(|_| without_sample(Server, None))
}
/// The source owner chooses the instance profile and retains shutdown; pressure inspection grants no source rights.
pub async fn admit_instance_resources<R: SqlServerSession>(reader: &mut R) -> ReadResult<()> {
    let checked = match read_instance_pressure(reader).await {
        Ok(point) => point.check(reader.declared_use()).report_to(reader),
        Err(error) => Err(error),
    };
    unless_it_goes_anyway(reader, checked)
}

#[cfg(test)]
mod tests;
