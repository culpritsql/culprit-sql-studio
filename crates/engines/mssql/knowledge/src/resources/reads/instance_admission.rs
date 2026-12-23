//! Connected-instance optional-read safety. Queues/flags are native point facts, not Azure utilization,
//! database pressure grades, owner attribution or source-cost approval. The caller owns identity and shutdown.
pub use crate::resources::instance::pressure::InstancePressurePoint;
use crate::resources::instance::pressure::instance_pressure_sql;
use crate::session::{ReadError, ReadResult, SqlServerSession};
use culprit_protocol::CollectionStop;

pub async fn read_instance_pressure<R: SqlServerSession>(reader: &mut R) -> ReadResult<InstancePressurePoint> {
    let rows = reader.query(&instance_pressure_sql(), vec![], 1).await.map_err(|error| match error {
        ReadError::Stopped(CollectionStop::RowLimit) => ReadError::Stopped(CollectionStop::PressureUnavailable),
        error => error,
    })?;
    let [row] = rows.as_slice() else {
        return Err(ReadError::Stopped(CollectionStop::PressureUnavailable));
    };
    InstancePressurePoint::decode(row).map_err(ReadError::Stopped)
}
/// The source owner chooses the instance profile and retains shutdown; pressure inspection grants no source rights.
pub async fn admit_instance_resources<R: SqlServerSession>(reader: &mut R) -> ReadResult<()> {
    let point: InstancePressurePoint = read_instance_pressure(reader).await?;
    point.admit().map_err(ReadError::Stopped)
}

#[cfg(test)]
mod tests;
