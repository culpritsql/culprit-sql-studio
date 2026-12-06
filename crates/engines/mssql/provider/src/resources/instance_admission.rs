//! Connected-instance optional-read safety. Queues/flags are native point facts, not Azure utilization,
//! database pressure grades, owner attribution or source-cost approval. The caller owns identity and shutdown.
use crate::read::{NativeRead, ReadError, ReadResult};
pub(crate) use culprit_mssql_knowledge::resources::instance::pressure::InstancePressurePoint;
use culprit_mssql_knowledge::resources::instance::pressure::instance_pressure_sql;
use culprit_protocol::CollectionStop;

#[cfg(test)]
mod tests;

pub(crate) async fn read_instance_pressure<R: NativeRead>(reader: &mut R) -> ReadResult<InstancePressurePoint> {
    let rows = reader.query(&instance_pressure_sql(), vec![], 1).await.map_err(|error| match error {
        ReadError::Stopped(CollectionStop::RowLimit) => ReadError::Stopped(CollectionStop::PressureUnavailable),
        error => error,
    })?;
    let [row] = rows.as_slice() else {
        return Err(ReadError::Stopped(CollectionStop::PressureUnavailable));
    };
    InstancePressurePoint::decode(row).map_err(ReadError::Stopped)
}
