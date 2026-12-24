//! Compiler admission is shared resource-pool context. A request can hold an earlier gate while waiting for another;
//! neither active counts across gates nor retained per-query memory peaks establish simultaneous allocations.
use crate::request_work::compiler::{GATEWAY_SQL, Gateway, MAX_COMPILER_GATEWAYS, decode_gateways};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;
use culprit_protocol::CollectionStop;

pub async fn read<R: SqlServerSession>(reader: &mut R, limit: usize) -> Result<Vec<Gateway>> {
    let limit = limit.min(MAX_COMPILER_GATEWAYS);
    if limit == 0 {
        return Err(CollectionStop::RowLimit.error());
    }
    let rows = reader
        .query(GATEWAY_SQL, vec![SqlParameter::Integer((limit + 1) as i64)], limit + 1)
        .await
        .map_err(ReadError::into_error)?;
    if rows.len() > limit {
        return Err(CollectionStop::RowLimit.error());
    }
    decode_gateways(rows.iter())
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(test)]
mod tests;
