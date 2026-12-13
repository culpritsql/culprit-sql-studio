//! Settle the one-shot interactive resource snapshot before returning a pooled connection.
mod admission;
#[cfg(test)]
mod instance_admission;
pub(crate) mod managed_instance;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod pool;
#[cfg(test)]
use crate::read::Parameter;
use crate::{
    conn::Pool,
    read::{NativeRead, ReadError, ReadSession},
};
pub(crate) use admission::admit_resources;
use culprit_model::Result;
#[cfg(test)]
use culprit_model::resources::DataIoAccounting;
pub(crate) use culprit_mssql_knowledge::resources::reads::history::*;
pub(crate) use culprit_mssql_knowledge::resources::reads::instance_admission::admit_instance_resources;
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::resources::reads::instance_admission::{
    InstancePressurePoint, read_instance_pressure,
};
#[cfg(test)]
use culprit_mssql_knowledge::resources::reads::{latest, sql};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use std::sync::Arc;
const SNAPSHOT_RESOURCE_TIMEOUT_MS: u32 = 10_000;

/// The snapshot owns this read until confirmed completion; successful connections return to the statistics pool.
pub(crate) async fn snapshot(pool: Arc<Pool>) -> Result<Vec<Sample>> {
    let budget = CollectionBudget {
        max_queries: 1,
        max_snapshot_rows: MAX_RETAINED_SAMPLES,
        total_timeout_ms: SNAPSHOT_RESOURCE_TIMEOUT_MS,
        ..CollectionBudget::default()
    };
    let mut io = ReadSession::new(pool, budget);
    snapshot_from(&mut io).await
}
async fn snapshot_from<R: NativeRead>(io: &mut R) -> Result<Vec<Sample>> {
    let result = retained(io).await.map_err(ReadError::into_error);
    if io.close().await == SourceShutdown::Unconfirmed {
        return Err(CollectionStop::CancellationUnconfirmed.error());
    }
    result
}
#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod test_support;
