//! Each background Query Store operation owns one bounded native connection.
use crate::{conn::Pool, read::ReadSession};
use culprit_model::Result;
use culprit_mssql_knowledge::query_store::reads::history::discovery::read;
use culprit_protocol::collector_fleet::{IntervalDiscoveryPage, IntervalDiscoveryRequest};
use std::sync::Arc;
pub(crate) async fn discover(
    pool: Arc<Pool>,
    host: &str,
    port: u16,
    request: &IntervalDiscoveryRequest,
    profile: Option<culprit_read::NativeProfileGuard>,
) -> Result<IntervalDiscoveryPage> {
    let mut reader = ReadSession::collection_with_profile(pool, request.budget.clone(), profile)?;
    let result = read(&mut reader, host, port, request).await;
    reader.finish(result).await
}

pub(crate) async fn read_bodies(
    pool: Arc<Pool>,
    host: &str,
    port: u16,
    request: &culprit_protocol::query_definitions::hydration::BodyRequest,
    profile: Option<culprit_read::NativeProfileGuard>,
) -> Result<culprit_protocol::query_definitions::hydration::BodyBatch> {
    let mut reader = ReadSession::collection_with_profile(pool, request.budget.clone(), profile)?;
    let result =
        culprit_mssql_knowledge::query_store::reads::history::read_bodies(&mut reader, host, port, request).await;
    let reads = reader.finish(result).await?;
    let mut cost = culprit_protocol::read_metrics::ReadCost { statements: reader.queries(), ..Default::default() };
    if let Some(metrics) = reader.source_metrics() {
        cost.bytes = metrics.client.charged_bytes();
        if let Some(work) = metrics.session {
            work.charge(&request.owner, &mut cost);
        }
    }
    Ok(culprit_protocol::query_definitions::hydration::BodyBatch { reads, cost })
}

#[cfg(test)]
mod tests;
