//! Each background Query Store operation owns one bounded native connection.
use crate::{conn::Pool, read::ReadSession};
use culprit_model::{
    Result,
    error::{ReadInterval, StoppedRead},
};
use culprit_mssql_knowledge::query_store::reads::history::discovery::read;
use culprit_protocol::{
    TelemetryStream,
    collector_fleet::{IntervalDiscoveryPage, IntervalDiscoveryRequest},
    query_definitions::hydration::{BodyBatch, BodyKind, BodyRequest},
};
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
    let interval = ReadInterval { from: request.from.clone(), until: request.until.clone() };
    reader.finish_located(result, StoppedRead { interval: Some(interval), ..StoppedRead::ended() }).await
}

pub(crate) async fn read_bodies(
    pool: Arc<Pool>,
    host: &str,
    port: u16,
    request: &BodyRequest,
    profile: Option<culprit_read::NativeProfileGuard>,
) -> Result<BodyBatch> {
    let mut reader = ReadSession::collection_with_profile(pool, request.budget.clone(), profile)?;
    let result =
        culprit_mssql_knowledge::query_store::reads::history::read_bodies(&mut reader, host, port, request).await;
    let stream = request.versions.first().map(|version| match version.kind {
        BodyKind::Query => TelemetryStream::QueryDefinitions,
        BodyKind::Plan => TelemetryStream::PlanDefinitions,
    });
    let interval = ReadInterval { from: request.interval.from.clone(), until: request.interval.until.clone() };
    let asked = StoppedRead {
        stream: stream.as_ref().map(culprit_model::wire_name),
        interval: Some(interval),
        ..StoppedRead::ended()
    };
    let reads = reader.finish_located(result, asked).await?;
    let mut cost = culprit_protocol::read_metrics::ReadCost { statements: reader.queries(), ..Default::default() };
    if let Some(metrics) = reader.source_metrics() {
        cost.bytes = metrics.client.charged_bytes();
        if let Some(work) = metrics.session {
            work.charge(&request.owner, &mut cost);
        }
    }
    Ok(BodyBatch { reads, cost })
}

#[cfg(test)]
mod tests;
