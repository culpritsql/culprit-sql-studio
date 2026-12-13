use culprit_core::telemetry::{CollectionRequest, ReadWorkMetrics};
use culprit_model::{error::Result, error_detail::CollectionStop};
use culprit_mysql_provider::native_test_support::CancellationWitness;
use culprit_protocol::{SourceShutdown, connection::ConnectionSpec};

pub(crate) fn cancellation_receipt(witness: CancellationWitness) -> serde_json::Value {
    serde_json::json!({
        "timeout_queries": witness.timeout_queries,
        "timeout_metrics": ReadWorkMetrics::from(witness.timeout_metrics),
        "caller_retirement_queries": witness.caller_retirement_queries,
        "caller_retirement_metrics": ReadWorkMetrics::from(witness.caller_retirement_metrics),
        "exact_original_observed": witness.exact_original_observed,
        "oracle_queries": witness.oracle_queries,
        "oracle_query_cap": witness.oracle_query_cap,
    })
}

pub(crate) async fn strict_refusal(
    spec: &ConnectionSpec,
    request: &CollectionRequest,
    limit: u32,
) -> Result<ReadWorkMetrics> {
    let mut request = request.clone();
    request.budget.max_queries = limit;
    let provider = crate::registry::registration(culprit_portable_roster::engine_ids::MYSQL)?.open(spec)?;
    let mut source = provider
        .as_telemetry()
        .ok_or_else(invalid)?
        .telemetry_source(culprit_core::TelemetryRequest::Ordinary(&request))?;
    let result = source.describe().await;
    let queries = source.query_count();
    let settled = source.close().await;
    let metrics = source.read_metrics().ok_or_else(invalid)?;
    if result.err().is_none_or(|error| CollectionStop::from_error(&error) != CollectionStop::QueryLimit)
        || queries != limit
        || settled != SourceShutdown::Quiescent
        || source.query_count() != queries
        || !metrics.is_valid()
        || metrics.has_unconfirmed_work()
    {
        return Err(invalid());
    }
    Ok(metrics)
}

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

mod operational;

mod replication;

mod settings;

mod channel_replication;
mod replication_movement;
mod retained;
mod scheduled_events;

mod scan;

mod progress;

mod blocking;
