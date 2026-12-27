//! Bind the observed Query Store namespace, acquisition owner and execution groups to their capture.

use culprit_core::telemetry::*;
use culprit_mssql::query_store::history::{HistoryMetadata, HistoryRecheck};
use culprit_protocol::SourcePartition;

pub(super) fn bind_query_store_source(metadata: &HistoryMetadata) -> CollectionDescription {
    CollectionDescription::of_read(
        metadata.owner.target.clone(),
        SourcePartition::Target,
        culprit_mssql::read_sources::query_store::QUERY_STORE.id,
        SourceObservation::QueryHistory(metadata.query_history_description()),
    )
}

pub(super) fn bind_query_store_completion(
    source: &CollectionDescription,
    recheck: HistoryRecheck,
) -> culprit_model::error::Result<SourceCompletion> {
    let completed = recheck.complete_query_history(|history| {
        source.completed(SourceCompletion::QueryHistory(Box::new(history))).is_ok()
    })?;
    Ok(match completed {
        Some(history) => SourceCompletion::QueryHistory(Box::new(history)),
        None => SourceCompletion::Changed,
    })
}
