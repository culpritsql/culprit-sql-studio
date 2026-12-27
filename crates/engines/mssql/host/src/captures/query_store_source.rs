//! Bind native Query Store pages and completion headers against the original collection description.

use super::{
    query_store_definitions::bind_query_store_page,
    query_store_history::{bind_query_store_completion, bind_query_store_source},
};
use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_mssql::query_store::history::{HistoryMetadata, HistoryRecheck, HistoryRow};
use culprit_protocol::{CollectionReadFields, HistoryBinding, TelemetryStream};

pub(crate) struct QueryStoreHistoryBinding;

impl HistoryBinding<BuiltinCaptureFiles, HistoryMetadata, HistoryRow, HistoryRecheck> for QueryStoreHistoryBinding {
    fn source_streams(&self) -> &'static [TelemetryStream] {
        TelemetryCollection::QueryHistory.source_streams()
    }

    fn describe(&self, header: HistoryMetadata) -> Result<CollectionDescription> {
        Ok(bind_query_store_source(&header))
    }

    fn read_page(
        &self,
        page: CollectionReadFields<HistoryRow, String>,
        description: &CollectionDescription,
    ) -> Result<CollectionRead> {
        bind_query_store_page(page, description)
    }

    fn map_page_error(&self, error: culprit_model::Error) -> Result<CollectionRead> {
        match error.detail {
            Some(culprit_model::ErrorDetail::CollectionStopped(reason)) => Ok(CollectionRead::Stopped(reason)),
            _ => Err(error),
        }
    }

    fn finish(&self, completion: HistoryRecheck, description: &CollectionDescription) -> Result<SourceCompletion> {
        bind_query_store_completion(description, completion)
    }
}
