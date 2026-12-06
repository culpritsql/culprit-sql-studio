//! Seal each native Query Store page and completion against the original collection description.
use super::{
    query_store_definitions::bind_query_store_page,
    query_store_history::{bind_query_store_completion, bind_query_store_source},
};
use crate::{Result, telemetry::*};
use culprit_mssql::query_store::history::{HistoryMetadata, HistoryRecheck, HistoryRow};
use culprit_read::{NativeHistoryCapture, PagedProgress, invalid_source};

pub struct QueryStoreSource<R: NativeHistoryCapture> {
    native: R,
    progress: PagedProgress,
    description: Option<CollectionDescription>,
    work: fn(R::Work) -> ReadWorkMetrics,
}

impl<R: NativeHistoryCapture> QueryStoreSource<R> {
    pub fn new(native: R, work: fn(R::Work) -> ReadWorkMetrics) -> Self {
        Self {
            native,
            progress: PagedProgress::new(TelemetryCollection::QueryHistory.source_streams()),
            description: None,
            work,
        }
    }

    #[cfg(feature = "test-support")]
    pub fn native(&self) -> &R {
        &self.native
    }
}

#[async_trait::async_trait]
impl<R> TelemetrySource for QueryStoreSource<R>
where
    R: NativeHistoryCapture<Header = HistoryMetadata, Row = HistoryRow, Completion = HistoryRecheck>,
{
    async fn describe(&mut self) -> Result<CollectionDescription> {
        self.progress.describing()?;
        let description = bind_query_store_source(&self.native.observe().await?);
        self.description = Some(description.clone());
        self.progress.described();
        Ok(description)
    }
    fn query_count(&self) -> u32 {
        self.native.query_count()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.native.read_metrics().map(self.work)
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        self.progress.reading(stream, cursor)?;
        let source = self.description.as_ref().ok_or_else(invalid_source)?;
        let result = self.native.read_page(stream, cursor).await.and_then(|page| bind_query_store_page(page, source));
        let result = match result {
            Err(error) => match error.detail {
                Some(culprit_model::ErrorDetail::CollectionStopped(reason)) => Ok(CollectionRead::Stopped(reason)),
                _ => Err(error),
            },
            page => page,
        };
        self.progress.read(stream, result)
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        self.progress.verifying()?;
        let source = self.description.as_ref().ok_or_else(invalid_source)?;
        let completion = bind_query_store_completion(source, self.native.recheck().await?)?;
        if !matches!(completion, SourceCompletion::Changed) {
            self.progress.verified();
        }
        Ok(completion)
    }
    async fn close(&mut self) -> SourceShutdown {
        self.progress.close();
        self.native.close().await
    }
}
