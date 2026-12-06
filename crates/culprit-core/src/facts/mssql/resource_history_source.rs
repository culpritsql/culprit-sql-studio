//! Seal native SQL resource pages and the final inventory against the originally selected history.
use super::resource_history::{bind_resource_header, bind_resource_page};
use crate::{Result, telemetry::*};
use culprit_mssql::resources::history::{ResourceHistoryHeader, ResourceHistorySample};
use culprit_read::{NativeHistoryCapture, PagedProgress};

pub struct ResourceHistorySource<R: NativeHistoryCapture + ?Sized> {
    native: Box<R>,
    request: CollectionRequest,
    progress: PagedProgress,
    work: fn(R::Work) -> ReadWorkMetrics,
}

impl<R: NativeHistoryCapture + ?Sized> ResourceHistorySource<R> {
    pub fn new(native: Box<R>, request: &CollectionRequest, work: fn(R::Work) -> ReadWorkMetrics) -> Self {
        Self {
            native,
            request: request.clone(),
            progress: PagedProgress::new(TelemetryCollection::ResourceHistory.source_streams()),
            work,
        }
    }

    #[cfg(feature = "test-support")]
    pub fn native(&self) -> &R {
        &self.native
    }
}

#[async_trait::async_trait]
impl<R> TelemetrySource for ResourceHistorySource<R>
where
    R: NativeHistoryCapture<Header = ResourceHistoryHeader, Row = ResourceHistorySample, Completion = bool> + ?Sized,
{
    async fn describe(&mut self) -> Result<CollectionDescription> {
        self.progress.describing()?;
        let description = bind_resource_header(self.native.observe().await?);
        description
            .matches_request(&self.request)
            .map_err(|error| culprit_mssql::row::invalid_data().with_diagnostic_from(&error))?;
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
        let result = self.native.read_page(stream, cursor).await.map(bind_resource_page);
        self.progress.read(stream, result)
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        self.progress.verifying()?;
        let confirmed = self.native.recheck().await?;
        self.progress.verified();
        Ok(SourceCompletion::verified_if(confirmed))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.progress.close();
        self.native.close().await
    }
}
