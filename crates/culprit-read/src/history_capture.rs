//! A native history reader holds the original source through all selected streams and the final observation.
use crate::{PagedProgress, invalid_source};
use culprit_model::{Result, error::StoppedRead};
pub use culprit_protocol::HistoryBinding;
use culprit_protocol::{CaptureSource, CollectionReadFields, SourceDomain, SourceShutdown, TelemetryStream};

#[async_trait::async_trait]
pub trait NativeHistoryCapture: Send {
    type Header: Send;
    type Row: Send;
    type Completion: Send;
    type Work: Send;

    async fn observe(&mut self) -> Result<Self::Header>;
    async fn read_page(
        &mut self,
        stream: TelemetryStream,
        cursor: Option<&str>,
    ) -> Result<CollectionReadFields<Self::Row, String>>;
    async fn recheck(&mut self) -> Result<Self::Completion>;
    /// Recheck the original reader's authority before cursor validation or buffered delivery.
    fn check_lifetime(&self) -> Result<()> {
        Ok(())
    }
    fn query_count(&self) -> u32;
    fn read_metrics(&self) -> Option<Self::Work>;
    /// Where a read that ended early was, asked after `close`. None when the reader keeps no account of it.
    fn stopped_read(&self) -> Option<StoppedRead>;
    async fn close(&mut self) -> SourceShutdown;
}

#[async_trait::async_trait]
impl<T: NativeHistoryCapture + ?Sized> NativeHistoryCapture for Box<T> {
    type Header = T::Header;
    type Row = T::Row;
    type Completion = T::Completion;
    type Work = T::Work;

    async fn observe(&mut self) -> Result<Self::Header> {
        (**self).observe().await
    }

    async fn read_page(
        &mut self,
        stream: TelemetryStream,
        cursor: Option<&str>,
    ) -> Result<CollectionReadFields<Self::Row, String>> {
        (**self).read_page(stream, cursor).await
    }

    async fn recheck(&mut self) -> Result<Self::Completion> {
        (**self).recheck().await
    }

    fn check_lifetime(&self) -> Result<()> {
        (**self).check_lifetime()
    }

    fn query_count(&self) -> u32 {
        (**self).query_count()
    }

    fn read_metrics(&self) -> Option<Self::Work> {
        (**self).read_metrics()
    }

    fn stopped_read(&self) -> Option<StoppedRead> {
        (**self).stopped_read()
    }

    async fn close(&mut self) -> SourceShutdown {
        (**self).close().await
    }
}

pub struct HistorySource<D: SourceDomain, R: NativeHistoryCapture, B> {
    native: R,
    binding: B,
    description: Option<D::Description>,
    progress: PagedProgress,
}

impl<D: SourceDomain, R: NativeHistoryCapture, B: HistoryBinding<D, R::Header, R::Row, R::Completion>>
    HistorySource<D, R, B>
{
    pub fn new(native: R, binding: B) -> Self {
        let progress = PagedProgress::new(binding.source_streams());
        Self { native, binding, description: None, progress }
    }

    pub fn reader(&self) -> &R {
        &self.native
    }
}

#[async_trait::async_trait]
impl<D, R, B> CaptureSource<D> for HistorySource<D, R, B>
where
    D: SourceDomain<Description: Clone>,
    R: NativeHistoryCapture,
    R::Work: Into<D::ReadMetrics>,
    B: HistoryBinding<D, R::Header, R::Row, R::Completion>,
{
    async fn describe(&mut self) -> Result<D::Description> {
        let pending = self.progress.describing()?;
        self.native.check_lifetime()?;
        let header = self.native.observe().await?;
        self.native.check_lifetime()?;
        let description = self.binding.describe(header)?;
        self.description = Some(description.clone());
        pending.accept();
        Ok(description)
    }

    fn query_count(&self) -> u32 {
        self.native.query_count()
    }

    fn read_metrics(&self) -> Option<D::ReadMetrics> {
        self.native.read_metrics().map(Into::into)
    }

    fn stopped_read(&self) -> Option<StoppedRead> {
        self.native.stopped_read()
    }

    async fn read_page(
        &mut self,
        stream: TelemetryStream,
        cursor: Option<&str>,
    ) -> Result<CollectionReadFields<D::Row, String>> {
        self.native.check_lifetime().inspect_err(|_| self.progress.close())?;
        let pending = self.progress.reading(stream, cursor)?;
        if self.description.is_none() {
            return Err(invalid_source());
        }
        let page = self.native.read_page(stream, cursor).await;
        self.native.check_lifetime()?;
        let source = self.description.as_ref().ok_or_else(invalid_source)?;
        let result = page
            .and_then(|page| self.binding.read_page(page, source))
            .or_else(|error| self.binding.map_page_error(error));
        pending.deliver(result)
    }

    async fn finish(&mut self) -> Result<D::Completion> {
        self.progress.verifying()?;
        self.native.check_lifetime()?;
        let source = self.description.take().ok_or_else(invalid_source)?;
        let completion = self.native.recheck().await?;
        self.native.check_lifetime()?;
        self.binding.finish(completion, &source)
    }

    async fn close(&mut self) -> SourceShutdown {
        self.progress.close();
        self.description = None;
        self.native.close().await
    }
}
