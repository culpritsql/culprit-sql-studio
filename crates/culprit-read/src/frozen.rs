//! A bounded frame is read once, drained stream by stream, and verified on the same held session.
use crate::{FrozenStream, NativeFrozenCapture, PagedProgress, RecordEnvelope, invalid_source};
use culprit_model::{Result, error::StoppedRead};
pub use culprit_protocol::{BindFrozenFrame, FrozenBinding, FrozenDomain, FrozenObservation};
use culprit_protocol::{
    CaptureSource, CollectionReadFields, RetainedRecord, SourceDomain, SourceShutdown, TelemetryStream,
};

#[async_trait::async_trait]
pub trait ObservationReader<D: SourceDomain>: Send {
    fn check_lifetime(&self) -> Result<()> {
        Ok(())
    }
    async fn observe(&mut self, request: &D::Request) -> Result<FrozenObservation<D>>;
    async fn verify(&mut self, description: &D::Description) -> Result<bool>;
    fn query_count(&self) -> u32;
    fn read_metrics(&self) -> Option<D::ReadMetrics>;
    /// Where a read that ended early was, asked after `close`. None when the reader keeps no account of it.
    fn stopped_read(&self) -> Option<StoppedRead>;
    async fn close(&mut self) -> SourceShutdown;
}

struct MappedReader<D: SourceDomain, F, W> {
    native: Box<dyn NativeFrozenCapture<Frame = F, Work = W>>,
    frame: BindFrozenFrame<D, F>,
}

#[async_trait::async_trait]
impl<D: FrozenDomain, F: Send, W: Send + Into<D::ReadMetrics>> ObservationReader<D> for MappedReader<D, F, W> {
    fn check_lifetime(&self) -> Result<()> {
        self.native.check_lifetime()
    }
    async fn observe(&mut self, request: &D::Request) -> Result<FrozenObservation<D>> {
        (self.frame)(self.native.observe().await?, request)
    }

    async fn verify(&mut self, _: &D::Description) -> Result<bool> {
        self.native.verify().await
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

    async fn close(&mut self) -> SourceShutdown {
        self.native.close().await
    }
}

/// The cursor, envelope and settlement policy are shared by all native frame types of a domain.
pub struct FrozenSource<D: FrozenDomain> {
    reader: Box<dyn ObservationReader<D>>,
    request: D::Request,
    description: Option<D::Description>,
    progress: PagedProgress<FrozenStream<D::Row>>,
}

impl<D: FrozenDomain> FrozenSource<D> {
    pub fn new(reader: impl ObservationReader<D> + 'static, request: &D::Request) -> Result<Self> {
        Self::with_envelope(reader, request, RecordEnvelope::default())
    }

    pub fn bind<F: Send + 'static, W: Send + Into<D::ReadMetrics> + 'static>(
        native: Box<dyn NativeFrozenCapture<Frame = F, Work = W>>,
        frame: BindFrozenFrame<D, F>,
        request: &D::Request,
    ) -> Result<Self> {
        Self::new(MappedReader { native, frame }, request)
    }

    pub fn bind_with_envelope<F: Send + 'static, W: Send + Into<D::ReadMetrics> + 'static>(
        native: Box<dyn NativeFrozenCapture<Frame = F, Work = W>>,
        frame: BindFrozenFrame<D, F>,
        request: &D::Request,
        envelope: RecordEnvelope,
    ) -> Result<Self> {
        Self::with_envelope(MappedReader { native, frame }, request, envelope)
    }

    pub fn from_binding<F: Send + 'static, W: Send + Into<D::ReadMetrics> + 'static>(
        native: Box<dyn NativeFrozenCapture<Frame = F, Work = W>>,
        binding: FrozenBinding<D, F>,
    ) -> Result<Self> {
        let envelope = binding.envelope_bytes.map(RecordEnvelope::new).unwrap_or_default();
        Self::bind_with_envelope(native, binding.bind, &binding.request, envelope)
    }

    fn with_envelope(
        reader: impl ObservationReader<D> + 'static,
        request: &D::Request,
        envelope: RecordEnvelope,
    ) -> Result<Self> {
        D::validate_request(request)?;
        Ok(Self {
            reader: Box::new(reader),
            request: request.clone(),
            description: None,
            progress: PagedProgress::frozen(D::source_streams(request), envelope),
        })
    }
}

#[async_trait::async_trait]
impl<D: FrozenDomain> CaptureSource<D> for FrozenSource<D> {
    async fn describe(&mut self) -> Result<D::Description> {
        let pending = self.progress.describing()?;
        self.reader.check_lifetime()?;
        let frame = self.reader.observe(&self.request).await?;
        self.reader.check_lifetime()?;
        crate::capture::validate_description::<D>(&self.request, &frame.description)?;
        pending.freeze(frame.records.into_iter().map(|record| (record.stream(), record)))?;
        self.description = Some(frame.description.clone());
        Ok(frame.description)
    }
    fn query_count(&self) -> u32 {
        self.reader.query_count()
    }
    fn read_metrics(&self) -> Option<D::ReadMetrics> {
        self.reader.read_metrics()
    }
    fn stopped_read(&self) -> Option<StoppedRead> {
        self.reader.stopped_read()
    }
    async fn read_page(
        &mut self,
        stream: TelemetryStream,
        cursor: Option<&str>,
    ) -> Result<CollectionReadFields<D::Row, String>> {
        let pending = self.progress.reading(stream, cursor)?;
        self.reader.check_lifetime()?;
        pending.deliver_frozen(D::budget(&self.request))
    }
    async fn finish(&mut self) -> Result<D::Completion> {
        self.progress.verifying()?;
        let description = self.description.take().ok_or_else(invalid_source)?;
        self.reader.check_lifetime()?;
        let unchanged = self.reader.verify(&description).await?;
        self.reader.check_lifetime()?;
        Ok(D::frozen_completion(description, unchanged))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.progress.close();
        self.description = None;
        self.reader.close().await
    }
}
