//! Snapshot ownership survives retired futures: only a new owner may describe, and only a drained owner may verify.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SourceProgress {
    New,
    Ready,
    Reading,
    Complete,
    Failed,
    Closed,
    Finished,
}

use culprit_model::{Error, ErrorCode, ErrorDetail, Result, t};
use culprit_protocol::{CollectionReadFields, CollectionStop, SourceShutdown, TelemetryStream};

pub fn invalid_source() -> Error {
    Error::new(ErrorCode::QueryFailed, t!("collection.invalid_source"))
        .with_detail(ErrorDetail::CollectionStopped(CollectionStop::InvalidPage))
}

/// Owns stream positions and verification admission across asynchronous history reads.
pub struct PagedProgress {
    phase: SourceProgress,
    streams: Vec<StreamPosition>,
}
struct StreamPosition {
    stream: TelemetryStream,
    cursor: Option<String>,
    drained: bool,
}
impl PagedProgress {
    pub fn new(streams: &[TelemetryStream]) -> Self {
        Self {
            phase: SourceProgress::New,
            streams: streams
                .iter()
                .map(|stream| StreamPosition { stream: *stream, cursor: None, drained: false })
                .collect(),
        }
    }
    pub fn describing(&mut self) -> Result<()> {
        if self.phase != SourceProgress::New {
            return Err(invalid_source());
        }
        self.phase = SourceProgress::Failed;
        Ok(())
    }
    pub fn described(&mut self) {
        self.phase = SourceProgress::Ready;
    }
    pub fn reading(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<()> {
        if !matches!(self.phase, SourceProgress::Ready | SourceProgress::Reading) {
            return Err(invalid_source());
        }
        self.phase = SourceProgress::Failed; // A dropped future retains ownership until native close.
        if !self
            .streams
            .iter()
            .any(|position| position.stream == stream && !position.drained && position.cursor.as_deref() == cursor)
        {
            return Err(invalid_source());
        }
        Ok(())
    }
    pub fn read<R>(
        &mut self,
        stream: TelemetryStream,
        result: Result<CollectionReadFields<R, String>>,
    ) -> Result<CollectionReadFields<R, String>> {
        if let Ok(CollectionReadFields::Page { next_cursor, .. }) = &result {
            let position =
                self.streams.iter_mut().find(|position| position.stream == stream).ok_or_else(invalid_source)?;
            position.cursor = next_cursor.clone();
            position.drained = next_cursor.is_none();
            self.phase = if self.streams.iter().all(|position| position.drained) {
                SourceProgress::Complete
            } else {
                SourceProgress::Reading
            };
        }
        result
    }
    pub fn verifying(&mut self) -> Result<()> {
        if self.phase != SourceProgress::Complete {
            return Err(invalid_source());
        }
        self.phase = SourceProgress::Failed;
        Ok(())
    }
    pub fn verified(&mut self) {
        self.phase = SourceProgress::Finished;
    }
    pub fn close(&mut self) {
        self.phase = SourceProgress::Closed;
    }
}

/// A bounded native acquisition and its own final check, before the host attaches a wire envelope.
#[async_trait::async_trait]
pub trait NativeFrozenCapture: Send {
    type Frame: Send;
    type Work: Send;

    /// Recheck the held reader before releasing a buffered page.
    fn check_lifetime(&self) -> Result<()> {
        Ok(())
    }
    async fn observe(&mut self) -> Result<Self::Frame>;
    async fn verify(&mut self) -> Result<bool>;
    fn query_count(&self) -> u32;
    fn read_metrics(&self) -> Option<Self::Work>;
    async fn close(&mut self) -> SourceShutdown;
}
