//! Only a fully drained source can verify. Dropping an in-flight transition retires the reader until native close.
use crate::{FrozenStream, RecordEnvelope};
use culprit_model::{Error, ErrorCode, ErrorDetail, Result, t};
use culprit_protocol::{CollectionBudget, CollectionReadFields, CollectionStop, SourceShutdown, TelemetryStream};

pub fn invalid_source() -> Error {
    Error::new(ErrorCode::QueryFailed, t!("collection.invalid_source"))
        .with_detail(ErrorDetail::CollectionStopped(CollectionStop::InvalidPage))
}

pub(crate) fn validate_description<D: culprit_protocol::SourceDomain>(
    request: &D::Request,
    description: &D::Description,
) -> Result<()> {
    D::describe(request, description).map_err(|mismatch| invalid_source().with_diagnostic_from(&mismatch))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    New,
    Reading,
    Drained,
    Retired,
}

/// Holds the cursors for a single source across all of its native streams.
pub struct PagedProgress<Buffer = ()> {
    phase: Phase,
    streams: Vec<StreamPosition<Buffer>>,
}

struct StreamPosition<Buffer> {
    buffer: Buffer,
    stream: TelemetryStream,
    cursor: Option<String>,
    drained: bool,
}

impl PagedProgress {
    pub fn new(streams: &[TelemetryStream]) -> Self {
        Self::with_buffers(streams, || ())
    }
}

impl<R> PagedProgress<FrozenStream<R>> {
    /// Give every declared stream its own envelope and cursor, including empty streams.
    pub fn frozen(streams: &[TelemetryStream], envelope: RecordEnvelope) -> Self {
        Self::with_buffers(streams, || FrozenStream::with_envelope(vec![], envelope))
    }
}

impl<Buffer> PagedProgress<Buffer> {
    fn with_buffers(streams: &[TelemetryStream], buffer: impl Fn() -> Buffer) -> Self {
        Self {
            phase: Phase::New,
            streams: streams
                .iter()
                .map(|stream| StreamPosition { stream: *stream, cursor: None, drained: false, buffer: buffer() })
                .collect(),
        }
    }

    pub fn describing(&mut self) -> Result<PendingDescription<'_, Buffer>> {
        if self.phase != Phase::New || self.streams.is_empty() {
            return Err(invalid_source());
        }
        self.phase = Phase::Retired;
        Ok(PendingDescription(self))
    }

    pub fn reading(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<PendingPage<'_, Buffer>> {
        if std::mem::replace(&mut self.phase, Phase::Retired) != Phase::Reading {
            return Err(invalid_source());
        }
        let index = self
            .streams
            .iter()
            .position(|position| position.stream == stream && !position.drained && position.cursor.as_deref() == cursor)
            .ok_or_else(invalid_source)?;
        Ok(PendingPage { progress: self, index })
    }

    /// The final recheck is single-use, even if its native future is cancelled or returns a changed owner.
    pub fn verifying(&mut self) -> Result<()> {
        if self.phase != Phase::Drained {
            return Err(invalid_source());
        }
        self.phase = Phase::Retired;
        Ok(())
    }

    pub fn close(&mut self) {
        self.phase = Phase::Retired;
        self.streams.clear();
    }
}

#[must_use = "accept the description only after the native source matches the request"]
pub struct PendingDescription<'a, Buffer = ()>(&'a mut PagedProgress<Buffer>);

impl PendingDescription<'_> {
    pub fn accept(self) {
        self.0.phase = Phase::Reading;
    }
}

impl<R> PendingDescription<'_, FrozenStream<R>> {
    /// Publish the complete frame atomically. An undeclared stream retires even an admitted prefix.
    pub fn freeze(self, records: impl IntoIterator<Item = (TelemetryStream, R)>) -> Result<()> {
        for (stream, record) in records {
            let position = self.0.streams.iter_mut().find(|entry| entry.stream == stream).ok_or_else(invalid_source)?;
            position.buffer.push(record);
        }
        self.0.phase = Phase::Reading;
        Ok(())
    }
}

#[must_use = "a dropped page retires the reader"]
pub struct PendingPage<'a, Buffer = ()> {
    progress: &'a mut PagedProgress<Buffer>,
    index: usize,
}

impl PendingPage<'_> {
    pub fn deliver<R>(
        self,
        result: Result<CollectionReadFields<R, String>>,
    ) -> Result<CollectionReadFields<R, String>> {
        self.settle(result)
    }
}

impl<R: serde::Serialize> PendingPage<'_, FrozenStream<R>> {
    /// The selected cursor and the rows it releases belong to the same stream.
    pub fn deliver_frozen(self, budget: &CollectionBudget) -> Result<CollectionReadFields<R, String>> {
        let result = self.progress.streams[self.index].buffer.next_page(budget);
        self.settle(result)
    }
}

impl<Buffer> PendingPage<'_, Buffer> {
    /// Only this stream can advance. Errors, stops and a cursor that makes no progress leave the source retired.
    fn settle<R>(self, result: Result<CollectionReadFields<R, String>>) -> Result<CollectionReadFields<R, String>> {
        let read = result?;
        if let CollectionReadFields::Page { next_cursor, .. } = &read {
            let position = &mut self.progress.streams[self.index];
            if next_cursor.is_some() && *next_cursor == position.cursor {
                return Err(invalid_source());
            }
            position.cursor.clone_from(next_cursor);
            position.drained = next_cursor.is_none();
            self.progress.phase = if self.progress.streams.iter().all(|position| position.drained) {
                Phase::Drained
            } else {
                Phase::Reading
            };
        }
        Ok(read)
    }
}

#[cfg(test)]
mod tests;

/// A bounded native acquisition and its own final check, before the host attaches a wire envelope.
#[async_trait::async_trait]
pub trait NativeFrozenCapture: Send {
    type Frame: Send;
    type Work: Send;

    /// Recheck the held reader before releasing a buffered page or starting final verification.
    fn check_lifetime(&self) -> Result<()> {
        Ok(())
    }
    async fn observe(&mut self) -> Result<Self::Frame>;
    async fn verify(&mut self) -> Result<bool>;
    fn query_count(&self) -> u32;
    fn read_metrics(&self) -> Option<Self::Work>;
    async fn close(&mut self) -> SourceShutdown;
}
