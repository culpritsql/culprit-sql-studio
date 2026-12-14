//! One paged snapshot lifecycle for every native provider. Drivers supply facts and completion evidence only.

use super::invalid_source;
use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_protocol::{SourceShutdown, TelemetryStream};
use culprit_read::{NativePagedCapture, PagedProgress, SnapshotPages};

#[cfg(test)]
mod tests;

pub type SnapshotRecord = culprit_protocol::SnapshotRecord<TelemetryRecord>;
pub type SnapshotRecheck = culprit_protocol::SnapshotRecheck<NativeSettingsContext>;

impl From<std::convert::Infallible> for NativeSettingsContext {
    fn from(never: std::convert::Infallible) -> Self {
        match never {}
    }
}

/// Bind the native header and its rows to the installed record types. Only the pager advances the reader.
pub trait PageBinding<R: NativePagedCapture>: Send {
    fn supports_source_read(&self, _question: SourceReadQuestion) -> bool {
        false
    }
    fn description(&self, header: &R::Header) -> Result<CollectionDescription>;
    fn record(&self, row: R::Row, header: &R::Header, description: &CollectionDescription) -> Result<SnapshotRecord>;
}

struct ActiveSnapshot<H> {
    header: H,
    description: CollectionDescription,
    pages: SnapshotPages<TelemetryRecord>,
}

pub struct SnapshotSource<R: NativePagedCapture, B> {
    reader: R,
    binding: B,
    request: CollectionRequest,
    active: Option<ActiveSnapshot<R::Header>>,
    progress: PagedProgress,
}
impl<R: NativePagedCapture, B: PageBinding<R>> SnapshotSource<R, B> {
    pub fn new(reader: R, binding: B, request: &CollectionRequest) -> Result<Self> {
        request.validate()?;
        match &request.selection {
            CollectionSelection::Snapshot { input: None, .. } => (),
            CollectionSelection::SourceRead { focus, .. } if binding.supports_source_read(focus.question) => (),
            _ => return Err(invalid_source()),
        }
        Ok(Self {
            reader,
            binding,
            request: request.clone(),
            active: None,
            progress: PagedProgress::new(request.collection().source_streams()),
        })
    }
    /// Read-only access to provider diagnostics; lifecycle transitions stay owned here.
    pub fn reader(&self) -> &R {
        &self.reader
    }
}
#[async_trait::async_trait]
impl<R, B> CaptureSource<BuiltinCaptureFiles> for SnapshotSource<R, B>
where
    R: NativePagedCapture,
    B: PageBinding<R>,
    R::Work: Into<ReadWorkMetrics>,
    R::Settings: Into<NativeSettingsContext>,
{
    async fn describe(&mut self) -> Result<CollectionDescription> {
        let pending = self.progress.describing()?;
        let header = self.reader.describe().await?;
        let description = self.binding.description(&header)?;
        declaration(&description)?;
        description
            .matches_request(&self.request)
            .map_err(|mismatch| invalid_source().with_diagnostic_from(&mismatch))?;
        self.active = Some(ActiveSnapshot {
            header,
            description: description.clone(),
            pages: SnapshotPages::new(&self.request.budget)?,
        });
        pending.accept();
        Ok(description)
    }
    fn query_count(&self) -> u32 {
        self.reader.query_count()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.reader.read_metrics().map(Into::into)
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        let pending = self.progress.reading(stream, cursor)?;
        let ActiveSnapshot { header, description, pages } = self.active.as_mut().ok_or_else(invalid_source)?;
        let declared = declaration(description)?;
        if stream != declared.dataset.stream() {
            return Err(invalid_source());
        }
        if cursor.is_none() {
            self.reader.begin().await?;
        }
        self.reader.check_lifetime()?;
        if pages.needs_batch() {
            let batch = self.reader.next_batch().await?;
            pages.admit(batch, |raw| {
                let row = self.binding.record(raw, header, description)?;
                if !declared.accepts(stream, &row.source)
                    || row.record.stream() != stream
                    || row.record.snapshot_source() != Some(row.source.as_str())
                    || !row.record.is_valid()
                {
                    return Err(invalid_source());
                }
                Ok(row)
            })?;
        }
        self.reader.check_lifetime()?;
        pending.deliver(pages.next_page())
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        self.progress.verifying()?;
        let ActiveSnapshot { description, pages, .. } = self.active.take().ok_or_else(invalid_source)?;
        let recheck = self.reader.recheck().await?;
        if !recheck.unchanged {
            return Ok(SourceCompletion::Changed);
        }
        let declared = declaration(&description)?;
        let header = description
            .observation
            .recheck_header(recheck.execution, recheck.settings_context.map(Into::into))
            .map_err(|_| invalid_source())?;
        let snapshot = pages.completion(declared, recheck.observed_until, recheck.scopes)?;
        description.finish_page(snapshot, header)
    }
    async fn close(&mut self) -> SourceShutdown {
        self.progress.close();
        self.active = None;
        self.reader.close().await
    }
}

fn declaration(description: &CollectionDescription) -> Result<&PagedSnapshotDescription> {
    // Before streaming begins, describe checks the scope and question against the request.
    description.observation.paged_snapshot().ok_or_else(invalid_source)
}
