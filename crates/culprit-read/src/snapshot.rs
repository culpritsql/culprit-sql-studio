//! One paging and verification state machine for all native snapshot readers.
use crate::{NativePagedCapture, PagedProgress, SnapshotPages, capture::validate_description, invalid_source};
use culprit_model::{Result, error::StoppedRead};
use culprit_protocol::{
    CaptureSource, CollectionReadFields, RetainedRecord, SnapshotStreams, SourceShutdown, TelemetryStream,
};
pub use culprit_protocol::{PageBinding, SettingsBinding, SnapshotDomain};

struct ActiveSnapshot<D: SnapshotDomain, H> {
    header: H,
    description: D::Description,
    pages: SnapshotPages<D::Row>,
}

pub struct SnapshotSource<D: SnapshotDomain, R: NativePagedCapture, B> {
    reader: R,
    binding: B,
    request: D::Request,
    active: Option<ActiveSnapshot<D, R::Header>>,
    progress: PagedProgress,
}
impl<D: SnapshotDomain, R: NativePagedCapture, B: PageBinding<D, R::Header, R::Row>> SnapshotSource<D, R, B> {
    pub fn new(reader: R, binding: B, request: &D::Request) -> Result<Self> {
        D::validate_request(request)?;
        if let Some(question) = D::snapshot_question(request)?
            && !binding.supports_source_read(question)
        {
            return Err(invalid_source());
        }
        Ok(Self {
            reader,
            binding,
            request: request.clone(),
            active: None,
            progress: PagedProgress::new(D::source_streams(request)),
        })
    }
    /// Read-only access to provider diagnostics; lifecycle transitions stay owned here.
    pub fn reader(&self) -> &R {
        &self.reader
    }
}
#[async_trait::async_trait]
impl<D: SnapshotDomain, R, B> CaptureSource<D> for SnapshotSource<D, R, B>
where
    R: NativePagedCapture,
    B: PageBinding<D, R::Header, R::Row> + SettingsBinding<R::Settings, D::Settings>,
    R::Work: Into<D::ReadMetrics>,
{
    async fn describe(&mut self) -> Result<D::Description> {
        let pending = self.progress.describing()?;
        self.reader.check_lifetime()?;
        let header = self.reader.describe().await?;
        self.reader.check_lifetime()?;
        let description = self.binding.description(&header)?;
        let declared = D::declaration(&description).ok_or_else(invalid_source)?;
        let pages = SnapshotPages::new(D::budget(&self.request), &declared.sources)?;
        validate_description::<D>(&self.request, &description)?;
        self.active = Some(ActiveSnapshot { header, description: description.clone(), pages });
        pending.accept();
        Ok(description)
    }
    fn query_count(&self) -> u32 {
        self.reader.query_count()
    }
    fn read_metrics(&self) -> Option<D::ReadMetrics> {
        self.reader.read_metrics().map(Into::into)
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
        let ActiveSnapshot { header, description, pages } = self.active.as_mut().ok_or_else(invalid_source)?;
        let declared = D::declaration(description).ok_or_else(invalid_source)?;
        if declared.dataset.snapshot_streams().first() != Some(&stream) {
            return Err(invalid_source());
        }
        self.reader.check_lifetime()?;
        if cursor.is_none() {
            self.reader.begin().await?;
            self.reader.check_lifetime()?;
        }
        while pages.needs_batch() {
            let batch = self.reader.next_batch().await?;
            self.reader.check_lifetime()?;
            pages.admit(batch, |raw| {
                let row = self.binding.record(raw, header, description)?;
                if !declared.accepts(stream, &row.source)
                    || row.record.stream() != stream
                    || D::snapshot_source(&row.record) != Some(row.source.as_str())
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
    async fn finish(&mut self) -> Result<D::Completion> {
        self.progress.verifying()?;
        let ActiveSnapshot { description, pages, .. } = self.active.take().ok_or_else(invalid_source)?;
        self.reader.check_lifetime()?;
        let recheck = self.reader.recheck().await?;
        self.reader.check_lifetime()?;
        if !recheck.unchanged {
            return Ok(D::changed());
        }
        let declared = D::declaration(&description).ok_or_else(invalid_source)?;
        let snapshot = pages.completion(declared, recheck.observed_until, recheck.scopes)?;
        let settings = recheck.settings_context.map(|settings| self.binding.settings(settings));
        D::finish_page(description, snapshot, recheck.execution, settings)
    }
    async fn close(&mut self) -> SourceShutdown {
        self.progress.close();
        self.active = None;
        self.reader.close().await
    }
}
