//! One paging and verification state machine for all native snapshot readers.
use crate::{NativePagedCapture, PagedProgress, SnapshotPages, capture::validate_description, invalid_source};
use culprit_model::Result;
use culprit_protocol::{
    CaptureSource, CollectionReadFields, NativeReadContext, PagedSnapshotDescription, RetainedRecord, SnapshotRecord,
    SnapshotStreams, SourceDomain, SourceShutdown, StateSnapshotDescription, TelemetryStream,
};

/// Request selection and typed proof supplied by the installed capture domain.
pub trait SnapshotDomain: SourceDomain<Description: Clone + Sync, Row: RetainedRecord> {
    type Dataset: SnapshotStreams + Copy + Sync;
    type Question;
    type Settings;
    fn snapshot_question(request: &Self::Request) -> Result<Option<Self::Question>>;
    fn declaration(description: &Self::Description) -> Option<&PagedSnapshotDescription<Self::Dataset>>;
    fn snapshot_source(record: &Self::Row) -> Option<&str>;
    fn changed() -> Self::Completion;
    fn finish_page(
        description: Self::Description,
        snapshot: StateSnapshotDescription<Self::Dataset>,
        execution: Option<Box<NativeReadContext>>,
        settings: Option<Self::Settings>,
    ) -> Result<Self::Completion>;
}

/// Bind the native header and its rows to the installed record types. Only the pager advances the reader.
pub trait PageBinding<D: SnapshotDomain, R: NativePagedCapture>: Send {
    fn supports_source_read(&self, _question: D::Question) -> bool {
        false
    }
    fn description(&self, header: &R::Header) -> Result<D::Description>;
    fn record(&self, row: R::Row, header: &R::Header, description: &D::Description) -> Result<SnapshotRecord<D::Row>>;
}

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
impl<D: SnapshotDomain, R: NativePagedCapture, B: PageBinding<D, R>> SnapshotSource<D, R, B> {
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
    B: PageBinding<D, R>,
    R::Work: Into<D::ReadMetrics>,
    R::Settings: Into<D::Settings>,
{
    async fn describe(&mut self) -> Result<D::Description> {
        let pending = self.progress.describing()?;
        self.reader.check_lifetime()?;
        let header = self.reader.describe().await?;
        self.reader.check_lifetime()?;
        let description = self.binding.description(&header)?;
        D::declaration(&description).ok_or_else(invalid_source)?;
        validate_description::<D>(&self.request, &description)?;
        self.active = Some(ActiveSnapshot {
            header,
            description: description.clone(),
            pages: SnapshotPages::new(D::budget(&self.request))?,
        });
        pending.accept();
        Ok(description)
    }
    fn query_count(&self) -> u32 {
        self.reader.query_count()
    }
    fn read_metrics(&self) -> Option<D::ReadMetrics> {
        self.reader.read_metrics().map(Into::into)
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
        if pages.needs_batch() {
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
        D::finish_page(description, snapshot, recheck.execution, recheck.settings_context.map(Into::into))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.progress.close();
        self.active = None;
        self.reader.close().await
    }
}
