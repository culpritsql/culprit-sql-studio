//! One paged snapshot lifecycle for every native provider. Drivers supply facts and completion evidence only.

use super::invalid_source;
use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_protocol::{SourceShutdown, TelemetryStream};
use culprit_read::{PagedProgress, ReadBatch, SnapshotPages};

#[cfg(test)]
mod tests;

pub type SnapshotRecord = culprit_protocol::SnapshotRecord<TelemetryRecord>;
pub type SnapshotRecheck = culprit_protocol::SnapshotRecheck<NativeSettingsContext>;
#[async_trait::async_trait]
pub trait SnapshotReader: Send {
    type Row: Send;
    /// Registration routes and native qualification remain mandatory; unsupported readers refuse offline.
    fn supports_source_read(&self, _question: SourceReadQuestion) -> bool {
        false
    }
    /// Buffered records remain under the original provider lifetime. This check starts no native work.
    fn check_lifetime(&self) -> Result<()> {
        Ok(())
    }
    async fn describe(&mut self, request: &CollectionRequest) -> Result<CollectionDescription>;
    async fn begin(&mut self, request: &CollectionRequest) -> Result<()>;
    async fn next_batch(&mut self) -> Result<ReadBatch<Self::Row>>;
    fn decode(&self, row: Self::Row, description: &CollectionDescription) -> Result<SnapshotRecord>;
    async fn recheck(&mut self, description: &CollectionDescription) -> Result<SnapshotRecheck>;
    fn query_count(&self) -> u32;
    fn read_metrics(&self) -> Option<ReadWorkMetrics>;
    async fn close(&mut self) -> SourceShutdown;
}

struct ActiveSnapshot {
    description: CollectionDescription,
    pages: SnapshotPages<TelemetryRecord>,
}

pub struct SnapshotSource<R: SnapshotReader> {
    reader: R,
    request: CollectionRequest,
    active: Option<ActiveSnapshot>,
    progress: PagedProgress,
}
impl<R: SnapshotReader> SnapshotSource<R> {
    pub fn new(reader: R, request: &CollectionRequest) -> Result<Self> {
        request.validate()?;
        match &request.selection {
            CollectionSelection::Snapshot { input: None, .. } => (),
            CollectionSelection::SourceRead { focus, .. } if reader.supports_source_read(focus.question) => (),
            _ => return Err(invalid_source()),
        }
        Ok(Self {
            reader,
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
impl<R: SnapshotReader> TelemetrySource for SnapshotSource<R> {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        let pending = self.progress.describing()?;
        let description = self.reader.describe(&self.request).await?;
        declaration(&description)?;
        description
            .matches_request(&self.request)
            .map_err(|mismatch| invalid_source().with_diagnostic_from(&mismatch))?;
        self.active =
            Some(ActiveSnapshot { description: description.clone(), pages: SnapshotPages::new(&self.request.budget)? });
        pending.accept();
        Ok(description)
    }
    fn query_count(&self) -> u32 {
        self.reader.query_count()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.reader.read_metrics()
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        let pending = self.progress.reading(stream, cursor)?;
        let ActiveSnapshot { description, pages } = self.active.as_mut().ok_or_else(invalid_source)?;
        let declared = declaration(description)?;
        if stream != declared.dataset.stream() {
            return Err(invalid_source());
        }
        if cursor.is_none() {
            self.reader.begin(&self.request).await?;
        }
        self.reader.check_lifetime()?;
        if pages.needs_batch() {
            let batch = self.reader.next_batch().await?;
            pages.admit(batch, |raw| {
                let row = self.reader.decode(raw, description)?;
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
        let ActiveSnapshot { description, pages } = self.active.take().ok_or_else(invalid_source)?;
        let recheck = self.reader.recheck(&description).await?;
        if !recheck.unchanged {
            return Ok(SourceCompletion::Changed);
        }
        let declared = declaration(&description)?;
        if recheck.settings_context.is_some()
            && !matches!(
                &description.observation,
                SourceObservation::PagedSnapshot {
                    snapshot,
                    header: Some(PagedCaptureHeader::Acquisition { .. }),
                    scope: None,
                } if snapshot.dataset == SnapshotDataset::Settings
            )
        {
            return Err(invalid_source());
        }
        let snapshot = pages.completion(declared, recheck.observed_until, recheck.scopes)?;
        let completion = match (&description.observation, recheck.execution) {
            (SourceObservation::PagedSnapshot { header: None, scope: None, .. }, None) => {
                SourceCompletion::plain_snapshot(snapshot)
            }
            (SourceObservation::PagedSnapshot { header: None, scope: None, .. }, Some(execution)) => {
                SourceCompletion::local_resource(snapshot, execution)
            }
            (
                SourceObservation::PagedSnapshot {
                    header: Some(PagedCaptureHeader::Acquisition { execution: initial, .. }),
                    scope: None,
                    ..
                },
                Some(execution),
            ) => {
                if !execution.completes_read(initial) {
                    return Ok(SourceCompletion::Changed);
                }
                SourceCompletion::snapshot_acquisition(snapshot, execution, recheck.settings_context)
            }
            (
                SourceObservation::PagedSnapshot {
                    header: Some(PagedCaptureHeader::SourceRead(initial)),
                    scope: Some(_),
                    ..
                },
                Some(execution),
            ) => {
                let question = description.observation.source_read_question().ok_or_else(invalid_source)?;
                if !question.accepts_dataset(declared.dataset) {
                    return Err(invalid_source());
                }
                if !SourceReadExecutionScope::from_context(question, &initial.execution)?.matches_context(&execution) {
                    return Ok(SourceCompletion::Changed);
                }
                SourceCompletion::source_read(snapshot, execution)
            }
            _ => return Err(invalid_source()),
        };
        // Validate both the original declaration and final authority before returning successful closure.
        description.completed(completion.clone())?.ok_or_else(invalid_source)?;
        Ok(completion)
    }
    async fn close(&mut self) -> SourceShutdown {
        self.progress.close();
        self.active = None;
        self.reader.close().await
    }
}

fn declaration(description: &CollectionDescription) -> Result<&PagedSnapshotDescription> {
    match &description.observation {
        SourceObservation::PagedSnapshot {
            snapshot,
            header: None | Some(PagedCaptureHeader::Acquisition { .. }),
            scope: None,
        } => Ok(snapshot),
        SourceObservation::PagedSnapshot { snapshot, header: Some(PagedCaptureHeader::SourceRead(_)), .. }
            if description.observation.source_read_question().is_some_and(|q| q.accepts_dataset(snapshot.dataset)) =>
        {
            Ok(snapshot)
        }
        _ => Err(invalid_source()),
    }
}
