//! One paged snapshot lifecycle for every native provider. Drivers supply facts and completion evidence only.
mod buffer;
use super::{SourceProgress as Progress, invalid_source};
use crate::{ErrorCode, Result, telemetry::*};
pub use buffer::SnapshotBuffer;
use culprit_read::ReadBatch;
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
mod tests;

#[derive(Clone)]
pub struct SnapshotRecord {
    pub source: String,
    pub record: TelemetryRecord,
    pub complete_scope: bool,
}
pub enum SnapshotScope {
    Available { source: String, complete: bool, error_code: Option<ErrorCode> },
    NotApplicable { source: String },
    Unavailable { source: String, error_code: ErrorCode },
}
impl SnapshotScope {
    pub fn complete(source: impl Into<String>) -> Self {
        Self::Available { source: source.into(), complete: true, error_code: None }
    }
    fn source(&self) -> &str {
        match self {
            Self::Available { source, .. } | Self::NotApplicable { source } | Self::Unavailable { source, .. } => {
                source
            }
        }
    }
}
pub struct SnapshotRecheck {
    pub unchanged: bool,
    pub observed_until: String,
    /// Final native owner for a declared ordinary acquisition, SourceRead or explicitly supported local catalog.
    /// It never supplies a global data namespace or a historical executor.
    pub execution: Option<Box<NativeReadContext>>,
    pub settings_context: Option<NativeSettingsContext>,
    pub scopes: Vec<SnapshotScope>,
}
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
    fn decode(&self, row: &Self::Row, description: &CollectionDescription) -> Result<SnapshotRecord>;
    async fn recheck(&mut self, description: &CollectionDescription) -> Result<SnapshotRecheck>;
    fn query_count(&self) -> u32;
    fn read_metrics(&self) -> Option<ReadWorkMetrics>;
    async fn close(&mut self) -> SourceShutdown;
}
#[derive(Default)]
struct Count {
    rows: u32,
    incomplete_scope: bool,
}
struct PendingRecords {
    buffer: SnapshotBuffer,
    native_complete: bool,
}
pub struct SnapshotSource<R: SnapshotReader> {
    reader: R,
    request: CollectionRequest,
    description: Option<CollectionDescription>,
    progress: Progress,
    rows: u32,
    counts: BTreeMap<String, Count>,
    pending: Option<PendingRecords>,
}
impl<R: SnapshotReader> SnapshotSource<R> {
    pub fn new(reader: R, request: &CollectionRequest) -> Result<Self> {
        request.validate()?;
        match &request.selection {
            CollectionSelection::Snapshot { source: None, focus: None, target: None, partition: None, .. } => (),
            CollectionSelection::SourceRead { focus, .. } if reader.supports_source_read(focus.question) => (),
            _ => return Err(invalid_source()),
        }
        Ok(Self {
            reader,
            request: request.clone(),
            description: None,
            progress: Progress::New,
            rows: 0,
            counts: BTreeMap::new(),
            pending: None,
        })
    }
    /// Read-only access to provider diagnostics; lifecycle transitions stay owned here.
    pub fn reader(&self) -> &R {
        &self.reader
    }
    async fn page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        if !matches!(self.progress, Progress::Ready | Progress::Reading) {
            return Err(invalid_source());
        }
        let description = self.description.as_ref().ok_or_else(invalid_source)?;
        let declared = declaration(description)?;
        if stream != declared.dataset.stream() {
            return Err(invalid_source());
        }
        let expected = (self.progress == Progress::Reading).then(|| self.rows.to_string());
        if cursor != expected.as_deref() {
            return Err(invalid_source());
        }
        let starting = self.progress == Progress::Ready;
        self.progress = Progress::Failed;
        if starting {
            self.reader.begin(&self.request).await?;
        }
        self.reader.check_lifetime()?;
        if self.pending.is_none() {
            let batch = self.reader.next_batch().await?;
            if batch.rows.is_empty() && !batch.complete {
                return Err(invalid_source());
            }
            let decoded =
                batch.rows.iter().map(|row| self.reader.decode(row, description)).collect::<Result<Vec<_>>>()?;
            if decoded.iter().any(|row| {
                let source = match row.record.native_identity() {
                    NativeRecordIdentity::Operational { source, .. }
                    | NativeRecordIdentity::WaitCounter { source, .. }
                    | NativeRecordIdentity::Replication { source, .. }
                    | NativeRecordIdentity::Setting { source, .. }
                    | NativeRecordIdentity::Tuning { source, .. }
                    | NativeRecordIdentity::ObjectDefinition { source, .. } => Some(source),
                    _ => None,
                };
                !declared.sources.contains(&row.source)
                    || row.record.stream() != stream
                    || source.as_deref() != Some(&row.source)
                    || !row.record.is_valid()
            }) {
                return Err(invalid_source());
            }
            if self
                .rows
                .checked_add(decoded.len().try_into().map_err(|_| invalid_source())?)
                .is_none_or(|rows| rows > self.request.budget.max_snapshot_rows)
            {
                return Err(CollectionStop::RowLimit.error());
            }
            self.pending = Some(PendingRecords {
                buffer: SnapshotBuffer::new(decoded, &self.request.budget)?,
                native_complete: batch.complete,
            });
        }
        self.reader.check_lifetime()?;
        let pending = self.pending.as_mut().ok_or_else(invalid_source)?;
        let batch = pending.buffer.next_batch()?;
        let complete = batch.complete && pending.native_complete;
        if batch.complete {
            self.pending.take();
        }
        self.rows = self
            .rows
            .checked_add(batch.rows.len().try_into().map_err(|_| invalid_source())?)
            .ok_or_else(invalid_source)?;
        let records = batch
            .rows
            .into_iter()
            .map(|row| {
                let count = self.counts.entry(row.source).or_default();
                count.rows += 1;
                count.incomplete_scope |= !row.complete_scope;
                row.record
            })
            .collect();
        self.progress = if complete { Progress::Complete } else { Progress::Reading };
        Ok(CollectionRead::Page { records, next_cursor: (!complete).then(|| self.rows.to_string()) })
    }
    fn coverage(
        &self,
        declared: &PagedSnapshotDescription,
        scopes: Vec<SnapshotScope>,
    ) -> Result<Vec<StateSourceCoverage>> {
        let names = scopes.iter().map(SnapshotScope::source).collect::<BTreeSet<_>>();
        if scopes.len() != names.len() || names != declared.sources.iter().map(String::as_str).collect() {
            return Err(invalid_source());
        }
        scopes
            .into_iter()
            .map(|scope| {
                let count = self.counts.get(scope.source());
                let rows = count.map_or(0, |count| count.rows);
                match scope {
                    SnapshotScope::NotApplicable { source } if rows == 0 => {
                        Ok(StateSourceCoverage::not_applicable(source))
                    }
                    SnapshotScope::NotApplicable { .. } => Err(invalid_source()),
                    SnapshotScope::Unavailable { source, error_code } if rows == 0 => {
                        Ok(StateSourceCoverage::unavailable(source, error_code, None))
                    }
                    SnapshotScope::Unavailable { .. } => Err(invalid_source()),
                    SnapshotScope::Available { source, complete, error_code } => {
                        let mut coverage = StateSourceCoverage::observed(
                            source,
                            rows,
                            complete && count.is_none_or(|count| !count.incomplete_scope),
                        );
                        coverage.error_code = error_code;
                        Ok(coverage)
                    }
                }
            })
            .collect()
    }
}
#[async_trait::async_trait]
impl<R: SnapshotReader> TelemetrySource for SnapshotSource<R> {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        if self.progress != Progress::New {
            return Err(invalid_source());
        }
        self.progress = Progress::Failed;
        let description = self.reader.describe(&self.request).await?;
        if declaration(&description).is_err() {
            return Err(invalid_source());
        }
        description
            .matches_request(&self.request)
            .map_err(|mismatch| invalid_source().with_diagnostic_from(&mismatch))?;
        self.description = Some(description.clone());
        self.progress = Progress::Ready;
        Ok(description)
    }
    fn query_count(&self) -> u32 {
        self.reader.query_count()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.reader.read_metrics()
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        let result = self.page(stream, cursor).await;
        if result.is_err() {
            self.progress = Progress::Failed;
        }
        result
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        if self.progress != Progress::Complete {
            return Err(invalid_source());
        }
        self.progress = Progress::Failed;
        let description = self.description.as_ref().ok_or_else(invalid_source)?;
        let recheck = self.reader.recheck(description).await?;
        self.progress = Progress::Finished;
        if !recheck.unchanged {
            return Ok(SourceCompletion::Changed);
        }
        let declared = declaration(description)?;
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
        let snapshot = StateSnapshotDescription {
            dataset: declared.dataset,
            observed_from: declared.observed_from.clone(),
            observed_until: recheck.observed_until,
            records: self.rows,
            sources: self.coverage(declared, recheck.scopes)?,
        };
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
        self.progress = Progress::Closed;
        self.pending.take();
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
