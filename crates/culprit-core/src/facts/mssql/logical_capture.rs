//! Bind a logical database stream to its originally admitted dataset or source question.

use super::{EngineFact, MssqlFact, bind_query_compilation};
use crate::telemetry::NativeDataset;
use crate::{
    Observation,
    read_adapter::{BoundPagedReader, PageBinding, SnapshotRecord, SnapshotSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::{
    row::invalid_data,
    source_read::logical::{LogicalFocus, LogicalHeader, LogicalRead, LogicalRow},
};
use culprit_read::NativePagedCapture;
use std::convert::Infallible;

pub struct LogicalBinding<W> {
    read: LogicalRead,
    focus_key: Option<String>,
    work: fn(W) -> ReadWorkMetrics,
}
impl<W> LogicalBinding<W> {
    pub fn admit(
        request: &CollectionRequest,
        read: LogicalRead,
        work: fn(W) -> ReadWorkMetrics,
    ) -> Result<(Self, Option<LogicalFocus>)> {
        request.validate()?;
        request.subject.require_database()?;
        if request.selection
            == CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(read.dataset())))
        {
            return Ok((Self { read, focus_key: None, work }, None));
        }
        let CollectionSelection::SourceRead { focus, execution } = &request.selection else {
            return Err(invalid_data());
        };
        let SourceReadExecutionScope::Logical(owner) = execution.as_ref() else { return Err(invalid_data()) };
        if focus.question != SourceReadQuestion::Mssql(read.question()) {
            return Err(invalid_data());
        }
        let query_id = match &focus.prerequisite {
            SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedQueryHistoryFailure { query }) => {
                Some(query.query_id.clone())
            }
            _ => None,
        };
        Ok((Self { read, focus_key: Some(focus.key()?), work }, Some(LogicalFocus { owner: owner.clone(), query_id })))
    }
    pub fn bind<R>(self, native: R, request: &CollectionRequest) -> Result<SnapshotSource<BoundPagedReader<R, Self>>>
    where
        R: NativePagedCapture<Header = LogicalHeader, Row = LogicalRow, Settings = Infallible, Work = W>,
        W: Send,
    {
        SnapshotSource::new(BoundPagedReader::new(native, self), request)
    }
}
impl<R, W: Send> PageBinding<R> for LogicalBinding<W>
where
    R: NativePagedCapture<Header = LogicalHeader, Row = LogicalRow, Settings = Infallible, Work = W>,
{
    fn supports_source_read(&self, question: SourceReadQuestion) -> bool {
        self.focus_key.is_some() && question == SourceReadQuestion::Mssql(self.read.question())
    }
    fn description(&self, header: &LogicalHeader) -> Result<CollectionDescription> {
        if header.read != self.read {
            return Err(CollectionStop::SourceChanged.error());
        }
        let snapshot = PagedSnapshotDescription {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(self.read.dataset())),
            observed_from: header.observed_from.clone(),
            sources: vec![self.read.source().into()],
        };
        let observation = match (&self.focus_key, &header.execution) {
            (Some(key), Some(context)) => SourceObservation::paged_source_read(
                snapshot,
                SourceReadQuestion::Mssql(self.read.question()),
                key.clone(),
                Box::new(context.clone()),
            ),
            (None, None) => SourceObservation::paged(snapshot),
            _ => return Err(invalid_data()),
        };
        Ok(CollectionDescription {
            target: header.target.clone(),
            partition: header.partition.clone(),
            source: self.read.name().into(),
            continuity: SourceContinuity::Unverified,
            observation,
        })
    }
    fn record(&self, row: &LogicalRow, _: &LogicalHeader, _: &CollectionDescription) -> Result<SnapshotRecord> {
        let source = self.read.source();
        let record = match (self.read, row) {
            (LogicalRead::QueryCompilation, LogicalRow::Compilation(point)) => {
                bind_query_compilation(point.as_ref().clone())?
            }
            (LogicalRead::HyperscaleLogComponents, LogicalRow::LogComponent(point)) => Observation::engine_sample(
                source,
                point.key()?,
                EngineFact::Mssql(MssqlFact::HyperscaleLogComponent(point.clone())),
            ),
            _ => return Err(invalid_data()),
        };
        Ok(SnapshotRecord { source: source.into(), record: TelemetryRecord::Operational(record), complete_scope: true })
    }
    fn settings(&self, value: Infallible) -> Result<NativeSettingsContext> {
        match value {}
    }
    fn work(&self, work: W) -> ReadWorkMetrics {
        (self.work)(work)
    }
}
