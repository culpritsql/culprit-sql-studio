//! Frozen paging and capture ownership stay generic; native grant/request reading is shared with explicit scans.
use crate::{
    activity::{ActivityReader, IdentityDetail, ReadOptions},
    conn::Pool,
    read::{NativeRead, ReadSession},
    sources,
};
use culprit_core::{Result, telemetry::*};
use culprit_mssql_knowledge::dataset::MssqlDataset;
use culprit_mssql_knowledge::source_read::MssqlQuestion;
use std::sync::Arc;

pub(super) struct MemorySource<R: NativeRead = ReadSession> {
    inner: culprit_core::read_adapter::FrozenSource<MemoryObservationReader<R>>,
}
struct MemoryObservationReader<R: NativeRead> {
    reader: ActivityReader<R>,
    context: Option<crate::local_source::Context>,
}
pub(super) fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    ReadSession::budget_including_setup(requested, crate::request_memory::bounded_budget(requested))
}
impl MemorySource {
    pub fn new(pool: Arc<Pool>, request: &CollectionRequest, host: String, port: u16) -> Result<Self> {
        Self::from_reader(ActivityReader::open_collection(pool, read_options(request), host, port)?, request)
    }
}
fn read_options(request: &CollectionRequest) -> ReadOptions {
    ReadOptions { budget: bounded_budget(&request.budget), identity: IdentityDetail::Endpoint }
}
impl<R: NativeRead> MemorySource<R> {
    pub(super) fn from_reader(reader: ActivityReader<R>, request: &CollectionRequest) -> Result<Self> {
        request.subject.require_database()?;
        if !matches!(
            request.selection,
            CollectionSelection::Snapshot {
                dataset: SnapshotDataset::Mssql(MssqlDataset::CurrentRequestMemory),
                source: None,
                focus: None | Some(SnapshotSelectionFocus::Request(_)),
                target: None,
                partition: None,
            } | CollectionSelection::SourceRead { .. }
        ) {
            return Err(crate::read::invalid_data());
        }
        if let CollectionSelection::SourceRead { focus, execution } = &request.selection
            && (focus.output_request().is_none()
                || !execution.accepts_question(SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention))
                || !execution.matches_target(&focus.target))
        {
            return Err(crate::read::invalid_data());
        }
        Ok(Self {
            inner: culprit_core::read_adapter::FrozenSource::new(
                MemoryObservationReader { reader, context: None },
                request,
            )?,
        })
    }
}
#[async_trait::async_trait]
impl<R: NativeRead> culprit_core::read_adapter::ObservationReader for MemoryObservationReader<R> {
    async fn observe(&mut self, request: &CollectionRequest) -> Result<culprit_core::read_adapter::FrozenObservation> {
        let (captured, focused) = match &request.selection {
            CollectionSelection::SourceRead { focus, execution } => {
                let request = focus.output_request().ok_or_else(crate::read::invalid_data)?;
                let observed = Box::pin(self.reader.capture_output_memory(request, execution)).await?;
                (observed.capture, Some(observed.result))
            }
            CollectionSelection::Snapshot {
                dataset: SnapshotDataset::Mssql(MssqlDataset::CurrentRequestMemory),
                source: None,
                focus: Some(SnapshotSelectionFocus::Request(focus)),
                target: None,
                partition: None,
            } => {
                let observed = self.reader.capture_focused_memory(focus).await?;
                (observed.capture, Some(observed.result))
            }
            _ => (self.reader.capture_memory().await?, None),
        };
        let at = captured.context.at.clone();
        let records = captured
            .observations
            .into_iter()
            .map(culprit_core::facts::mssql::bind_execution_grant)
            .map(|grant| {
                Ok(TelemetryRecord::Operational(culprit_core::Observation::engine_sample(
                    sources::CURRENT_REQUEST_MEMORY.name,
                    grant.key()?,
                    culprit_core::facts::MssqlFact::ExecutionGrant(Box::new(grant)).into(),
                )))
            })
            .collect::<Result<Vec<_>>>()?;
        let snapshot = StateSnapshotDescription {
            dataset: SnapshotDataset::Mssql(MssqlDataset::CurrentRequestMemory),
            observed_from: focused.as_ref().map_or_else(|| at.clone(), |result| result.observed_from.clone()),
            observed_until: at,
            records: records.len() as u32,
            sources: vec![StateSourceCoverage::observed(
                sources::CURRENT_REQUEST_MEMORY.name.into(),
                records.len() as u32,
                captured.complete_scope,
            )],
        };
        let description = CollectionDescription {
            partition: if matches!(request.selection, CollectionSelection::SourceRead { .. }) {
                SourcePartition::Target
            } else {
                captured.owner.source_partition()?
            },
            target: captured.owner.activity.database.clone().into(),
            source: sources::CURRENT_REQUEST_MEMORY.name.into(),
            continuity: SourceContinuity::Unverified,
            observation: match (&request.selection, focused) {
                (CollectionSelection::SourceRead { focus, .. }, Some(_)) => {
                    let execution = Box::new(NativeReadContext {
                        target: captured.owner.activity.database.clone().into(),
                        partition: captured.owner.source_partition()?,
                        database_writable: captured.owner.activity.writable,
                        observed_from: snapshot.observed_from.clone(),
                        observed_until: snapshot.observed_until.clone(),
                    });
                    SourceObservation::source_read(snapshot, focus.question, focus.key()?, execution)
                }
                (_, Some(result)) => SourceObservation::focused_request_memory(snapshot, Box::new(result)),
                (_, None) => SourceObservation::plain_snapshot(snapshot),
            },
        };
        self.context = Some(captured.owner);
        Ok(culprit_core::read_adapter::FrozenObservation { description, records })
    }
    async fn verify(&mut self, source: &CollectionDescription) -> Result<bool> {
        match self.reader.verify_memory_context(self.context.as_ref().ok_or_else(crate::read::invalid_data)?).await {
            Ok(current) => match &source.observation {
                SourceObservation::Snapshot {
                    snapshot,
                    header: Some(SnapshotCaptureHeader::SourceRead(header)),
                    ..
                } => Ok(SourceReadExecutionScope::from_context(
                    SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention),
                    &header.execution,
                )?
                .matches_context(&current)
                    && ObservationBounds::new(&snapshot.observed_until, &current.observed_until).is_some()),
                _ => Ok(true),
            },
            Err(error) if CollectionStop::from_error(&error) == CollectionStop::SourceChanged => Ok(false),
            Err(error) => Err(error),
        }
    }
    fn query_count(&self) -> u32 {
        self.reader.query_count()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.reader.read_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.reader.close().await
    }
}
#[async_trait::async_trait]
impl<R: NativeRead> TelemetrySource for MemorySource<R> {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        self.inner.describe().await
    }
    fn query_count(&self) -> u32 {
        self.inner.query_count()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.inner.read_metrics()
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        self.inner.read_page(stream, cursor).await
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        self.inner.finish().await
    }
    async fn close(&mut self) -> SourceShutdown {
        self.inner.close().await
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod focused_tests;
#[cfg(test)]
mod native_tests;
#[cfg(test)]
mod profile_tests;

#[cfg(test)]
mod output_tests;
