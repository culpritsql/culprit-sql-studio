//! Native failure diagnostics opt into the same bounded job reader used by explicit retained collection.
use crate::{
    connect::Connector,
    native,
    read::{NativeRead, ReadSession},
};
use culprit_core::read_adapter::{FrozenObservation, FrozenSource, ObservationReader};
use culprit_core::{Result, telemetry::*};
use culprit_postgres_knowledge::timescale::jobs::acquisition::SettledJobs;

mod freshness;
pub(crate) use freshness::FreshnessObjectives;

pub(crate) async fn collect(
    connector: &Connector,
    scope: crate::read::ApplicationReadScope,
    freshness: &FreshnessObjectives,
) -> SettledJobs {
    let budget = native::jobs::bounded_budget(&CollectionBudget::default());
    let mut reader = ReadSession::new(connector.clone(), budget.clone()).under_scope(scope);
    collect_from(&mut reader, &connector.host, connector.port, &budget, freshness).await
}
async fn collect_from<R: NativeRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    budget: &CollectionBudget,
    freshness: &FreshnessObjectives,
) -> SettledJobs {
    let result = native::jobs::capture_with_objectives(reader, host, port, budget, freshness).await;
    SettledJobs { original: result, shutdown: reader.close().await, byte_limit: budget.total_bytes as usize }
}

struct Reader<R = ReadSession> {
    io: R,
    host: String,
    port: u16,
    verified: Option<CollectionDescription>,
    freshness: FreshnessObjectives,
}
pub(crate) fn source(
    connector: Connector,
    request: &CollectionRequest,
    freshness: FreshnessObjectives,
) -> Result<Box<dyn TelemetrySource>> {
    request.validate()?;
    request.subject.require_database()?;
    if request.selection != CollectionSelection::plain_snapshot(SnapshotDataset::Jobs) {
        return Err(native::invalid());
    }
    let mut request = request.clone();
    request.budget = native::jobs::bounded_budget(&request.budget);
    let reader = Reader {
        host: connector.host.clone(),
        port: connector.port,
        io: ReadSession::new(connector, request.budget.clone()),
        verified: None,
        freshness,
    };
    Ok(Box::new(FrozenSource::new(reader, &request)?))
}
#[async_trait::async_trait]
impl<R: NativeRead> ObservationReader for Reader<R> {
    async fn observe(&mut self, request: &CollectionRequest) -> Result<FrozenObservation> {
        let captured = native::jobs::capture_with_objectives(
            &mut self.io,
            &self.host,
            self.port,
            &request.budget,
            &self.freshness,
        )
        .await?;
        let captured =
            culprit_core::facts::postgres::bind_timescale_job_read(captured, request.budget.total_bytes as usize)?;
        let description = CollectionDescription {
            target: captured.context.target,
            partition: captured.context.partition,
            source: TIMESCALE_JOBS_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::engine_snapshot(
                StateSnapshotDescription {
                    dataset: SnapshotDataset::Jobs,
                    observed_from: captured.context.observed_from,
                    observed_until: captured.context.observed_until,
                    records: captured.observations.len() as u32,
                    sources: captured.sources,
                },
                culprit_core::facts::PostgresFact::TimescaleJobsScope { metadata: Box::new(captured.metadata) },
            ),
        };
        if let Err(mismatch) = description.matches_request(request) {
            return Err(CollectionStop::SourceChanged.error().with_diagnostic_from(&mismatch));
        }
        self.verified = Some(description.clone());
        Ok(FrozenObservation {
            description,
            records: captured.observations.into_iter().map(TelemetryRecord::Operational).collect(),
        })
    }
    async fn verify(&mut self, description: &CollectionDescription) -> Result<bool> {
        Ok(self.verified.as_ref() == Some(description))
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.io.metrics().map(Into::into)
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
#[cfg(test)]
mod tests;
