//! Native failure diagnostics opt into the same bounded job reader used by explicit retained collection.
use crate::{
    connect::Connector,
    native,
    read::{NativeRead, ReadSession},
};
use culprit_core::read_adapter::{BoundFrozenReader, FrozenSource, bind_postgres_jobs};
use culprit_core::{Result, telemetry::*};
use culprit_postgres_knowledge::timescale::jobs::acquisition::{JobRead, SettledJobs};
use culprit_read::{ClientReadMetrics, NativeFrozenCapture};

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

pub struct JobReader<R = ReadSession> {
    io: R,
    host: String,
    port: u16,
    budget: CollectionBudget,
    observed: bool,
    freshness: FreshnessObjectives,
}
impl JobReader {
    pub(crate) fn new(connector: Connector, budget: CollectionBudget, freshness: FreshnessObjectives) -> Self {
        Self {
            host: connector.host.clone(),
            port: connector.port,
            io: ReadSession::new(connector, budget.clone()),
            budget,
            observed: false,
            freshness,
        }
    }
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
    let reader = JobReader::new(connector, request.budget.clone(), freshness);
    Ok(Box::new(FrozenSource::new(BoundFrozenReader::new(Box::new(reader), bind_postgres_jobs, Into::into), &request)?))
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for JobReader<R> {
    type Frame = JobRead;
    type Work = ClientReadMetrics;
    async fn observe(&mut self) -> Result<JobRead> {
        let captured =
            native::jobs::capture_with_objectives(&mut self.io, &self.host, self.port, &self.budget, &self.freshness)
                .await?;
        self.observed = true;
        Ok(captured)
    }
    async fn verify(&mut self) -> Result<bool> {
        Ok(self.observed)
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.io.metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
#[cfg(test)]
mod tests;
