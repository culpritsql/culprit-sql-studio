//! Native failure diagnostics opt into the same bounded job reader used by explicit retained collection.
use crate::{
    connect::Connector,
    native,
    read::{NativeRead, ReadSession},
};
use culprit_model::Result;
use culprit_postgres_knowledge::reads::recipes::Route;
use culprit_postgres_knowledge::timescale::jobs::acquisition::{JobRead, SettledJobs};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{CollectionBudget, SourceShutdown};
use culprit_read::NativeFrozenCapture;

pub(crate) use culprit_postgres_knowledge::reads::freshness::FreshnessObjectives;

pub(crate) async fn collect(
    connector: &Connector,
    scope: crate::read::ApplicationReadScope,
    freshness: &FreshnessObjectives,
) -> SettledJobs {
    let budget = Route::Jobs.bounded(&CollectionBudget::default());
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
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        self.io.stopped_read()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
#[cfg(any(test, feature = "native-test-support"))]
impl<R> JobReader<R> {
    pub fn from_fixture(io: R, budget: CollectionBudget) -> Self {
        Self {
            io,
            host: "fixture.invalid".into(),
            port: 9,
            budget,
            observed: false,
            freshness: FreshnessObjectives::default(),
        }
    }
}
#[cfg(any(test, feature = "native-test-support"))]
pub async fn collect_fixture<R: NativeRead>(
    io: &mut R,
    host: &str,
    port: u16,
    budget: &CollectionBudget,
) -> SettledJobs {
    collect_from(io, host, port, budget, &FreshnessObjectives::default()).await
}
