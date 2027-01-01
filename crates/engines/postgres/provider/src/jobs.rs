//! Native failure diagnostics opt into the same bounded job reader used by explicit retained collection.
use crate::{
    connect::Connector,
    native,
    read::{NativeRead, ReadSession},
};
use culprit_model::Result;
use culprit_model::releases::Releases;
use culprit_postgres_knowledge::reads::Read;
use culprit_postgres_knowledge::timescale::jobs::acquisition::{JobRead, SettledJobs};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{CollectionBudget, NativeReadContext, SourceShutdown, text_query::ReadBinding};
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};

pub(crate) use culprit_postgres_knowledge::reads::freshness::FreshnessObjectives;

pub(crate) async fn collect(
    connector: &Connector,
    scope: crate::read::ApplicationReadScope,
    freshness: &FreshnessObjectives,
) -> SettledJobs {
    let budget = Read::Jobs.bounded(&CollectionBudget::default());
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
    let result = native::jobs::capture_with_objectives(reader, host, port, budget, freshness, None, None).await;
    SettledJobs { original: result, shutdown: reader.close().await, byte_limit: budget.total_bytes as usize }
}

pub struct JobReader<R = ReadSession> {
    io: R,
    host: String,
    port: u16,
    budget: CollectionBudget,
    profile: Option<NativeProfileGuard>,
    approved: Option<Releases>,
    /// The server and the connection of a read that is complete.
    observed: Option<(NativeReadContext, Option<u64>)>,
    freshness: FreshnessObjectives,
}
impl JobReader {
    pub(crate) fn new(
        connector: Connector,
        budget: CollectionBudget,
        freshness: FreshnessObjectives,
        profile: Option<NativeProfileGuard>,
        approved: Option<Releases>,
    ) -> Self {
        let (host, port) = (connector.host.clone(), connector.port);
        let mut io = ReadSession::new(connector, budget.clone());
        if let Some(guard) = &profile {
            io = io.with_profile(guard.clone());
        }
        Self { io, host, port, budget, profile, approved, observed: None, freshness }
    }
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for JobReader<R> {
    type Frame = JobRead;
    type Work = ClientReadMetrics;
    async fn observe(&mut self) -> Result<JobRead> {
        self.observed = None;
        let binding = self.profile.as_ref().map(|guard| guard as &dyn ReadBinding);
        let captured = native::jobs::capture_with_objectives(
            &mut self.io,
            &self.host,
            self.port,
            &self.budget,
            &self.freshness,
            binding,
            self.approved,
        )
        .await?;
        self.observed = Some((captured.context.clone(), self.io.connection_generation()));
        Ok(captured)
    }
    async fn verify(&mut self) -> Result<bool> {
        let Some((context, generation)) = &self.observed else { return Ok(false) };
        let current = self.io.connection_generation();
        if let Some(profile) = &self.profile {
            profile.verify_final(context, current)?;
        }
        Ok(*generation == current)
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
            profile: None,
            approved: None,
            observed: None,
            freshness: FreshnessObjectives::default(),
        }
    }

    pub fn approved_for(mut self, profile: NativeProfileGuard, releases: Releases) -> Self {
        (self.profile, self.approved) = (Some(profile), Some(releases));
        self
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
