//! Bind settled Yugabyte operations and owner-native plans at provider registration.
use crate::interactive::{bind_plan, bind_progress, bind_sessions};
use culprit_core::{LiveState, SnapshotAcquisition};
use culprit_model::{
    Engine, ServerInfo,
    error::Result,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::connection::ConnectionSpec;
use culprit_provider_contract::{
    BuiltinSafety, Provider, ProviderConstructionPolicy, ProviderDeclaration, ProviderReadContext, ProviderReads,
    TelemetryProvider, TelemetryRequest,
};
use culprit_yugabyte_provider::{YugabyteProvider, component_version, recipes::DECLARED_READS};
use std::sync::Arc;

pub fn declaration() -> ProviderDeclaration {
    ProviderDeclaration {
        engine: culprit_portable_roster::engine_ids::YUGABYTE,
        reads: DECLARED_READS,
        construction: ProviderConstructionPolicy::DeferredNativeWork,
        open: |spec, owner, context| Ok(Box::new(YugabyteBinding::open(spec, owner, context)?)),
        recipes: recipes::declarations(),
        builtin_safety: Some(BuiltinSafety {
            component: component_version(),
            verifier: Arc::new(builtin_safety::verify),
        }),
        profile_selectors: recipes::profile_selectors(),
        cost_qualification: None,
    }
}

struct YugabyteBinding(YugabyteProvider);

impl YugabyteBinding {
    fn open(spec: &ConnectionSpec, owner: Engine, context: ProviderReadContext) -> Result<Self> {
        let driver = YugabyteProvider::new_in(spec, owner, culprit_pgwire_host::observe(&context))?;
        context.complete_reader_coverage();
        Ok(Self(driver))
    }
}

#[async_trait::async_trait]
impl ProviderReads for YugabyteBinding {
    fn engine(&self) -> Engine {
        self.0.engine()
    }
    fn collector_version(&self) -> culprit_model::ComponentVersion {
        component_version()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        self.0.source_shutdown()
    }
    async fn probe(&self) -> Result<ServerInfo> {
        self.0.probe().await
    }
    async fn acquire(&self, connection: &str, options: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        snapshot::bind(self.0.acquire(connection, options).await?, options)
    }
    async fn stored_plan(&self, query_id: &str, plan_id: &str) -> Result<Option<Plan>> {
        self.0.stored_plan(query_id, plan_id).await?.map(bind_plan).transpose()
    }
    async fn wait_sample(&self, seconds: u32) -> Result<culprit_core::WaitSample> {
        self.0.wait_sample(seconds).await.map(culprit_model::waits::WaitSample::for_display)
    }
    async fn query_progress(&self, id: &str, with_plan: bool) -> Result<culprit_core::QueryProgress> {
        self.0.query_progress(id, with_plan).await.map(bind_progress)
    }
}

#[async_trait::async_trait]
impl Provider for YugabyteBinding {
    fn as_telemetry(&self) -> Option<&dyn TelemetryProvider> {
        Some(self)
    }
    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        bind_plan(self.0.explain(sql, mode).await?)
    }
    async fn explain_hypothetical(&self, sql: &str, indexes: &[String]) -> Result<Plan> {
        bind_plan(self.0.explain_hypothetical(sql, indexes).await?)
    }
    async fn explain_recorded(&self, statement: culprit_protocol::RecordedStatement<'_>) -> Result<Plan> {
        bind_plan(self.0.explain_recorded(statement).await?)
    }
    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.0.run(sql, limit).await
    }
    async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.0.preview(sql, limit).await
    }
    async fn execute(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.0.execute(sql, limit).await
    }
    async fn live(&self) -> Result<LiveState> {
        self.0.live().await.map(|read| bind_sessions(self.0.engine(), read))
    }
    async fn interrupt_session(
        &self,
        target: &culprit_protocol::SessionActionTarget,
        action: culprit_model::SessionAction,
    ) -> Result<culprit_protocol::SessionActionOutcome> {
        self.0.interrupt_session(target, action).await
    }
}

mod builtin_safety;
mod captures;
mod interactive;
mod recipes;
mod snapshot;

#[async_trait::async_trait]
impl TelemetryProvider for YugabyteBinding {
    fn journal_sessions(&self, journal: std::sync::Arc<dyn culprit_protocol::lost_read::SessionJournal>) {
        self.0.journal_sessions(journal);
    }
    fn remember_statements(&self, seen: std::sync::Arc<dyn culprit_protocol::query_definitions::seen::SeenStatements>) {
        self.0.remember_statements(seen);
    }
    async fn check_lost_read(
        &self,
        sessions: &culprit_protocol::lost_read::RecordedSessions,
    ) -> culprit_protocol::lost_read::ReadCheck {
        self.0.lost_read(sessions).await
    }
    fn telemetry_source(&self, input: TelemetryRequest<'_>) -> Result<Box<culprit_core::telemetry::TelemetrySource>> {
        match input {
            TelemetryRequest::Ordinary(request) => recipes::open(&self.0, request),
            TelemetryRequest::Profiled { request, profile } => recipes::open_approved(&self.0, request, profile),
        }
    }
}

#[cfg(test)]
mod focus_fixture;
#[cfg(test)]
mod idle_blocker;
#[cfg(test)]
mod maintenance_progress;
#[cfg(test)]
mod progress_source;
#[cfg(test)]
mod real_server;
