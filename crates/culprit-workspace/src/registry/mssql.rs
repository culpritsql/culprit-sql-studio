//! Bind the SQL Server driver's settled results at native provider registration.
use culprit_core::{
    ChangeEvent, DeadlockReport, EngineAccess, ExplainMode, LiveState, LockWait, Plan, PopulationAcquisition, Provider,
    QueryProgress, ResolvedEngine, Result, ResultSet, ServerInfo, ServerStatement, SessionAction, SessionActionOutcome,
    SessionActionTarget, SnapshotAcquisition, SnapshotOptions, TelemetryProvider, WaitSample,
    changes::{Period, PeriodData},
    facts::mssql::bind_plan,
    telemetry::{RetainedActualPlan, RetainedActualPlanRequest},
};
use culprit_model::{ComponentVersion, DatabaseIdentity, NativeIdentity};
use culprit_mssql_provider::{MssqlProvider, component_version};
use culprit_protocol::SourceShutdown;

pub(super) struct MssqlBinding(pub(super) MssqlProvider);

#[async_trait::async_trait]
impl Provider for MssqlBinding {
    fn as_telemetry(&self) -> Option<&dyn TelemetryProvider> {
        Some(&self.0)
    }

    fn collector_version(&self) -> ComponentVersion {
        component_version()
    }

    fn engine(&self) -> ResolvedEngine {
        self.0.engine()
    }

    fn source_shutdown(&self) -> SourceShutdown {
        self.0.source_shutdown()
    }

    async fn probe(&self) -> Result<ServerInfo> {
        self.0.probe().await
    }

    async fn acquire(&self, connection: &str, options: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        self.0.acquire(connection, options).await
    }

    async fn acquire_populations(&self, connection: &str, options: &SnapshotOptions) -> Result<PopulationAcquisition> {
        self.0.acquire_populations(connection, options).await
    }

    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        bind_plan(self.0.explain(sql, mode).await?)
    }

    async fn interrupt_session(
        &self,
        target: &SessionActionTarget,
        action: SessionAction,
    ) -> Result<SessionActionOutcome> {
        self.0.interrupt_session(target, action).await
    }

    async fn lock_waits(&self) -> Result<Vec<LockWait>> {
        self.0.lock_waits().await
    }

    async fn deadlocks_in(&self, since_hours: f64, _engine: EngineAccess) -> Result<DeadlockReport> {
        self.0.deadlocks(since_hours).await
    }

    async fn recorded_changes_in(&self, since: &str, _engine: EngineAccess) -> Result<Vec<ChangeEvent>> {
        self.0.recorded_changes(since).await
    }

    async fn wait_sample(&self, seconds: u32) -> Result<WaitSample> {
        self.0.wait_sample(seconds).await
    }

    async fn period_stats(
        &self,
        baseline: &Period,
        recent: &Period,
        population: Option<&NativeIdentity>,
    ) -> Result<Option<PeriodData>> {
        self.0.period_stats(baseline, recent, population).await
    }

    async fn query_progress(&self, session: &str, with_plan: bool) -> Result<QueryProgress> {
        self.0.query_progress(session, with_plan).await
    }

    async fn live(&self) -> Result<LiveState> {
        self.0.live().await
    }

    async fn live_with_database(&self) -> Result<(LiveState, Option<DatabaseIdentity>)> {
        self.0.live_with_database().await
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

    async fn stored_plan(&self, query_id: &str, plan_id: &str) -> Result<Option<Plan>> {
        self.0.stored_plan(query_id, plan_id).await?.map(bind_plan).transpose()
    }

    async fn last_actual_plan(&self, request: &RetainedActualPlanRequest) -> Result<RetainedActualPlan> {
        self.0.last_actual_plan(request).await
    }

    async fn statement_types(&self, sql: &str) -> Result<Option<Vec<ServerStatement>>> {
        Ok(self
            .0
            .statement_types(sql)
            .await?
            .map(|labels| labels.into_iter().map(|label| ServerStatement::for_engine(self.engine(), label)).collect()))
    }
}
