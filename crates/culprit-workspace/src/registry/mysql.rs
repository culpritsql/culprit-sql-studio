//! Bind the MySQL driver's settled replies at the installed provider boundary.

use culprit_core::{
    ChangeEvent, DeadlockReport, EngineAccess, ExplainMode, LiveState, LockWait, Plan, Provider, QueryProgress,
    RecordedStatement, ResolvedEngine, Result, ResultSet, ServerInfo, SessionAction, SessionActionOutcome,
    SessionActionTarget, SnapshotAcquisition, SnapshotOptions, TelemetryProvider, WaitSample,
    changes::{Period, PeriodData},
};
use culprit_model::{ComponentVersion, NativeIdentity};
use culprit_mysql_provider::{MysqlPlan, MysqlProvider, component_version};
use culprit_protocol::SourceShutdown;

pub(super) struct MysqlBinding(pub(super) MysqlProvider);

#[async_trait::async_trait]
impl Provider for MysqlBinding {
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
        self.0.acquire(connection, options).await.map(SnapshotAcquisition::from_mysql)
    }

    async fn explain_recorded(&self, statement: RecordedStatement<'_>) -> Result<Plan> {
        bind_plan(self.engine(), self.0.explain_recorded(statement.sql()).await?)
    }

    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        bind_plan(self.engine(), self.0.explain(sql, mode).await?)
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

    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.0.run(sql, limit).await
    }

    async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.0.preview(sql, limit).await
    }

    async fn execute(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.0.execute(sql, limit).await
    }
}

fn bind_plan(owner: ResolvedEngine, plan: MysqlPlan) -> Result<Plan> {
    if plan.engine_id() != &owner.id() {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    Plan::new(plan.into_parts().0)
}
