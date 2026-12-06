//! Compose settled SQLite file reads using the admitted host interfaces.
mod capture;
pub(super) mod recipes;
#[cfg(test)]
mod tests;
use culprit_core::{
    Ability, ConnectionSpec, ExplainMode, LiveState, Plan, Provider, ProviderReadContext, ResolvedEngine, Result,
    ResultSet, ServerInfo, SnapshotAcquisition, SnapshotOptions, TelemetryProvider,
};
use culprit_model::ComponentVersion;
use culprit_protocol::SourceShutdown;
use culprit_sqlite_provider::{SqliteProvider, component_version};

pub(super) struct SqliteBinding(SqliteProvider);

impl SqliteBinding {
    pub(super) fn open(spec: &ConnectionSpec, context: ProviderReadContext) -> Result<Self> {
        SqliteProvider::new_with_read_context(spec, context).map(Self)
    }
}

#[async_trait::async_trait]
impl Provider for SqliteBinding {
    fn as_telemetry(&self) -> Option<&dyn TelemetryProvider> {
        Some(self)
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
        self.0.acquire(connection, options).await.map(SnapshotAcquisition::from_sqlite)
    }

    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        let plan = self.0.explain(sql, mode).await?;
        let scope =
            culprit_plans::PlanScope { registrations: culprit_portable_roster::PLAN_REGISTRATIONS, admission: None };
        culprit_plans::finish_in(Plan::new(plan)?, scope)
    }

    async fn live(&self) -> Result<LiveState> {
        Err(self.engine().refused(Ability::Sessions))
    }

    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.0.run(sql, limit).await
    }

    async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.0.preview(sql, limit).await
    }
}
