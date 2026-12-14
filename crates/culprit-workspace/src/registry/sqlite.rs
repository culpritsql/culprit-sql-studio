//! Compose settled SQLite file reads using the admitted host interfaces.
mod capture;
mod observation;
pub(super) mod recipes;
#[cfg(test)]
mod tests;
use crate::{Provider, ProviderReadContext, ProviderReads, TelemetryProvider};
use culprit_core::{LiveState, SnapshotAcquisition};
use culprit_model::ComponentVersion;
use culprit_model::{
    Ability, ResolvedEngine, ServerInfo,
    error::Result,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::SourceShutdown;
use culprit_protocol::connection::ConnectionSpec;
use culprit_sqlite_provider::{SqliteProvider, component_version};

pub(super) struct SqliteBinding(SqliteProvider);

impl SqliteBinding {
    pub(super) fn open(spec: &ConnectionSpec, context: ProviderReadContext) -> Result<Self> {
        let owner = super::driver_owner(spec, &context, culprit_portable_roster::engine_ids::SQLITE)?;
        let observer = observation::observe(&context);
        let driver = SqliteProvider::new_in(spec, owner, observer)?;
        context.complete_reader_coverage();
        Ok(Self(driver))
    }
}

#[async_trait::async_trait]
impl ProviderReads for SqliteBinding {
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
}

#[async_trait::async_trait]
impl Provider for SqliteBinding {
    fn as_telemetry(&self) -> Option<&dyn TelemetryProvider> {
        Some(self)
    }
    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        let plan = self.0.explain(sql, mode).await?;
        let owner = self.engine().id();
        let registration = culprit_portable_roster::PLAN_REGISTRATIONS
            .iter()
            .find(|registration| registration.id == &owner)
            .ok_or(culprit_model::EngineRefusal::ParserNotInstalled { id: owner })?;
        let scope = culprit_plans::PlanScope { registrations: std::slice::from_ref(registration), admission: None };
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
