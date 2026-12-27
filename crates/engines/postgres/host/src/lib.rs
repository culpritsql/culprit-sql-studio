//! Bind settled Postgres operations and owner-native plans at provider registration.
use crate::interactive::{bind_plan, bind_sessions};
use culprit_core::{LiveState, SnapshotAcquisition};
use culprit_model::{
    Engine, ServerInfo, SessionAction,
    error::Result,
    i18n::Message,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_postgres_provider::{PostgresProvider, component_version, recipes::DECLARED_READS};
use culprit_protocol::{SessionActionOutcome, SessionActionTarget, connection::ConnectionSpec};
use culprit_provider_contract::{
    BuiltinSafety, Provider, ProviderConstructionPolicy, ProviderDeclaration, ProviderReadContext, ProviderReads,
    TelemetryProvider, TelemetryRequest,
};
use std::sync::Arc;

pub fn declaration() -> ProviderDeclaration {
    ProviderDeclaration {
        engine: culprit_portable_roster::engine_ids::POSTGRES,
        reads: DECLARED_READS,
        construction: ProviderConstructionPolicy::DeferredNativeWork,
        open: |spec, owner, context| Ok(Box::new(PostgresBinding::open(spec, owner, context)?)),
        recipes: recipes::declarations(),
        builtin_safety: Some(BuiltinSafety {
            component: component_version(),
            verifier: Arc::new(builtin_safety::verify),
        }),
        profile_selectors: recipes::profile_selectors(),
        cost_qualification: None,
    }
}

/// For the tests of other packages. The boundary guard keeps it out of every program.
#[cfg(feature = "test-support")]
pub mod test_support {
    pub use crate::captures::{bind_postgres_activity, bind_postgres_blocking};
}

struct PostgresBinding(PostgresProvider);

impl PostgresBinding {
    fn open(spec: &ConnectionSpec, owner: Engine, context: ProviderReadContext) -> Result<Self> {
        let driver = PostgresProvider::new_in(spec, owner, culprit_pgwire_host::observe(&context))?;
        context.complete_reader_coverage();
        Ok(Self(driver))
    }
    #[cfg(test)]
    fn new(spec: &ConnectionSpec) -> Result<Self> {
        PostgresProvider::new(spec).map(Self)
    }
}

mod builtin_safety;
mod captures;
mod interactive;
mod recipes;
mod snapshot;
mod telemetry;

#[async_trait::async_trait]
impl ProviderReads for PostgresBinding {
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        self.0.source_shutdown()
    }
    fn collector_version(&self) -> culprit_model::ComponentVersion {
        component_version()
    }
    fn engine(&self) -> Engine {
        self.0.engine()
    }
    async fn probe(&self) -> Result<ServerInfo> {
        self.0.probe().await
    }
    async fn acquire(&self, connection: &str, options: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        snapshot::bind(self.0.acquire(connection, options).await?, options)
    }
    async fn lock_waits(&self) -> Result<culprit_core::ListedLocks> {
        self.0.lock_waits().await.map(|locks| locks.map_native(|never| match never {}))
    }
    async fn deadlocks_in(
        &self,
        since_hours: f64,
        _engine: culprit_model::engine_access::EngineAccess,
    ) -> Result<culprit_model::deadlock::DeadlockReport> {
        self.0.deadlocks(since_hours).await
    }
    async fn recorded_changes_in(
        &self,
        since: &str,
        _engine: culprit_model::engine_access::EngineAccess,
    ) -> Result<Vec<culprit_core::ChangeEvent>> {
        self.0
            .recorded_changes(since)
            .await
            .map(|changes| changes.into_iter().map(culprit_core::ChangeEvent::from_catalog_change).collect())
    }
    async fn wait_sample(&self, seconds: u32) -> Result<culprit_core::WaitSample> {
        self.0.wait_sample(seconds).await.map(culprit_model::waits::WaitSample::for_display)
    }
    async fn query_progress(&self, session: &str, with_plan: bool) -> Result<culprit_core::QueryProgress> {
        let (read, plan) = self.0.query_progress(session, with_plan).await?;
        let bound = crate::captures::bind_postgres_progress(read, None)?;
        let mut progress = crate::captures::project_postgres_progress(session, bound);
        if let Some(plan) = plan {
            match plan.explain().await.and_then(bind_plan) {
                Ok(mut plan) => {
                    plan.edit_portable(|plan| {
                        plan.raw = None;
                        Ok(())
                    })?;
                    progress.plan = Some(plan);
                }
                Err(error) => {
                    let failed =
                        culprit_model::message!("provider.postgres.progress.plan_failed", error = &error.message);
                    progress.note = Some(match progress.note.take() {
                        Some(base) => Message::append_paragraph(base.into_message(), failed).into(),
                        None => failed.into(),
                    });
                }
            }
        }
        Ok(progress)
    }
}

#[async_trait::async_trait]
impl Provider for PostgresBinding {
    fn as_telemetry(&self) -> Option<&dyn TelemetryProvider> {
        Some(self)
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
    async fn explain_recorded(&self, statement: culprit_protocol::RecordedStatement<'_>) -> Result<Plan> {
        bind_plan(self.0.explain_recorded(statement).await?)
    }
    async fn explain_hypothetical(&self, sql: &str, indexes: &[String]) -> Result<Plan> {
        bind_plan(self.0.explain_hypothetical(sql, indexes).await?)
    }
    async fn live(&self) -> Result<LiveState> {
        self.0.live().await.map(|read| bind_sessions(self.0.engine(), read))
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
#[async_trait::async_trait]
impl TelemetryProvider for PostgresBinding {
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
            TelemetryRequest::Profiled { request, profile } if profile.qualification().is_some() => {
                recipes::profile_source(&self.0, request, profile)
            }
            TelemetryRequest::Profiled { request, profile } => {
                let policy = profile
                    .builtin_policy()
                    .ok_or_else(|| culprit_model::error_detail::CollectionStop::SourceChanged.error())?;
                if !builtin_safety::verify(policy)? {
                    return Err(culprit_model::error_detail::CollectionStop::SourceChanged.error());
                }
                telemetry::safety_source(&self.0, request, profile)
            }
        }
    }
    async fn telemetry_resources(
        &self,
        request: &culprit_protocol::ResourceDiscoveryRequest,
    ) -> Result<Vec<culprit_core::telemetry::CollectionResource>> {
        telemetry::resources(&self.0, request).await
    }
}

/// What the tests of a scheduled read expect of its approval.
#[cfg(test)]
#[path = "../../../../../tests/support/capture_fixtures/baseline_profile.rs"]
mod baseline_profile;
#[cfg(test)]
mod fixtures;

#[cfg(test)]
mod scan;

#[test]
fn dated_postgres_indexes_keep_the_original_schema_table_and_index_boundaries() {
    use culprit_model::events::EventTable;
    use culprit_postgres_knowledge::interactive::decode_index_created;

    let event = |schema: &str, table: &str, index: &str| {
        let row = fixtures::row(&[
            ("schema", Some(schema)),
            ("table_name", Some(table)),
            ("index_name", Some(index)),
            ("at", Some("2026-01-01T00:00:00Z")),
        ]);
        culprit_core::ChangeEvent::from_catalog_change(decode_index_created(&row).unwrap().into_event())
    };

    let ordinary = event("public", "orders", "idx_orders_date");
    assert_eq!(ordinary.id, "index:public.orders.idx_orders_date:2026-01-01T00:00:00Z");
    let schema = event("sales.eu", "orders", "recent");
    let table = event("sales", "eu.orders", "recent");
    let index = event("sales", "eu", "orders.recent");
    assert_ne!(schema.id, table.id);
    assert_ne!(table.id, index.id);
    assert_ne!(schema.id, index.id);
    assert_eq!(schema.table, Some(EventTable::new("sales.eu", "orders")));
    assert_eq!(table.table, Some(EventTable::new("sales", "eu.orders")));
    assert_eq!(index.table, Some(EventTable::new("sales", "eu")));
    assert_eq!(index.object.as_deref(), Some("orders.recent"));
}
