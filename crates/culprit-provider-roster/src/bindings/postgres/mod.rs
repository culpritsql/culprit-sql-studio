//! Bind settled Postgres operations and owner-native plans at provider registration.
use crate::postgres::interactive::{bind_plan, bind_sessions};
use crate::{BuiltinSafety, ProviderDeclaration, TelemetryProvider, TelemetryRequest};
use culprit_core::{LiveState, SnapshotAcquisition};
use culprit_model::{
    Engine, SessionAction, error::Result, i18n::Message, interactive::ResultSet, snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_postgres_host::native::component_version;
use culprit_protocol::{SessionActionOutcome, SessionActionTarget};
use std::sync::Arc;

use culprit_postgres_host::PostgresHost;

pub fn declaration() -> ProviderDeclaration {
    PostgresBinding::declaration(
        recipes::declarations(),
        recipes::profile_selectors(),
        Some(BuiltinSafety { component: component_version(), verifier: Arc::new(builtin_safety::verify) }),
        None,
    )
}

/// For the tests of other packages. The boundary guard keeps it out of every program.
#[cfg(feature = "test-support")]
pub mod test_support {
    pub use crate::postgres::captures::{bind_postgres_activity, bind_postgres_blocking};
}

impl PostgresBinding {
    #[cfg(test)]
    fn new(spec: &culprit_protocol::connection::ConnectionSpec) -> Result<Self> {
        culprit_postgres_host::native::PostgresProvider::new(spec).map(Self)
    }
}

mod builtin_safety;
mod captures;
mod interactive;
mod recipes;
mod snapshot;
mod telemetry;

impl crate::adapter::Projection for PostgresHost {
    const SCAN_BUDGET: Self::ScanBudget = ();

    fn snapshot(input: Self::Acquisition, options: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        snapshot::bind(input, options)
    }

    fn plan(_: Engine, input: Self::Plan) -> Result<Plan> {
        bind_plan(input)
    }

    fn sessions(owner: Engine, input: Self::Live) -> Result<LiveState> {
        Ok(bind_sessions(owner, input))
    }
}

type PostgresBinding = crate::adapter::Adapter<PostgresHost>;

#[async_trait::async_trait]
impl crate::ProviderReads for PostgresBinding {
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
        let bound = crate::postgres::captures::bind_postgres_progress(read, None)?;
        let mut progress = crate::postgres::captures::project_postgres_progress(session, bound);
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
impl crate::Provider for PostgresBinding {
    fn as_telemetry(&self) -> Option<&dyn crate::TelemetryProvider> {
        Some(self)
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
