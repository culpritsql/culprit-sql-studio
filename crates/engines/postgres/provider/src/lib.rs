//! Postgres provider for Culprit: read-only snapshots from the statistics views, plans via EXPLAIN, live sessions.

pub mod capture;
mod checked;
mod collect;
mod execution;
#[cfg(test)]
mod interactive_tests;
#[cfg(test)]
#[path = "../../../../../tests/support/interruptions.rs"]
mod interruptions;
#[cfg(test)]
#[path = "../../../../../tests/support/leaving.rs"]
mod leaving;
pub(crate) use culprit_pgwire_host::connect;
pub(crate) use culprit_pgwire_host::generic;
use culprit_postgres_knowledge::reads::locks;
#[cfg(test)]
mod cleanup;
mod jobs;
mod memory;
use culprit_postgres_knowledge::plan_capture as native_plan;
use culprit_postgres_knowledge::probe;
pub use culprit_postgres_knowledge::reads;
#[cfg(any(test, feature = "native-test-support"))]
use culprit_postgres_knowledge::reads::catalog;
use culprit_postgres_knowledge::reads::pressure;
use culprit_postgres_knowledge::reads::{native, recorded};
pub use native_plan::PostgresPlan;
mod progress;
mod read;
pub(crate) mod rows {
    #[cfg(any(test, feature = "native-test-support"))]
    pub(crate) use culprit_pgwire::rows::Row;
    #[cfg(any(test, feature = "native-test-support"))]
    pub(crate) use culprit_pgwire::rows::tagged;
    #[cfg(test)]
    pub(crate) use culprit_pgwire_host::rows::query;
    #[cfg(any(test, feature = "native-test-support"))]
    pub(crate) use culprit_postgres_knowledge::family::quote_ident_for;

    #[cfg(any(test, feature = "native-test-support"))]
    pub(crate) fn quote_ident(name: &str) -> String {
        quote_ident_for(&culprit_postgres_portable::PROFILE, name).unwrap_or_else(|_| "…".to_owned())
    }
}
pub mod safety;
mod server_log;
mod sessions;
pub mod sources;
use culprit_postgres_knowledge::plan_tables as tables;
mod telemetry;
mod trust;
mod wire;
mod workload;

use culprit_model::snapshot_options::SnapshotOptions;
use culprit_model::{
    ComponentVersion, Engine, Environment, Error, Result, ServerInfo, SessionAction,
    interactive::{ExplainMode, ResultSet},
    limits::OBSERVE_TIMEOUT,
    t,
};
use culprit_pgwire_host::{COLLECTOR, Connector, INTERACTIVE, SqlExecutor};
use culprit_postgres_knowledge::backend_activity::LiveSessions;
pub use culprit_postgres_knowledge::statements::workload::{leading_keyword, plannable};
use culprit_protocol::{SessionActionOutcome, SessionActionTarget};
use culprit_protocol::{SourceShutdown, connection::ConnectionSpec, query_definitions::seen::SeenStatements};
use culprit_read::LastRead;
use std::sync::Arc;

/// Identity of this crate's collector and native-plan parser, including a build revision when supplied.
pub fn component_version() -> ComponentVersion {
    ComponentVersion::package(
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        option_env!("CULPRIT_BUILD_REVISION").or(option_env!("GITHUB_SHA")),
    )
}

static DRIVER: culprit_read::DriverProfile = culprit_read::DriverProfile::new(&culprit_postgres_portable::PROFILE);

#[cfg(test)]
fn fixture_owner() -> Engine {
    DRIVER.owner()
}

pub struct PostgresProvider {
    freshness: jobs::FreshnessObjectives,
    connector: Connector,
    executor: SqlExecutor,
    environment: Environment,
    last_statements: capture::LastStatements,
    /// What the reads before have learned, wherever the host keeps it.
    seen: LastRead<dyn SeenStatements>,
    followed: server_log::Followed,
}

impl PostgresProvider {
    pub fn new(spec: &ConnectionSpec) -> Result<Self> {
        if spec.engine.is_some() {
            return Self::new_in(spec, DRIVER.owner(), None);
        }
        let mut standalone = spec.copy_with_credentials();
        standalone.engine = Some(culprit_postgres_portable::ID);
        Self::new_in(&standalone, DRIVER.owner(), None)
    }

    pub fn new_in(
        spec: &ConnectionSpec,
        owner: Engine,
        observer: Option<std::sync::Arc<dyn culprit_pgwire_host::connect::WireObserver>>,
    ) -> Result<Self> {
        if let Some(engine) = &spec.engine
            && engine != &culprit_postgres_portable::ID
        {
            return Err(Error::invalid(t!("provider.postgres.error.other_engine", engine = engine.to_string())));
        }
        let connector = crate::wire::connector(spec, owner)?.with_observer(observer);
        Ok(PostgresProvider {
            freshness: jobs::FreshnessObjectives::from_connection(spec)?,
            executor: SqlExecutor::with_connector(spec, connector.clone()),
            connector,
            environment: spec.environment,
            last_statements: Default::default(),
            seen: Default::default(),
            followed: Default::default(),
        })
    }

    async fn recorded_text(&self, statement: culprit_protocol::RecordedStatement<'_>) -> Result<String> {
        let scope = read::ApplicationReadScope::until(tokio::time::Instant::now() + OBSERVE_TIMEOUT);
        let mut reader = read::ReadSession::application(self.connector.clone(), INTERACTIVE, scope);
        let result = trust::recorded::resolve(&mut reader, statement, self.connector.owner().spec()).await;
        reader.finish(result).await
    }
}

impl PostgresProvider {
    pub fn source_shutdown(&self) -> SourceShutdown {
        self.connector.source_shutdown()
    }

    pub fn journal_sessions(&self, journal: std::sync::Arc<dyn culprit_protocol::lost_read::SessionJournal>) {
        self.connector.journal_sessions(journal);
    }

    pub fn remember_statements(&self, seen: Arc<dyn SeenStatements>) {
        self.seen.set(seen);
    }

    pub(crate) fn seen_statements(&self) -> Option<Arc<dyn SeenStatements>> {
        self.seen.get()
    }

    pub async fn lost_read(
        &self,
        sessions: &culprit_protocol::lost_read::RecordedSessions,
    ) -> culprit_protocol::lost_read::ReadCheck {
        self.connector.check_lost_read(sessions).await
    }

    pub fn engine(&self) -> Engine {
        self.connector.owner()
    }

    pub async fn probe(&self) -> Result<ServerInfo> {
        let scope = read::ApplicationReadScope::until(tokio::time::Instant::now() + OBSERVE_TIMEOUT);
        let mut reader = read::ReadSession::application(self.connector.clone(), COLLECTOR, scope);
        let result = probe::probe(&mut reader, &self.connector.host, self.connector.owner())
            .await
            .map(|probe| probe.server_info());
        reader.finish(result).await
    }

    pub async fn acquire(
        &self,
        connection: &str,
        options: &SnapshotOptions,
    ) -> Result<culprit_postgres_knowledge::scan::PostgresScan> {
        options.require_default_workload_population()?;
        collect::snapshot(&self.connector, self.environment, connection, options, &self.freshness).await
    }

    pub async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<PostgresPlan> {
        let (mut plan, session) = self.executor.explain(sql, mode, wire::decode_plan).await?;
        if let Some(session) = session {
            let filled = session
                .work(async {
                    tables::fill(&mut culprit_pgwire_host::BorrowedQuery(session.client()), &mut plan).await;
                    Ok(plan)
                })
                .await;
            return session.finish(filled).await;
        }
        Ok(plan)
    }

    pub async fn interrupt_session(
        &self,
        target: &SessionActionTarget,
        action: SessionAction,
    ) -> Result<SessionActionOutcome> {
        sessions::interrupt(&self.connector, self.environment, target, action).await
    }

    pub async fn lock_waits(&self) -> Result<culprit_protocol::activity::ListedLocks<std::convert::Infallible>> {
        let session = self.connector.connect_settled(INTERACTIVE).await?;
        let mut query = culprit_pgwire_host::BorrowedQuery(session.client());
        let outcome = session.work(locks::lock_waits(&mut query)).await;
        session.finish(outcome).await.map(culprit_protocol::activity::ListedLocks::without_cost)
    }

    pub async fn deadlocks(&self, since_hours: f64) -> Result<culprit_model::plan::DeadlockReport> {
        let scope = read::ApplicationReadScope::until(tokio::time::Instant::now() + OBSERVE_TIMEOUT);
        let mut reader = read::ReadSession::application(self.connector.clone(), INTERACTIVE, scope);
        let result = locks::recent(&mut reader, since_hours).await;
        reader.finish(result).await
    }

    pub async fn recorded_changes(&self, since: &str) -> Result<Vec<culprit_model::catalog::CatalogChangeEvent>> {
        let scope = read::ApplicationReadScope::until(tokio::time::Instant::now() + OBSERVE_TIMEOUT);
        let mut reader = read::ReadSession::application(self.connector.clone(), INTERACTIVE, scope);
        let result = recorded::changes(&mut reader, since).await;
        reader.finish(result).await
    }

    pub async fn wait_sample(&self, seconds: u32) -> Result<culprit_model::waits::WaitSample> {
        let sampling = std::time::Duration::from_secs(seconds.into()) + INTERACTIVE.statement_timeout;
        let session = self.connector.connect_settled_for(INTERACTIVE, sampling).await?;
        let mut query = culprit_pgwire_host::BorrowedQuery(session.client());
        let outcome = session.work(crate::pressure::sample(&mut query, seconds, tokio::time::sleep)).await;
        session.finish(outcome).await
    }

    pub async fn explain_recorded(&self, statement: culprit_protocol::RecordedStatement<'_>) -> Result<PostgresPlan> {
        let text = self.recorded_text(statement).await?;
        self.explain(&text, ExplainMode::Estimated).await
    }

    pub async fn explain_hypothetical(&self, sql: &str, indexes: &[String]) -> Result<PostgresPlan> {
        let session = self.connector.connect_settled(INTERACTIVE).await?;
        let outcome = session
            .work(async {
                let client = session.client();
                let mut plan = self
                    .executor
                    .virtual_indexes(&session, sql, indexes, &wire::VIRTUAL_INDEXES, wire::decode_plan)
                    .await?;
                tables::fill(&mut culprit_pgwire_host::BorrowedQuery(client), &mut plan).await;
                Ok(plan)
            })
            .await;
        session.finish(outcome).await
    }

    pub async fn query_progress(
        &self,
        session: &str,
        with_plan: bool,
    ) -> Result<(culprit_postgres_knowledge::request_work::acquisition::ProgressRead, Option<RunningPlan<'_>>)> {
        let read = progress::query_progress(&self.connector, session).await?;
        let running = read.actor.as_ref().is_some_and(|actor| actor.key.request.is_some());
        let plan = if with_plan && running {
            read.sql.as_ref().map(|sql| RunningPlan { provider: self, session: session.to_owned(), sql: sql.clone() })
        } else {
            None
        };
        Ok((read, plan))
    }

    pub async fn live(&self) -> Result<LiveSessions> {
        sessions::live(&self.connector, self.environment).await
    }

    pub async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        let statement = culprit_model::sql::read_only_statement_for_grammar(sql, self.connector.owner())?;
        self.executor.run(statement, limit).await
    }

    pub async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        let statement = culprit_model::sql::read_only_statement_for_grammar(sql, self.connector.owner())?;
        self.executor.preview(statement, limit).await
    }

    pub async fn execute(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.executor.execute(sql, limit).await
    }
}

/// The optional plan uses the same provider and the SQL read from the selected backend.
pub struct RunningPlan<'a> {
    provider: &'a PostgresProvider,
    session: String,
    sql: String,
}
impl RunningPlan<'_> {
    pub async fn explain(self) -> Result<PostgresPlan> {
        let conn = self.provider.connector.connect_settled(INTERACTIVE).await?;
        let authorization = conn
            .work(async {
                let client = conn.client();
                if !trust::elevated(client).await? {
                    return Ok(true);
                }
                let pid = self
                    .session
                    .trim()
                    .parse::<i32>()
                    .map_err(|_| Error::invalid(t!("provider.postgres.error.session_not_pid")))?;
                trust::session_is_own(client, pid).await
            })
            .await;
        if !conn.finish(authorization).await? {
            return Err(trust::not_its_own());
        }
        self.provider.explain(&self.sql, ExplainMode::Estimated).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::ErrorCode;

    #[test]
    fn rejects_other_engines() {
        let spec = ConnectionSpec {
            engine: Some(culprit_model::EngineId::from_static("mssql")),
            host: "h".into(),
            ..Default::default()
        };
        let error = PostgresProvider::new(&spec).err().unwrap();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_eq!(error.message, "This connection is for mssql, not PostgreSQL");
    }

    #[tokio::test]
    async fn production_measurements_reject_mutations_and_locking_reads_before_connecting() {
        use culprit_protocol::connection::{ConnectionEndpoint, ConnectionTransport};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingRoute(AtomicUsize);
        #[async_trait::async_trait]
        impl ConnectionTransport for CountingRoute {
            async fn endpoint(&self, _: &str, _: u16) -> Result<ConnectionEndpoint> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(Error::new(ErrorCode::ConnectionFailed, "dialed"))
            }
        }

        let route = Arc::new(CountingRoute(AtomicUsize::new(0)));
        let provider = PostgresProvider::new(&ConnectionSpec {
            engine: Some(culprit_postgres_portable::ID),
            host: "db.example.test".into(),
            environment: Environment::Production,
            transport: Some(route.clone()),
            ..Default::default()
        })
        .unwrap();

        for statement in [
            "UPDATE orders SET total = 0",
            "DELETE FROM orders",
            "SELECT * FROM orders FOR UPDATE",
            "SELECT pg_advisory_lock(1)",
            "SELECT set_config('work_mem', '64MB', false)",
        ] {
            let error = provider.explain(statement, ExplainMode::Analyze).await.unwrap_err();
            assert_eq!(error.code, ErrorCode::PermissionDenied, "{statement}");
            assert_eq!(error.message, t!("engine.execution.reads_only"), "{statement}");
            assert_eq!(route.0.load(Ordering::SeqCst), 0, "dialed for `{statement}`");
        }

        assert_eq!(
            provider.explain("SELECT 1", ExplainMode::Analyze).await.unwrap_err().code,
            ErrorCode::ConnectionFailed
        );
        assert_eq!(route.0.swap(0, Ordering::SeqCst), 1);

        assert_eq!(
            provider.explain("UPDATE orders SET total = 0", ExplainMode::Estimated).await.unwrap_err().code,
            ErrorCode::ConnectionFailed
        );
        assert_eq!(route.0.load(Ordering::SeqCst), 1);
    }
}

/// Nonce-owned test actors only; this feature grants no source or policy authority.
#[cfg(any(test, feature = "native-test-support"))]
pub mod native_test_support;
