//! Postgres provider for Culprit: read-only snapshots from the statistics views, plans via EXPLAIN, live sessions.

mod builtin_safety;
pub use builtin_safety::verify as verify_builtin_safety;
mod catalog;
mod collect;
pub(crate) use culprit_pgwire_host::connect;
mod deadlocks;
pub(crate) use culprit_pgwire_host::generic;
mod jobs;
mod memory;
mod native;
mod native_plan;
mod operations;
mod pressure;
mod probe;
mod progress;
mod read;
mod recorded;
pub(crate) mod rows {
    #[cfg(any(test, feature = "native-test-support"))]
    pub(crate) use culprit_pgwire::rows::tagged;
    pub(crate) use culprit_pgwire::rows::{Row, TAG};
    #[cfg(test)]
    pub(crate) use culprit_pgwire_host::rows::query_one;
    pub(crate) use culprit_pgwire_host::rows::{iso, query, quote_ident_for};

    #[cfg(any(test, feature = "native-test-support"))]
    pub(crate) fn quote_ident(name: &str) -> String {
        quote_ident_for(&culprit_postgres_portable::PROFILE, name)
    }
}
mod sessions;
mod signals;
pub mod sources;
pub use culprit_postgres_knowledge::native_failures::structured_logs;
mod tables;
mod telemetry;
mod timescale;
mod trust;
mod wire;
mod workload;

use async_trait::async_trait;
use culprit_core::engine_ids;
use culprit_core::{
    ConnectionSpec, Error, ExplainMode, LiveState, Plan, Provider, Result, ResultSet, ServerInfo, Session,
    SessionAction, SessionActionOutcome, SessionActionTarget, SnapshotAcquisition, SnapshotOptions, WaitStat,
    limits::OBSERVE_TIMEOUT, t,
};
use culprit_pgwire_host::{COLLECTOR, Connector, INTERACTIVE, SqlExecutor};
pub use workload::{leading_keyword, plannable};

/// Native source declarations share the dispatch catalog; live availability and work-cost qualification remain separate.
pub fn telemetry_recipes() -> Vec<culprit_core::telemetry::RecipeDescriptor> {
    telemetry::declarations()
}

/// Existing baseline readers capable of enforcing an independently admitted native profile. No admission is issued.
pub fn telemetry_profile_selectors() -> Vec<culprit_core::telemetry::RecipeSelector> {
    telemetry::profile_selectors()
}

/// Identity of this crate's collector and native-plan parser, including a build revision when supplied.
pub fn component_version() -> culprit_core::ComponentVersion {
    culprit_core::ComponentVersion::package(
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        option_env!("CULPRIT_BUILD_REVISION").or(option_env!("GITHUB_SHA")),
    )
}

fn native_roster() -> culprit_core::Roster {
    culprit_core::Roster::new([&culprit_postgres_portable::PROFILE], &[&culprit_postgres_portable::ID])
        .expect("one native profile has one engine id")
}

fn native_owner() -> culprit_core::ResolvedEngine {
    static OWNER: std::sync::OnceLock<culprit_core::ResolvedEngine> = std::sync::OnceLock::new();
    *OWNER.get_or_init(|| {
        native_roster().require(&culprit_postgres_portable::ID).expect("the native profile admits its own id")
    })
}

#[cfg(test)]
fn fixture_owner() -> culprit_core::ResolvedEngine {
    native_owner()
}

pub struct PostgresProvider {
    freshness: jobs::FreshnessObjectives,
    connector: Connector,
    executor: SqlExecutor,
    environment: culprit_core::Environment,
}

impl PostgresProvider {
    pub fn new(spec: &ConnectionSpec) -> Result<Self> {
        Self::build(spec, None)
    }

    pub fn new_with_read_context(spec: &ConnectionSpec, context: culprit_core::ProviderReadContext) -> Result<Self> {
        Self::build(spec, context.admitted_engine())?.with_read_context(context)
    }

    fn build(spec: &ConnectionSpec, owner: Option<culprit_core::ResolvedEngine>) -> Result<Self> {
        if let Some(engine) = &spec.engine
            && engine != &engine_ids::POSTGRES
        {
            return Err(Error::invalid(t!("provider.postgres.error.other_engine", engine = engine.to_string())));
        }
        let connector = match owner {
            Some(owner) if owner.id() == engine_ids::POSTGRES => {
                crate::wire::connector(culprit_core::ResolvedConnection::open(spec, owner)?)?
            }
            Some(_) => return Err(Error::invalid(t!("collection.invalid_source"))),
            None => Connector::new_with_owner(spec, native_owner(), &wire::POLICY)?,
        };
        Ok(PostgresProvider {
            freshness: jobs::FreshnessObjectives::from_connection(spec)?,
            executor: SqlExecutor::with_connector(spec, connector.clone()),
            connector,
            environment: spec.environment,
        })
    }

    pub fn with_read_context(mut self, context: culprit_core::ProviderReadContext) -> Result<Self> {
        if context.admitted_engine().is_some_and(|owner| owner.id() != self.connector.owner().id()) {
            return Err(Error::invalid(t!("collection.invalid_source")));
        }
        context.complete_reader_coverage();
        self.connector = self.connector.with_read_context(context);
        self.executor = SqlExecutor::from_connector(self.connector.clone(), self.environment);
        Ok(self)
    }

    async fn recorded_text(&self, statement: culprit_core::RecordedStatement<'_>) -> Result<String> {
        let scope = read::ApplicationReadScope::until(tokio::time::Instant::now() + OBSERVE_TIMEOUT);
        let mut reader = read::ReadSession::application(self.connector.clone(), INTERACTIVE, scope);
        let result = trust::recorded::resolve(&mut reader, statement, self.connector.owner().spec()).await;
        reader.finish(result).await
    }
}

#[async_trait]
impl culprit_core::TelemetryProvider for PostgresProvider {
    fn telemetry_source_for_safety(
        &self,
        request: &culprit_core::telemetry::CollectionRequest,
        profile: &culprit_core::telemetry::SourceProfileAdmission,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        let policy =
            profile.builtin_policy().ok_or_else(|| culprit_core::telemetry::CollectionStop::SourceChanged.error())?;
        if !builtin_safety::verify(policy)? {
            return Err(culprit_core::telemetry::CollectionStop::SourceChanged.error());
        }
        telemetry::safety_source(self.connector.clone(), request, profile)
    }
    fn telemetry_source_for_profile(
        &self,
        request: &culprit_core::telemetry::CollectionRequest,
        profile: &culprit_core::telemetry::SourceProfileAdmission,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        telemetry::profile_source(self.connector.clone(), request, profile)
    }
    fn telemetry_source(
        &self,
        request: &culprit_core::telemetry::CollectionRequest,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        telemetry::source(self.connector.clone(), request, &self.freshness)
    }
    async fn telemetry_resources(
        &self,
        request: &culprit_core::telemetry::ResourceDiscoveryRequest,
    ) -> Result<Vec<culprit_core::telemetry::CollectionResource>> {
        telemetry::resources(self.connector.clone(), request).await
    }
}

#[async_trait]
impl Provider for PostgresProvider {
    fn as_telemetry(&self) -> Option<&dyn culprit_core::TelemetryProvider> {
        Some(self)
    }

    fn source_shutdown(&self) -> culprit_core::telemetry::SourceShutdown {
        self.connector.source_shutdown()
    }

    fn collector_version(&self) -> culprit_core::ComponentVersion {
        component_version()
    }

    fn engine(&self) -> culprit_core::ResolvedEngine {
        self.connector.owner()
    }

    async fn probe(&self) -> Result<ServerInfo> {
        let scope = read::ApplicationReadScope::until(tokio::time::Instant::now() + OBSERVE_TIMEOUT);
        let mut reader = read::ReadSession::application(self.connector.clone(), COLLECTOR, scope);
        let result = probe::probe(&mut reader, &self.connector.host, self.connector.owner())
            .await
            .map(|probe| probe.server_info());
        reader.finish(result).await
    }

    async fn acquire(&self, connection: &str, options: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        options.require_default_workload_population()?;
        collect::snapshot(&self.connector, self.environment, connection, options, &self.freshness).await
    }

    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        let (mut plan, session) = self.executor.explain(sql, mode, wire::decode_plan).await?;
        if let Some(session) = session {
            let client = session.client();
            tables::fill(&mut &*client, &mut plan).await;
            return session.finish(Ok(plan)).await;
        }
        Ok(plan)
    }

    async fn interrupt_session(
        &self,
        target: &SessionActionTarget,
        action: SessionAction,
    ) -> Result<SessionActionOutcome> {
        if self.environment.is_production() {
            return Err(SessionActionTarget::production());
        }
        sessions::interrupt(&self.connector, target, action).await
    }

    async fn lock_waits(&self) -> Result<Vec<culprit_core::LockWait>> {
        let session = self.connector.connect_settled(INTERACTIVE).await?;
        let outcome = deadlocks::lock_waits(session.client()).await;
        session.finish(outcome).await
    }

    async fn deadlocks_in(
        &self,
        since_hours: f64,
        _engine: culprit_core::EngineAccess,
    ) -> Result<culprit_core::DeadlockReport> {
        let scope = read::ApplicationReadScope::until(tokio::time::Instant::now() + OBSERVE_TIMEOUT);
        let mut reader = read::ReadSession::application(self.connector.clone(), INTERACTIVE, scope);
        let result = deadlocks::recent(&mut reader, since_hours).await;
        reader.finish(result).await
    }

    async fn recorded_changes_in(
        &self,
        since: &str,
        _engine: culprit_core::EngineAccess,
    ) -> Result<Vec<culprit_core::ChangeEvent>> {
        let scope = read::ApplicationReadScope::until(tokio::time::Instant::now() + OBSERVE_TIMEOUT);
        let mut reader = read::ReadSession::application(self.connector.clone(), INTERACTIVE, scope);
        let result = recorded::changes(&mut reader, since).await;
        reader.finish(result).await
    }

    async fn wait_sample(&self, seconds: u32) -> Result<culprit_core::WaitSample> {
        let session = self.connector.connect_settled(INTERACTIVE).await?;
        let client = session.client();
        let outcome = crate::pressure::sample(&mut &*client, seconds).await;
        session.finish(outcome).await
    }

    async fn explain_recorded(&self, statement: culprit_core::RecordedStatement<'_>) -> Result<Plan> {
        let text = self.recorded_text(statement).await?;
        self.explain(&text, ExplainMode::Estimated).await
    }

    async fn explain_hypothetical(&self, sql: &str, indexes: &[String]) -> Result<Plan> {
        let session = self.connector.connect_settled(INTERACTIVE).await?;
        let outcome = async {
            let client = session.client();
            let mut plan = self
                .executor
                .virtual_indexes(&session, sql, indexes, &wire::VIRTUAL_INDEXES, wire::decode_plan)
                .await?;
            tables::fill(&mut &*client, &mut plan).await;
            Ok(plan)
        }
        .await;
        session.finish(outcome).await
    }

    async fn query_progress(&self, session: &str, with_plan: bool) -> Result<culprit_core::QueryProgress> {
        let mut progress = progress::query_progress(&self.connector, session).await?;
        if with_plan
            && progress.running == Some(true)
            && let Some(statement) = progress.statement.clone()
        {
            let own_or_plain = async {
                let conn = self.connector.connect_settled(INTERACTIVE).await?;
                let outcome = async {
                    let client = conn.client();
                    if !trust::elevated(client).await? {
                        return Ok(true);
                    }
                    let pid: i32 = session
                        .trim()
                        .parse()
                        .map_err(|_| Error::invalid(t!("provider.postgres.error.session_not_pid")))?;
                    trust::session_is_own(client, pid).await
                }
                .await;
                conn.finish(outcome).await
            };
            let planned = match own_or_plain.await {
                Ok(true) => self.explain(&statement, ExplainMode::Estimated).await,
                Ok(false) => Err(trust::not_its_own()),
                Err(e) => Err(e),
            };
            match planned {
                Ok(mut plan) => {
                    plan.edit_portable(|plan| {
                        plan.raw = None;
                        Ok(())
                    })?;
                    progress.plan = Some(plan);
                }
                Err(e) => {
                    let base = progress.note.take().unwrap_or_default();
                    let failed = t!("provider.postgres.progress.plan_failed", error = &e.message);
                    progress.note = Some(format!("{base} {failed}").trim().to_string());
                }
            }
        }
        Ok(progress)
    }

    async fn live(&self) -> Result<LiveState> {
        let budget = culprit_core::telemetry::CollectionBudget {
            total_timeout_ms: culprit_core::limits::OBSERVE_TIMEOUT.as_millis() as u32,
            ..Default::default()
        };
        let mut reader = crate::read::ReadSession::new(self.connector.clone(), budget.clone());
        let result = async {
            let meta = crate::native::metadata::read(&mut reader, &self.connector.host, self.connector.port).await?;
            let action_context = if self.environment.is_production() {
                None
            } else {
                sessions::Context::observe(&mut reader, &meta).await?
            };
            let mut frame = crate::native::activity::observe(&mut reader, &meta, &budget).await?;
            crate::native::activity::blockers(
                &mut reader,
                &mut frame,
                crate::native::activity::BlockingReadOptions {
                    minimum_request_age_ms: 0,
                    version: meta.version,
                    database_oid: &meta.database_oid,
                    max_snapshot_rows: budget.max_snapshot_rows as usize,
                    lock_projection: crate::native::activity::LockProjection::Labels,
                },
            )
            .await?;
            let keys = frame.observations().into_iter().map(|row| row.key).collect();
            let cap = (budget.page_bytes as usize / frame.records.len().max(1))
                .saturating_sub(1024)
                .min(budget.max_sql_bytes as usize);
            crate::native::activity::enrich(
                &mut reader,
                &mut frame,
                &keys,
                cap,
                true,
                self.connector.owner().grammar(),
            )
            .await?;
            let action_context = match action_context {
                Some(context) => context.recheck(&mut reader, &self.connector.host, self.connector.port).await?,
                None => None,
            };
            let now = frame.at.clone();
            let sessions: Vec<Session> = frame
                .records
                .iter()
                .map(|record| {
                    let mut session = crate::native::activity::project(record);
                    session.action_target =
                        action_context.as_ref().and_then(|context| sessions::target(context, record));
                    session
                })
                .filter(|row| row.application.as_deref() != Some("culprit"))
                .collect();
            let mut waits: Vec<WaitStat> = Vec::new();
            for session in sessions.iter().filter(|s| s.state == "active") {
                let category = session.wait.as_deref().and_then(|w| w.split(':').next()).unwrap_or("CPU").to_string();
                let wait_type = session.wait.as_deref().and_then(|w| w.split_once(": ")).map(|(_, e)| e.to_string());
                match waits.iter_mut().find(|w| w.category == category && w.wait_type == wait_type) {
                    Some(existing) => existing.tasks = Some(existing.tasks.unwrap_or(0.0) + 1.0),
                    None => {
                        waits.push(WaitStat { mechanism: None, category, wait_type, wait_ms: None, tasks: Some(1.0) })
                    }
                }
            }
            waits.sort_by(|a, b| b.tasks.unwrap_or(0.0).total_cmp(&a.tasks.unwrap_or(0.0)));
            let blocking = culprit_core::blocking::analyze_in(
                self.connector.owner().spec(),
                &sessions,
                &frame.locks,
                &crate::native::activity::unqualified_owner_ids(&frame),
            );
            let session_actions = sessions::offered_actions(&sessions, self.environment, self.connector.owner().spec());
            Ok(LiveState {
                activity_census: None,
                session_census: None,
                notes: Vec::new(),
                taken_at: now,
                sessions,
                waits,
                session_actions,
                session_actions_note: None,
                session_action_route: None,
                blocking,
            })
        }
        .await;
        reader.finish(result).await
    }

    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        let statement = culprit_core::sql::read_only_statement_for_grammar(sql, self.connector.owner())?;
        self.executor.run(statement, limit).await
    }

    async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        let statement = culprit_core::sql::read_only_statement_for_grammar(sql, self.connector.owner())?;
        self.executor.preview(statement, limit).await
    }

    async fn execute(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.executor.execute(sql, limit).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::ErrorCode;

    #[test]
    fn rejects_other_engines() {
        let spec =
            ConnectionSpec { engine: Some(culprit_core::engine_ids::MSSQL), host: "h".into(), ..Default::default() };
        let error = PostgresProvider::new(&spec).err().unwrap();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_eq!(error.message, "This connection is for mssql, not PostgreSQL");
    }
}

/// Nonce-owned test actors only; this feature grants no source or policy authority.
#[cfg(any(test, feature = "native-test-support"))]
pub mod native_test_support;
