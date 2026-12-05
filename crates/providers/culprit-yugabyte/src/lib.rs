//! Native YSQL catalogs and DocDB measurements, sharing only PostgreSQL wire transport and SQL execution.
mod ash;
mod catalog;
#[cfg(test)]
mod cluster_tests;
mod collect;
mod global;
mod history;
mod index_usage;
mod native;
mod native_plan;
mod probe;
mod progress;
mod read;
mod resources;
mod row;
mod sessions;
pub mod sources;
mod statement_metrics;
mod telemetry;
mod terminations;
#[cfg(test)]
mod tests;
mod trust;
mod waits;
mod wire;

/// Opens the provider's wire configuration for a live integration fixture.
#[doc(hidden)]
pub fn native_test_connector(
    connection: culprit_core::ResolvedConnection<'_>,
) -> culprit_core::Result<culprit_pgwire_host::Connector> {
    wire::connector(connection)
}
#[cfg(test)]
mod wire_tests;
mod workload;

use async_trait::async_trait;
use culprit_core::engine_ids;
use culprit_core::limits::OBSERVE_TIMEOUT;
use culprit_core::{
    AuthKind, ConnectionSpec, Error, ExplainMode, LiveState, Plan, Provider, Result, ResultSet, ServerInfo,
    SnapshotAcquisition, SnapshotOptions, t,
};
use culprit_pgwire_host::{Connector, INTERACTIVE, SqlExecutor, query_one};

/// Native source declarations share the dispatch catalog; live availability and work-cost qualification remain separate.
pub fn telemetry_recipes() -> Vec<culprit_core::telemetry::RecipeDescriptor> {
    telemetry::declarations()
}

pub fn component_version() -> culprit_core::ComponentVersion {
    culprit_core::ComponentVersion::package(
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        option_env!("CULPRIT_BUILD_REVISION").or(option_env!("GITHUB_SHA")),
    )
}

fn native_roster() -> culprit_core::Roster {
    culprit_core::Roster::new([&culprit_yugabyte_portable::PROFILE], &[&culprit_yugabyte_portable::ID])
        .expect("one native profile has one engine id")
}

fn native_owner() -> culprit_core::ResolvedEngine {
    static OWNER: std::sync::OnceLock<culprit_core::ResolvedEngine> = std::sync::OnceLock::new();
    *OWNER.get_or_init(|| {
        native_roster().require(&culprit_yugabyte_portable::ID).expect("the native profile admits its own id")
    })
}

#[cfg(test)]
fn fixture_owner() -> culprit_core::ResolvedEngine {
    native_owner()
}

pub struct YugabyteProvider {
    connector: Connector,
    execution: SqlExecutor,
    environment: culprit_core::Environment,
}

impl YugabyteProvider {
    pub fn with_read_context(mut self, context: culprit_core::ProviderReadContext) -> Result<Self> {
        if context.admitted_engine().is_some_and(|owner| owner.id() != self.connector.owner().id()) {
            return Err(Error::invalid(t!("collection.invalid_source")));
        }
        context.complete_reader_coverage();
        self.connector = self.connector.with_read_context(context);
        self.execution = SqlExecutor::from_connector(self.connector.clone(), self.environment);
        Ok(self)
    }
    pub fn new(spec: &ConnectionSpec) -> Result<Self> {
        Self::build(spec, None)
    }

    pub fn new_with_read_context(spec: &ConnectionSpec, context: culprit_core::ProviderReadContext) -> Result<Self> {
        Self::build(spec, context.admitted_engine())?.with_read_context(context)
    }

    fn build(spec: &ConnectionSpec, owner: Option<culprit_core::ResolvedEngine>) -> Result<Self> {
        let defaults = match owner {
            Some(owner) if owner.id() == engine_ids::YUGABYTE => owner,
            Some(_) => return Err(Error::invalid(t!("collection.invalid_source"))),
            None => native_owner(),
        };
        let spec = Self::connection_spec(spec, defaults.spec())?;
        let connector = crate::wire::connector(culprit_core::ResolvedConnection::open(&spec, defaults)?)?;
        Ok(Self {
            execution: SqlExecutor::with_connector(&spec, connector.clone()),
            connector,
            environment: spec.environment,
        })
    }

    fn connection_spec(spec: &ConnectionSpec, profile: &culprit_core::Profile) -> Result<ConnectionSpec> {
        if spec.engine.as_ref().is_some_and(|e| e != &engine_ids::YUGABYTE) {
            return Err(Error::invalid(t!("provider.yugabyte.error.other_engine")));
        }
        if !matches!(spec.auth, AuthKind::Password | AuthKind::None) {
            return Err(Error::invalid(t!("provider.yugabyte.error.auth")));
        }
        let mut spec = spec.copy_with_credentials();
        spec.engine = Some(engine_ids::YUGABYTE);
        spec.port = Some(spec.port.or_else(|| profile.default_port()).ok_or_else(|| {
            Error::new(culprit_core::ErrorCode::Unsupported, t!("core.connection.network_port_unavailable"))
        })?);
        if spec.user.is_none() {
            spec.user = Some("yugabyte".into());
        }
        if spec.database.is_none() {
            spec.database = Some("yugabyte".into());
        }
        Ok(spec)
    }

    pub(crate) async fn explain_ysql(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        let (plan, session) = self.execution.explain(sql, mode).await?;
        match session {
            Some(session) => session.finish(Ok(plan)).await,
            None => Ok(plan),
        }
    }

    pub(crate) async fn hypothetical_ysql(&self, sql: &str, indexes: &[String]) -> Result<Plan> {
        let session = self.connector.connect_settled(INTERACTIVE).await?;
        let outcome = async {
            let client = session.client();
            if query_one(
                client,
                "SELECT backend_type FROM pg_catalog.pg_stat_activity WHERE pid=pg_catalog.pg_backend_pid()",
            )
            .await?
            .is_none_or(|row| row.text("backend_type").as_deref() != Some("client backend"))
            {
                return Err(Error::new(
                    culprit_core::ErrorCode::Unsupported,
                    t!("provider.yugabyte.error.pooled_virtual_indexes"),
                )
                .with_hint(t!("provider.yugabyte.error.pooled_virtual_indexes_hint")));
            }
            self.execution.virtual_indexes(&session, sql, indexes, &wire::VIRTUAL_INDEXES).await
        }
        .await;
        session.finish(outcome).await
    }

    #[cfg(test)]
    pub(crate) async fn recorded_local_text(&self, statement: culprit_core::RecordedStatement<'_>) -> Result<String> {
        let mut reader = read::interactive_observe(self.connector.clone(), OBSERVE_TIMEOUT);
        let result = async {
            if !culprit_pgwire_host::elevated_read(&mut reader).await? {
                return Ok(statement.sql().into());
            }
            let id = statement.source_id().ok_or_else(crate::trust::not_its_own)?;
            trust::own_ysql_text_from(&mut reader, id, false, self.connector.owner().spec())
                .await?
                .ok_or_else(crate::trust::not_its_own)
        }
        .await;
        reader.finish(result).await
    }
}

#[async_trait]
impl culprit_core::TelemetryProvider for YugabyteProvider {
    fn telemetry_source(
        &self,
        request: &culprit_core::telemetry::CollectionRequest,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        telemetry::source(self.connector.clone(), request)
    }
}

#[async_trait]
impl Provider for YugabyteProvider {
    fn as_telemetry(&self) -> Option<&dyn culprit_core::TelemetryProvider> {
        Some(self)
    }
    fn engine(&self) -> culprit_core::ResolvedEngine {
        self.connector.owner()
    }
    fn collector_version(&self) -> culprit_core::ComponentVersion {
        component_version()
    }
    fn source_shutdown(&self) -> culprit_core::telemetry::SourceShutdown {
        self.connector.source_shutdown()
    }
    async fn probe(&self) -> Result<ServerInfo> {
        let mut io = read::interactive_observe(self.connector.clone(), OBSERVE_TIMEOUT);
        let result = probe::read_from(&mut io).await.map(|probe| probe.server());
        io.finish(result).await
    }
    async fn acquire(&self, connection: &str, options: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        options.require_default_workload_population()?;
        let snapshot = collect::snapshot(self, connection, options).await?;
        SnapshotAcquisition::from_snapshot(snapshot)
    }
    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        if mode == ExplainMode::Analyze
            && self.environment.is_production()
            && !culprit_core::sql::reads_only_for_grammar(sql, self.connector.owner())
        {
            return Err(Error::new(
                culprit_core::ErrorCode::PermissionDenied,
                t!("provider.yugabyte.error.production_analyze"),
            ));
        }
        self.explain_ysql(sql, mode).await
    }
    async fn explain_hypothetical(&self, sql: &str, indexes: &[String]) -> Result<Plan> {
        self.hypothetical_ysql(sql, indexes).await
    }
    async fn explain_recorded(&self, statement: culprit_core::RecordedStatement<'_>) -> Result<Plan> {
        let mut session = read::interactive_observe(self.connector.clone(), OBSERVE_TIMEOUT);
        let result: Result<String> = async {
            let probe = probe::read_from(&mut session).await?;
            let text = if culprit_pgwire_host::elevated_read(&mut session).await? {
                let id = statement.source_id().ok_or_else(crate::trust::not_its_own)?;
                if probe.cluster {
                    global::nodes_from(&mut session).await?;
                }
                trust::own_ysql_text_from(&mut session, id, probe.cluster, self.connector.owner().spec())
                    .await?
                    .ok_or_else(crate::trust::not_its_own)?
            } else {
                statement.sql().into()
            };
            Ok(text)
        }
        .await;
        let text = session.finish(result).await?;
        self.explain(&text, ExplainMode::Estimated).await
    }
    async fn stored_plan(&self, query_id: &str, plan_id: &str) -> Result<Option<Plan>> {
        if query_id.parse::<i64>().is_err() || plan_id.parse::<i64>().is_err() {
            return Err(Error::invalid(t!("provider.yugabyte.error.plan_ids")));
        }
        let mut session = read::interactive_observe(self.connector.clone(), OBSERVE_TIMEOUT);
        let result = async {
            let probe = probe::read_from(&mut session).await?;
            history::stored(&mut session, &probe, query_id, plan_id).await
        }
        .await;
        session.finish(result).await
    }
    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        if !culprit_core::sql::reads_only_for_grammar(sql, self.connector.owner()) {
            return Err(Error::invalid(t!("provider.yugabyte.error.run_not_read_only")));
        }
        self.execution.run(sql, limit).await
    }
    async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        if !culprit_core::sql::reads_only_for_grammar(sql, self.connector.owner()) {
            return Err(Error::invalid(t!("provider.yugabyte.error.preview_not_read_only")));
        }
        self.execution.preview(sql, limit).await
    }
    async fn execute(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.execution.execute(sql, limit).await
    }
    async fn live(&self) -> Result<LiveState> {
        sessions::live(&self.connector, self.environment).await
    }
    async fn wait_sample(&self, seconds: u32) -> Result<culprit_core::WaitSample> {
        waits::sample(&self.connector, seconds).await
    }
    async fn query_progress(&self, id: &str, with_plan: bool) -> Result<culprit_core::QueryProgress> {
        let (mut progress, allowed) = progress::read(&self.connector, id, with_plan).await?;
        if allowed && progress.phase.is_none() {
            if let Some(statement) = &progress.statement {
                match self.explain(statement, ExplainMode::Estimated).await {
                    Ok(plan) => progress.plan = Some(plan),
                    Err(_) => {
                        let unplanned = t!("provider.yugabyte.progress.unplanned");
                        progress.note = Some(format!("{} {unplanned}", progress.note.as_deref().unwrap_or_default()));
                    }
                }
            }
        } else if with_plan && progress.running == Some(true) && progress.phase.is_none() {
            let unauthorized = t!("provider.yugabyte.progress.not_authorized");
            progress.note = Some(format!("{} {unauthorized}", progress.note.as_deref().unwrap_or_default()));
        }
        Ok(progress)
    }
    async fn interrupt_session(
        &self,
        target: &culprit_core::SessionActionTarget,
        action: culprit_core::SessionAction,
    ) -> Result<culprit_core::SessionActionOutcome> {
        if self.environment.is_production() {
            return Err(culprit_core::SessionActionTarget::production());
        }
        sessions::interrupt(&self.connector, target, action).await
    }
}
