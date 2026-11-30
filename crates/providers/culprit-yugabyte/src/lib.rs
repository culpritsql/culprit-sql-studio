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
mod probe;
mod progress;
mod read;
mod resources;
mod sessions;
pub mod sources;
mod statement_metrics;
mod telemetry;
mod terminations;
#[cfg(test)]
mod tests;
mod trust;
mod waits;
#[cfg(test)]
mod wire_tests;
mod workload;

use async_trait::async_trait;
use culprit_core::limits::{OBSERVE_TIMEOUT, PREVIEW_TIMEOUT, QUERY_TIMEOUT};
use culprit_core::{
    AuthKind, ConnectionSpec, Engine, Error, ExplainMode, LiveState, Plan, Provider, Result, ResultSet, ServerInfo,
    Snapshot, SnapshotOptions, t,
};
use culprit_pgwire::{Connector, INTERACTIVE, SqlExecutor, query_one};

/// Native source declarations share the dispatch catalog; live availability and work-cost qualification remain separate.
pub fn telemetry_recipes() -> Vec<culprit_core::telemetry::RecipeDescriptor> {
    telemetry::declarations()
}

pub fn component_version() -> culprit_core::ComponentVersion {
    culprit_core::ComponentVersion::package(
        "culprit-yugabyte",
        env!("CARGO_PKG_VERSION"),
        option_env!("CULPRIT_BUILD_REVISION").or(option_env!("GITHUB_SHA")),
    )
}

pub struct YugabyteProvider {
    connector: Connector,
    execution: SqlExecutor,
    spec: ConnectionSpec,
}

impl YugabyteProvider {
    pub fn with_read_context(mut self, context: culprit_core::ProviderReadContext) -> Result<Self> {
        context.complete_reader_coverage();
        self.connector = self.connector.with_read_context(context);
        self.execution = SqlExecutor::with_connector(&self.spec, self.connector.clone());
        Ok(self)
    }
    pub fn new(spec: &ConnectionSpec) -> Result<Self> {
        if spec.engine.is_some_and(|e| e != Engine::Yugabyte) {
            return Err(Error::invalid(t!("provider.yugabyte.error.other_engine")));
        }
        if !matches!(spec.auth, AuthKind::Password | AuthKind::None) {
            return Err(Error::invalid(t!("provider.yugabyte.error.auth")));
        }
        let mut spec = spec.clone();
        spec.engine = Some(Engine::Yugabyte);
        spec.port = Some(culprit_core::Engine::Yugabyte.network_port(spec.port)?);
        if spec.user.is_none() {
            spec.user = Some("yugabyte".into());
        }
        if spec.database.is_none() {
            spec.database = Some("yugabyte".into());
        }
        let connector = Connector::new(&spec)?;
        Ok(Self { execution: SqlExecutor::with_connector(&spec, connector.clone()), connector, spec })
    }

    pub(crate) async fn explain_ysql(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        let (plan, _) = self.execution.explain_with_option(sql, mode, "DIST").await?;
        Ok(plan)
    }

    pub(crate) async fn hypothetical_ysql(&self, sql: &str, indexes: &[String]) -> Result<Plan> {
        let client = self.connector.connect(INTERACTIVE).await?;
        if query_one(
            &client,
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
        self.execution.hypothetical_on_client(&client, sql, indexes).await
    }

    #[cfg(test)]
    pub(crate) async fn recorded_local_text(&self, statement: culprit_core::RecordedStatement<'_>) -> Result<String> {
        let mut reader = read::interactive_observe(self.connector.clone(), OBSERVE_TIMEOUT);
        let result = async {
            if !culprit_pgwire::elevated_read(&mut reader).await? {
                return Ok(statement.sql().into());
            }
            let id = statement.source_id().ok_or_else(culprit_pgwire::foreign_statement)?;
            trust::own_ysql_text_from(&mut reader, id, false).await?.ok_or_else(culprit_pgwire::foreign_statement)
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
    fn engine(&self) -> Engine {
        Engine::Yugabyte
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
    async fn snapshot(&self, connection: &str, options: &SnapshotOptions) -> Result<Snapshot> {
        options.require_default_workload_population()?;
        collect::snapshot(self, connection, options).await
    }
    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        if mode == ExplainMode::Analyze
            && self.spec.environment.is_production()
            && !culprit_core::sql::reads_only(sql, Engine::Yugabyte)
        {
            return Err(Error::new(
                culprit_core::ErrorCode::PermissionDenied,
                t!("provider.yugabyte.error.production_analyze"),
            ));
        }
        deadline(
            match mode {
                ExplainMode::Estimated => OBSERVE_TIMEOUT,
                ExplainMode::Analyze => QUERY_TIMEOUT,
            },
            async { culprit_plans::yugabyte::native(self.explain_ysql(sql, mode).await?) },
        )
        .await
    }
    async fn explain_hypothetical(&self, sql: &str, indexes: &[String]) -> Result<Plan> {
        deadline(OBSERVE_TIMEOUT, async {
            culprit_plans::yugabyte::native(self.hypothetical_ysql(sql, indexes).await?)
        })
        .await
    }
    async fn explain_recorded(&self, statement: culprit_core::RecordedStatement<'_>) -> Result<Plan> {
        let mut session = read::interactive_observe(self.connector.clone(), OBSERVE_TIMEOUT);
        let result: Result<String> = async {
            let probe = probe::read_from(&mut session).await?;
            let text = if culprit_pgwire::elevated_read(&mut session).await? {
                let id = statement.source_id().ok_or_else(culprit_pgwire::foreign_statement)?;
                if probe.cluster {
                    global::nodes_from(&mut session).await?;
                }
                trust::own_ysql_text_from(&mut session, id, probe.cluster)
                    .await?
                    .ok_or_else(culprit_pgwire::foreign_statement)?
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
        deadline(QUERY_TIMEOUT, async {
            if !culprit_core::sql::reads_only(sql, Engine::Yugabyte) {
                return Err(Error::invalid(t!("provider.yugabyte.error.run_not_read_only")));
            }
            self.execution.run(sql, limit).await
        })
        .await
    }
    async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        if !culprit_core::sql::reads_only(sql, Engine::Yugabyte) {
            return Err(Error::invalid(t!("provider.yugabyte.error.preview_not_read_only")));
        }
        deadline(PREVIEW_TIMEOUT, self.execution.preview(sql, limit)).await
    }
    async fn execute(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        deadline(QUERY_TIMEOUT, async { self.execution.execute(sql, limit).await }).await
    }
    async fn live(&self) -> Result<LiveState> {
        deadline(OBSERVE_TIMEOUT, async { sessions::live(&self.connector, self.spec.environment).await }).await
    }
    async fn wait_sample(&self, seconds: u32) -> Result<culprit_core::WaitSample> {
        waits::sample(&self.connector, seconds).await
    }
    async fn query_progress(&self, id: &str, with_plan: bool) -> Result<culprit_core::QueryProgress> {
        deadline(OBSERVE_TIMEOUT, async {
            let (mut progress, allowed) = progress::read(&self.connector, id, with_plan).await?;
            if allowed && progress.phase.is_none() {
                if let Some(statement) = &progress.statement {
                    match self.explain(statement, ExplainMode::Estimated).await {
                        Ok(plan) => progress.plan = Some(plan),
                        Err(_) => {
                            let unplanned = t!("provider.yugabyte.progress.unplanned");
                            progress.note =
                                Some(format!("{} {unplanned}", progress.note.as_deref().unwrap_or_default()));
                        }
                    }
                }
            } else if with_plan && progress.running == Some(true) && progress.phase.is_none() {
                let unauthorized = t!("provider.yugabyte.progress.not_authorized");
                progress.note = Some(format!("{} {unauthorized}", progress.note.as_deref().unwrap_or_default()));
            }
            Ok(progress)
        })
        .await
    }
    async fn interrupt_session(
        &self,
        target: &culprit_core::SessionActionTarget,
        action: culprit_core::SessionAction,
    ) -> Result<culprit_core::SessionActionOutcome> {
        deadline(OBSERVE_TIMEOUT, async {
            if self.spec.environment.is_production() {
                return Err(culprit_core::SessionActionTarget::production());
            }
            sessions::interrupt(&self.connector, target, action).await
        })
        .await
    }
}

async fn deadline<T>(budget: std::time::Duration, work: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(budget, work).await.unwrap_or_else(|_| Err(culprit_core::limits::timeout_error()))
}
