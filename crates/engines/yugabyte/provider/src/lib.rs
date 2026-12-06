//! Native YSQL catalogs and DocDB measurements, sharing only PostgreSQL wire transport and SQL execution.
mod ash;
mod catalog;
mod collect;
mod global;
mod history;
mod index_usage;
mod native;
use culprit_yugabyte_knowledge::plan_capture as native_plan;
pub use native_plan::YugabytePlan;
mod paged;
mod probe;
mod progress;
mod read;
mod resources;
#[cfg(test)]
mod row;
mod sessions;
pub use culprit_yugabyte_knowledge::scan_sources as sources;
mod telemetry;
mod terminations;
#[cfg(test)]
mod tests;
mod trust;
mod waits;
mod wire;

/// Opens the provider's wire configuration for a live integration fixture.
#[doc(hidden)]
pub fn native_test_connector(spec: &ConnectionSpec, owner: ResolvedEngine) -> Result<culprit_pgwire_host::Connector> {
    wire::connector(spec, owner)
}
#[cfg(test)]
mod wire_tests;
mod workload;

use culprit_model::snapshot_options::SnapshotOptions;
use culprit_model::{AuthKind, ErrorCode, Profile};
use culprit_model::{
    ComponentVersion, Environment, Error, ResolvedEngine, Result, Roster, ServerInfo,
    interactive::{ExplainMode, ResultSet},
    limits::OBSERVE_TIMEOUT,
    t,
};
use culprit_pgwire_host::{Connector, INTERACTIVE, SqlExecutor, query_one};
use culprit_protocol::{SourceShutdown, connection::ConnectionSpec};
use culprit_yugabyte_knowledge::interactive::{YsqlProgress, YsqlSessions};
use culprit_yugabyte_knowledge::scan::YugabyteAcquisition;

pub fn component_version() -> ComponentVersion {
    ComponentVersion::package(
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        option_env!("CULPRIT_BUILD_REVISION").or(option_env!("GITHUB_SHA")),
    )
}

fn native_roster() -> Roster {
    Roster::new([&culprit_yugabyte_portable::PROFILE], &[&culprit_yugabyte_portable::ID])
        .expect("one native profile has one engine id")
}

fn native_owner() -> ResolvedEngine {
    static OWNER: std::sync::OnceLock<ResolvedEngine> = std::sync::OnceLock::new();
    *OWNER.get_or_init(|| {
        native_roster().require(&culprit_yugabyte_portable::ID).expect("the native profile admits its own id")
    })
}

#[cfg(any(test, feature = "native-test-support"))]
fn fixture_owner() -> ResolvedEngine {
    native_owner()
}

pub struct YugabyteProvider {
    connector: Connector,
    execution: SqlExecutor,
    environment: Environment,
}

impl YugabyteProvider {
    pub fn new(spec: &ConnectionSpec) -> Result<Self> {
        Self::new_in(spec, None, None)
    }

    pub fn new_in(
        spec: &ConnectionSpec,
        owner: Option<ResolvedEngine>,
        observer: Option<std::sync::Arc<dyn culprit_pgwire_host::connect::WireObserver>>,
    ) -> Result<Self> {
        let defaults = match owner {
            Some(owner) if owner.id() == culprit_yugabyte_portable::ID => owner,
            Some(_) => return Err(Error::invalid(t!("collection.invalid_source"))),
            None => native_owner(),
        };
        let spec = Self::connection_spec(spec, defaults.spec())?;
        let connector = crate::wire::connector(&spec, defaults)?.with_observer(observer);
        Ok(Self {
            execution: SqlExecutor::with_connector(&spec, connector.clone()),
            connector,
            environment: spec.environment,
        })
    }

    fn connection_spec(spec: &ConnectionSpec, profile: &Profile) -> Result<ConnectionSpec> {
        if spec.engine.as_ref().is_some_and(|e| e != &culprit_yugabyte_portable::ID) {
            return Err(Error::invalid(t!("provider.yugabyte.error.other_engine")));
        }
        if !matches!(spec.auth, AuthKind::Password | AuthKind::None) {
            return Err(Error::invalid(t!("provider.yugabyte.error.auth")));
        }
        let mut spec = spec.copy_with_credentials();
        spec.engine = Some(culprit_yugabyte_portable::ID);
        spec.port = Some(
            spec.port
                .or_else(|| profile.default_port())
                .ok_or_else(|| Error::new(ErrorCode::Unsupported, t!("core.connection.network_port_unavailable")))?,
        );
        if spec.user.is_none() {
            spec.user = Some("yugabyte".into());
        }
        if spec.database.is_none() {
            spec.database = Some("yugabyte".into());
        }
        Ok(spec)
    }

    pub(crate) async fn explain_ysql(&self, sql: &str, mode: ExplainMode) -> Result<YugabytePlan> {
        let (plan, session) = self.execution.explain(sql, mode, wire::decode_plan).await?;
        match session {
            Some(session) => session.finish(Ok(plan)).await,
            None => Ok(plan),
        }
    }

    pub(crate) async fn hypothetical_ysql(&self, sql: &str, indexes: &[String]) -> Result<YugabytePlan> {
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
                return Err(Error::new(ErrorCode::Unsupported, t!("provider.yugabyte.error.pooled_virtual_indexes"))
                    .with_hint(t!("provider.yugabyte.error.pooled_virtual_indexes_hint")));
            }
            self.execution.virtual_indexes(&session, sql, indexes, &wire::VIRTUAL_INDEXES, wire::decode_plan).await
        }
        .await;
        session.finish(outcome).await
    }

    #[cfg(test)]
    pub(crate) async fn recorded_local_text(
        &self,
        statement: culprit_protocol::RecordedStatement<'_>,
    ) -> Result<String> {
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

impl YugabyteProvider {
    pub fn engine(&self) -> ResolvedEngine {
        self.connector.owner()
    }

    pub fn source_shutdown(&self) -> SourceShutdown {
        self.connector.source_shutdown()
    }

    pub async fn probe(&self) -> Result<ServerInfo> {
        let mut io = read::interactive_observe(self.connector.clone(), OBSERVE_TIMEOUT);
        let result = probe::read_from(&mut io).await.map(|probe| probe.server());
        io.finish(result).await
    }

    pub async fn acquire(&self, connection: &str, options: &SnapshotOptions) -> Result<YugabyteAcquisition> {
        options.require_default_workload_population()?;
        collect::snapshot(self, connection, options).await
    }

    pub async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<YugabytePlan> {
        if mode == ExplainMode::Analyze
            && self.environment.is_production()
            && !culprit_model::sql::reads_only_for_grammar(sql, self.connector.owner())
        {
            return Err(Error::new(ErrorCode::PermissionDenied, t!("provider.yugabyte.error.production_analyze")));
        }
        self.explain_ysql(sql, mode).await
    }

    pub async fn explain_hypothetical(&self, sql: &str, indexes: &[String]) -> Result<YugabytePlan> {
        self.hypothetical_ysql(sql, indexes).await
    }

    pub async fn explain_recorded(&self, statement: culprit_protocol::RecordedStatement<'_>) -> Result<YugabytePlan> {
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

    pub async fn stored_plan(&self, query_id: &str, plan_id: &str) -> Result<Option<YugabytePlan>> {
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

    pub async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        if !culprit_model::sql::reads_only_for_grammar(sql, self.connector.owner()) {
            return Err(Error::invalid(t!("provider.yugabyte.error.run_not_read_only")));
        }
        self.execution.run(sql, limit).await
    }

    pub async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        if !culprit_model::sql::reads_only_for_grammar(sql, self.connector.owner()) {
            return Err(Error::invalid(t!("provider.yugabyte.error.preview_not_read_only")));
        }
        self.execution.preview(sql, limit).await
    }

    pub async fn execute(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.execution.execute(sql, limit).await
    }

    pub async fn live(&self) -> Result<YsqlSessions> {
        sessions::live(&self.connector, self.environment).await
    }

    pub async fn wait_sample(&self, seconds: u32) -> Result<culprit_model::waits::WaitSample> {
        waits::sample(&self.connector, seconds).await
    }

    pub async fn query_progress(&self, id: &str, with_plan: bool) -> Result<YsqlProgress> {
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

    pub async fn interrupt_session(
        &self,
        target: &culprit_protocol::SessionActionTarget,
        action: culprit_model::SessionAction,
    ) -> Result<culprit_protocol::SessionActionOutcome> {
        if self.environment.is_production() {
            return Err(culprit_protocol::SessionActionTarget::production());
        }
        sessions::interrupt(&self.connector, target, action).await
    }
}

pub use culprit_yugabyte_knowledge::paged_capture::{PageRead, SchemaRead};
pub use paged::PageReader;
pub use progress::{ProgressReader, bounded_budget as progress_budget};
pub use telemetry::activity::{ActivityReader, bounded_budget as activity_budget};
pub use telemetry::operational::OperationalReader;
impl YugabyteProvider {
    pub fn read_page_stream(&self, read: PageRead, budget: &culprit_protocol::CollectionBudget) -> PageReader {
        PageReader::new(self.connector.clone(), read, budget)
    }
    pub fn read_activity(&self, budget: &culprit_protocol::CollectionBudget) -> ActivityReader {
        ActivityReader::new(self.connector.clone(), budget)
    }
    pub fn read_progress(
        &self,
        origin: culprit_protocol::request_work::NativeRequestOrigin,
        budget: &culprit_protocol::CollectionBudget,
    ) -> ProgressReader {
        ProgressReader::new(self.connector.clone(), origin, budget)
    }
    pub fn read_operational(&self, budget: &culprit_protocol::CollectionBudget) -> OperationalReader {
        OperationalReader::new(self.connector.clone(), budget)
    }
}

#[cfg(feature = "native-test-support")]
pub mod native_test_support;
#[cfg(feature = "native-test-support")]
impl YugabyteProvider {
    pub fn fixture_connector(&self) -> &Connector {
        &self.connector
    }
}
