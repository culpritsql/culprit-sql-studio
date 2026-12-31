//! Native YSQL catalogs and DocDB measurements, sharing only PostgreSQL wire transport and SQL execution.
mod approval;
mod collect;
#[cfg(test)]
mod interactive_tests;
#[cfg(test)]
#[path = "../../../../../tests/support/interruptions.rs"]
mod interruptions;
#[cfg(test)]
#[path = "../../../../../tests/support/leaving.rs"]
mod leaving;
use culprit_yugabyte_knowledge::plan_capture as native_plan;
use culprit_yugabyte_knowledge::reads::{history, probe, trust};
pub use native_plan::YugabytePlan;
mod node_work;
mod paged;
mod progress;
mod read;
#[cfg(test)]
mod row;
pub mod safety;
mod sessions;
pub use culprit_yugabyte_knowledge::scan_sources as sources;
mod telemetry;
#[cfg(test)]
mod tests;
#[cfg(any(test, feature = "native-test-support"))]
pub mod troubles;
mod waits;
mod wire;

/// Opens the provider's wire configuration for a live integration fixture.
#[cfg(feature = "native-test-support")]
#[doc(hidden)]
pub fn native_test_connector(spec: &ConnectionSpec, owner: Engine) -> Result<culprit_pgwire_host::Connector> {
    wire::connector(spec, owner)
}
#[cfg(test)]
mod wire_tests;

#[cfg(test)]
use culprit_model::AuthKind;
use culprit_model::snapshot_options::SnapshotOptions;
use culprit_model::{
    ComponentVersion, Engine, Environment, Error, Result, ServerInfo,
    interactive::{ExplainMode, ResultSet},
    limits::OBSERVE_TIMEOUT,
    t,
};
use culprit_model::{ErrorCode, Profile};
use culprit_pgwire_host::{BorrowedQuery, Connector, INTERACTIVE, SqlExecutor};
use culprit_protocol::{SourceShutdown, connection::ConnectionSpec, query_definitions::seen::SeenStatements};
use culprit_read::LastRead;
use culprit_yugabyte_knowledge::interactive::{YsqlProgress, YsqlSessions};
use culprit_yugabyte_knowledge::scan::YugabyteAcquisition;

pub fn component_version() -> ComponentVersion {
    ComponentVersion::package(
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        option_env!("CULPRIT_BUILD_REVISION").or(option_env!("GITHUB_SHA")),
    )
}

static DRIVER: culprit_read::DriverProfile = culprit_read::DriverProfile::new(&culprit_yugabyte_portable::PROFILE);

#[cfg(any(test, feature = "native-test-support"))]
fn fixture_owner() -> Engine {
    DRIVER.owner()
}

pub struct YugabyteProvider {
    connector: Connector,
    execution: SqlExecutor,
    environment: Environment,
    last_statements: paged::LastStatements,
    last_blockers: telemetry::activity::LastBlockers,
    last_silence: telemetry::operational::LastSilence,
    /// What the reads before have learned, wherever the host keeps it.
    seen: LastRead<dyn SeenStatements>,
}

impl YugabyteProvider {
    pub fn new(spec: &ConnectionSpec) -> Result<Self> {
        Self::new_in(spec, DRIVER.owner(), None)
    }

    pub fn new_in(
        spec: &ConnectionSpec,
        owner: Engine,
        observer: Option<std::sync::Arc<dyn culprit_pgwire_host::connect::WireObserver>>,
    ) -> Result<Self> {
        if owner.id() != culprit_yugabyte_portable::ID {
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        let spec = Self::connection_spec(spec, owner.spec())?;
        let connector = crate::wire::connector(&spec, owner)?.with_observer(observer);
        Ok(Self {
            execution: SqlExecutor::with_connector(&spec, connector.clone()),
            connector,
            environment: spec.environment,
            last_statements: Default::default(),
            last_blockers: Default::default(),
            last_silence: Default::default(),
            seen: Default::default(),
        })
    }

    fn connection_spec(spec: &ConnectionSpec, profile: &Profile) -> Result<ConnectionSpec> {
        if spec.engine.as_ref().is_some_and(|e| e != &culprit_yugabyte_portable::ID) {
            return Err(Error::invalid(t!("provider.yugabyte.error.other_engine")));
        }
        if spec.auth.uses_token_provider() {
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
            Some(session) => session.close(plan).await,
            None => Ok(plan),
        }
    }

    pub(crate) async fn hypothetical_ysql(&self, sql: &str, indexes: &[String]) -> Result<YugabytePlan> {
        let session = self.connector.connect_settled(INTERACTIVE).await?;
        let outcome = session
            .work(async {
                probe::require_virtual_index_session(&mut BorrowedQuery(session.client())).await?;
                self.execution.virtual_indexes(&session, sql, indexes, &wire::VIRTUAL_INDEXES, wire::decode_plan).await
            })
            .await;
        session.finish(outcome).await
    }

    #[cfg(test)]
    pub(crate) async fn recorded_local_text(
        &self,
        statement: culprit_protocol::RecordedStatement<'_>,
    ) -> Result<String> {
        let mut reader = read::interactive_observe(self.connector.clone(), OBSERVE_TIMEOUT);
        let result = trust::resolve(&mut reader, statement, false, self.connector.owner().spec()).await;
        reader.finish(result).await
    }
}

impl YugabyteProvider {
    pub fn engine(&self) -> Engine {
        self.connector.owner()
    }

    pub fn source_shutdown(&self) -> SourceShutdown {
        self.connector.source_shutdown()
    }

    pub fn journal_sessions(&self, journal: std::sync::Arc<dyn culprit_protocol::lost_read::SessionJournal>) {
        self.connector.journal_sessions(journal);
    }

    pub fn remember_statements(&self, seen: std::sync::Arc<dyn SeenStatements>) {
        self.seen.set(seen);
    }

    pub async fn lost_read(
        &self,
        sessions: &culprit_protocol::lost_read::RecordedSessions,
    ) -> culprit_protocol::lost_read::ReadCheck {
        self.connector.check_lost_read(sessions).await
    }

    pub async fn probe(&self) -> Result<ServerInfo> {
        let mut io = read::interactive_observe(self.connector.clone(), OBSERVE_TIMEOUT);
        let result = probe::server_info(&mut io).await;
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
        let result = trust::recorded(&mut session, statement, self.connector.owner().spec()).await;
        let text = session.finish(result).await?;
        self.explain(&text, ExplainMode::Estimated).await
    }

    pub async fn stored_plan(&self, query_id: &str, plan_id: &str) -> Result<Option<YugabytePlan>> {
        let lookup = history::StoredPlan::parse(query_id, plan_id)?;
        let mut session = read::interactive_observe(self.connector.clone(), OBSERVE_TIMEOUT);
        let result = lookup.read(&mut session).await;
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
        let observation = progress::read(&self.connector, id, with_plan).await?;
        Ok(culprit_yugabyte_knowledge::reads::progress::with_estimate(self, observation, with_plan).await)
    }

    pub async fn interrupt_session(
        &self,
        target: &culprit_protocol::SessionActionTarget,
        action: culprit_model::SessionAction,
    ) -> Result<culprit_protocol::SessionActionOutcome> {
        sessions::interrupt(&self.connector, self.environment, target, action).await
    }
}

pub use approval::ReadApproval;
pub use culprit_yugabyte_knowledge::paged_capture::{PageRead, SchemaRead};
pub use culprit_yugabyte_knowledge::reads::recipes;
pub use node_work::NodeWorkReader;
pub use paged::PageReader;
pub use progress::ProgressReader;
pub use telemetry::activity::ActivityReader;
pub use telemetry::operational::OperationalReader;
impl YugabyteProvider {
    pub fn read_page_stream(
        &self,
        read: PageRead,
        budget: &culprit_protocol::CollectionBudget,
        approval: ReadApproval,
    ) -> PageReader {
        PageReader::new(self.connector.clone(), read, budget, approval, self.last_statements.clone(), self.seen.get())
    }
    pub fn read_activity(&self, budget: &culprit_protocol::CollectionBudget, approval: ReadApproval) -> ActivityReader {
        let last = self.last_blockers.clone();
        ActivityReader::new(self.connector.clone(), budget, approval, last, self.seen.get())
    }
    pub fn read_progress(
        &self,
        origin: culprit_protocol::request_work::NativeRequestOrigin,
        budget: &culprit_protocol::CollectionBudget,
    ) -> ProgressReader {
        ProgressReader::new(self.connector.clone(), origin, budget)
    }
    pub fn read_node_work(
        &self,
        request: culprit_yugabyte_knowledge::node_work::NodeWorkRequest,
        budget: &culprit_protocol::CollectionBudget,
        approval: ReadApproval,
    ) -> NodeWorkReader {
        NodeWorkReader::new(self.connector.clone(), request, budget, approval)
    }
    pub fn read_operational(
        &self,
        budget: &culprit_protocol::CollectionBudget,
        approval: ReadApproval,
    ) -> OperationalReader {
        OperationalReader::new(self.connector.clone(), budget, approval, self.last_silence.clone())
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
