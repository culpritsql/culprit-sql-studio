//! MySQL and MariaDB provider for Culprit: read-only snapshots from performance_schema, information_schema and the
//! slow query log table, plans via EXPLAIN (and MariaDB's ANALYZE), live sessions with lock waits.

mod builtin_safety;
mod cancellation;
pub use builtin_safety::compiled_read_signature;
mod catalog;
mod collect;
mod connect;
mod deadlocks;
pub mod fingerprint;
mod jobs;
mod native;
mod native_failures;
#[cfg(feature = "native-test-support")]
pub mod native_test_support;
mod operations;
mod pressure;
mod preview;
mod probe;
mod progress;
mod read;
mod recorded;
mod rows;
mod session_memory;
mod sessions;
mod signals;
mod slowlog;
pub mod sources;
mod telemetry;
mod vars;
mod workload;

use std::sync::Arc;
use std::time::Instant;

#[cfg(any(test, feature = "native-test-support"))]
use async_trait::async_trait;
use culprit_model::{
    ComponentVersion, EngineId, Environment, Error, ErrorCode, ResolvedEngine, Result, Roster, ServerInfo,
    SessionAction, format,
    interactive::{ExplainMode, ResultSet},
    plan::PlanKind,
    snapshot_options::SnapshotOptions,
    t,
};
use culprit_protocol::connection::ConnectionSpec;
use culprit_protocol::{Session, SessionActionOutcome, SessionActionTarget};
use mysql_async::consts::ColumnType;
use mysql_async::prelude::Queryable;
use mysql_async::{Conn, Value};
use serde_json::Value as Json;

use connect::{Connector, Flavor, Scope, map_error};
pub use native::locks::LiveLockWait;
pub use native_plan::MysqlPlan;
use rows::{explain_one, query_one, tagged, value_text};

/// The host measures the published scan envelope while the native read still owns settlement.
pub type ScanEventWireValidation =
    fn(&culprit_mysql_knowledge::jobs::EventAcquisition, &culprit_protocol::CollectionBudget) -> Result<()>;

/// Identity of this crate's collector and native-plan parser, including a build revision when supplied.
pub fn component_version() -> ComponentVersion {
    ComponentVersion::package(
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        option_env!("CULPRIT_BUILD_REVISION").or(option_env!("GITHUB_SHA")),
    )
}

/// Native reads and budgets from the same registrations used by the driver.
pub fn declared_reads() -> Vec<culprit_mysql_knowledge::read_request::ReadDeclaration> {
    telemetry::recipes()
}

#[cfg(any(test, feature = "native-test-support"))]
fn telemetry_recipes() -> Vec<culprit_core::telemetry::RecipeDescriptor> {
    culprit_core::read_adapter::mysql_read_catalog(&declared_reads(), component_version(), &compiled_read_signature())
}

#[cfg(test)]
fn telemetry_profile_selectors() -> Vec<culprit_core::telemetry::RecipeSelector> {
    culprit_core::read_adapter::mysql_profile_selectors(&declared_reads())
}

#[cfg(any(test, feature = "native-test-support"))]
fn verify_builtin_safety(policy: &culprit_core::telemetry::BuiltinRecipeSafety) -> Result<bool> {
    Ok(culprit_core::read_adapter::mysql_catalog_verifies(policy, &telemetry_recipes()))
}

fn native_roster() -> Roster {
    Roster::new([&culprit_mysql_portable::PROFILE], &[&culprit_mysql_portable::ID])
        .expect("one native profile has one engine id")
}

fn native_owner() -> ResolvedEngine {
    static OWNER: std::sync::OnceLock<ResolvedEngine> = std::sync::OnceLock::new();
    *OWNER.get_or_init(|| {
        native_roster().require(&culprit_mysql_portable::ID).expect("the native profile admits its own id")
    })
}

#[cfg(test)]
fn fixture_owner() -> ResolvedEngine {
    native_owner()
}

pub struct LiveReply {
    pub notes: Vec<String>,
    pub taken_at: String,
    pub sessions: Vec<Session>,
    pub lock_waits: Vec<LiveLockWait>,
    pub wait_counts: Vec<(String, u32)>,
    pub session_actions: Vec<SessionAction>,
}

pub struct MysqlProvider {
    connector: Arc<Connector>,
    environment: Environment,
}

impl MysqlProvider {
    pub fn new(spec: &ConnectionSpec) -> Result<Self> {
        Self::new_in(spec, native_owner(), None)
    }

    pub fn new_in(
        spec: &ConnectionSpec,
        owner: ResolvedEngine,
        observer: Option<Arc<dyn culprit_read::ReaderObserver>>,
    ) -> Result<Self> {
        if let Some(engine) = &spec.engine
            && engine != &culprit_mysql_portable::ID
        {
            return Err(not_mysql(engine));
        }
        let mut connector = Connector::new_in(spec, owner)?;
        connector.observation = observer;
        Ok(Self { connector: Arc::new(connector), environment: spec.environment })
    }

    async fn read(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        let statement = culprit_model::sql::read_only_statement_for_grammar(sql, self.connector.owner)?;
        let mut conn = self.connector.connect(Scope::Database).await?;
        let started = Instant::now();
        conn.query_drop(tagged("START TRANSACTION READ ONLY")).await.map_err(map_error)?;
        let result = run_in_transaction(&mut conn, statement, limit, false).await;
        let rollback = conn.query_drop(tagged("ROLLBACK")).await;
        let mut result = result?;
        rollback.map_err(map_error)?;
        let _ = conn.disconnect().await;
        result.elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        Ok(result)
    }

    /// The plan, tagged with the server's version so its notes can say what this version can and can't measure.
    fn versioned(&self, mut plan: MysqlPlan) -> Result<MysqlPlan> {
        if let Some(version) = self.connector.version() {
            plan.edit_portable(|plan| {
                plan.facts.server_version = Some(version.to_string());
                plan.props.insert("server_version".into(), version.to_string());
                Ok(())
            })?;
        }
        Ok(plan)
    }
}

impl MysqlProvider {
    async fn explain_statement(&self, sql: &str, mode: ExplainMode) -> Result<MysqlPlan> {
        let statement = culprit_model::sql::single_statement_for_grammar(sql, self.connector.owner.grammar())?;
        let schema = self.connector.database.as_deref();
        let mut conn = self.connector.connect(Scope::Database).await?;
        let flavor = self.connector.flavor();
        match mode {
            ExplainMode::Estimated => {
                let verb = leading_verb(statement);
                if !EXPLAINABLE.contains(&verb.as_str()) {
                    return Err(cant_explain(flavor, &verb));
                }
                if flavor == Flavor::Mysql {
                    let _ = conn.query_drop(tagged("SET SESSION explain_json_format_version = 1")).await;
                }
                let row = match explain_one(&mut conn, &format!("EXPLAIN FORMAT=JSON {statement}")).await {
                    // Culprit's sessions are read-only (EXPLAIN can evaluate stored functions), and the server refuses
                    // to plan a write inside one. Nothing would have been written: say what happened instead.
                    Err(e)
                        if WRITES.contains(&verb.as_str())
                            && e.diagnostic().and_then(|d| d.native_code()).is_some_and(|code| {
                                code == culprit_model::error::DatabaseCode::Number(
                                    connect::READ_ONLY_TRANSACTION.into(),
                                )
                            }) =>
                    {
                        return Err(no_plan_for_write(flavor, &verb, lower_starts_values(statement)));
                    }
                    result => result?.ok_or_else(|| no_plan(PlanCommand::Explain))?,
                };
                let json = row.text("explain").ok_or_else(|| no_plan(PlanCommand::Explain))?;
                crate::native_plan::parse_in(
                    &json,
                    PlanKind::Estimated,
                    Some(statement),
                    schema,
                    self.connector.owner.plan_policy(),
                )
                .and_then(|plan| self.versioned(plan))
            }
            ExplainMode::Analyze => {
                if !self.connector.measures_runs() {
                    return Err(cant_measure(self.connector.version().unwrap_or_default()));
                }
                if !culprit_model::sql::reads_only_for_grammar(statement, self.connector.owner) {
                    return Err(analyze_reads_only());
                }
                // MySQL's EXPLAIN ANALYZE prints a tree; MariaDB's ANALYZE prints the EXPLAIN JSON with measurements.
                let sql = match flavor {
                    Flavor::Mysql => format!("EXPLAIN ANALYZE {statement}"),
                    Flavor::Mariadb => format!("ANALYZE FORMAT=JSON {statement}"),
                };
                conn.query_drop(tagged("START TRANSACTION READ ONLY")).await.map_err(map_error)?;
                let result = explain_one(&mut conn, &sql).await;
                let rollback = conn.query_drop(tagged("ROLLBACK")).await;
                let row = result?.ok_or_else(|| no_plan(PlanCommand::Analyze))?;
                rollback.map_err(map_error)?;
                match flavor {
                    Flavor::Mysql => {
                        let tree = row.text("explain").ok_or_else(|| no_plan(PlanCommand::ExplainAnalyze))?;
                        crate::native_plan::parse_tree(&tree, Some(statement), schema)
                    }
                    Flavor::Mariadb => {
                        let json = row.first_text().ok_or_else(|| no_plan(PlanCommand::Analyze))?;
                        crate::native_plan::parse_in(
                            &json,
                            PlanKind::Actual,
                            Some(statement),
                            schema,
                            self.connector.owner.plan_policy(),
                        )
                    }
                }
                .map(|mut plan| {
                    plan.facts_mut().execution_protection =
                        Some(culprit_model::plan::facts::ExecutionProtection::ReadOnlyTransaction);
                    plan
                })
            }
        }
    }
}

pub use native_profile::NativeProfile as MysqlNativeProfile;
#[cfg(any(test, feature = "native-test-support"))]
use telemetry::MysqlSource;
pub use telemetry::{FrozenReader, MysqlNativeSource, PagedReader};

impl MysqlProvider {
    pub fn open_profiled_capture(
        &self,
        selection: culprit_mysql_knowledge::read_request::CaptureSelection,
        budget: &culprit_protocol::CollectionBudget,
        profile: MysqlNativeProfile,
    ) -> Result<MysqlNativeSource> {
        if !selection.permits_profile() {
            return Err(culprit_protocol::CollectionStop::InvalidPage.error());
        }
        let connector = Arc::new(self.connector.with_profile(profile));
        telemetry::open_capture(connector, selection, budget)
    }

    pub fn check_capture_database(&self) -> Result<()> {
        crate::probe::database_of(&self.connector).map(drop)
    }

    pub fn open_capture(
        &self,
        selection: culprit_mysql_knowledge::read_request::CaptureSelection,
        budget: &culprit_protocol::CollectionBudget,
    ) -> Result<MysqlNativeSource> {
        telemetry::open_capture(self.connector.clone(), selection, budget)
    }

    pub async fn discover_instance<T: Send>(
        &self,
        budget: &culprit_protocol::CollectionBudget,
        bind: impl FnOnce(culprit_mysql_knowledge::resource_discovery::DiscoveredInstance) -> Result<T> + Send,
    ) -> Result<T> {
        telemetry::discover(self.connector.clone(), budget, bind).await
    }
}

#[cfg(any(test, feature = "native-test-support"))]
#[async_trait]
impl culprit_core::TelemetryProvider for MysqlProvider {
    fn telemetry_source_for_safety(
        &self,
        request: &culprit_core::telemetry::CollectionRequest,
        profile: &culprit_core::telemetry::SourceProfileAdmission,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        let (selection, guard, policy) = culprit_core::read_adapter::prepare_mysql_profile(
            request,
            profile,
            &declared_reads(),
            verify_builtin_safety,
            || self.check_capture_database(),
        )?;
        let native = MysqlNativeProfile::builtin(guard, move || verify_builtin_safety(&policy));
        MysqlSource::bind(self.open_profiled_capture(selection, &request.budget, native)?, request.clone())
            .into_telemetry()
    }

    fn telemetry_source(
        &self,
        request: &culprit_core::telemetry::CollectionRequest,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        let (selection, request) =
            culprit_core::read_adapter::prepare_mysql_capture(request, &declared_reads(), || {
                self.check_capture_database()
            })?;
        MysqlSource::bind(self.open_capture(selection, &request.budget)?, request).into_telemetry()
    }

    async fn telemetry_resources(
        &self,
        request: &culprit_core::telemetry::ResourceDiscoveryRequest,
    ) -> Result<Vec<culprit_core::telemetry::CollectionResource>> {
        use culprit_core::read_adapter::{bind_mysql_instance, mysql_instance_discovery_budget};
        self.discover_instance(mysql_instance_discovery_budget(request)?, |instance| {
            bind_mysql_instance(request, instance)
        })
        .await
    }
}

#[cfg(any(test, feature = "native-test-support"))]
impl MysqlSource {
    fn bind(source: MysqlNativeSource, request: culprit_core::telemetry::CollectionRequest) -> Self {
        match source {
            MysqlNativeSource::Frozen(reader) => Self::Frozen { request: Box::new(request), reader },
            MysqlNativeSource::Paged(reader) => Self::Paged { request: Box::new(request), reader },
        }
    }

    fn into_telemetry(self) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        use culprit_core::read_adapter::{
            BoundFrozenReader, BoundPagedReader, FrozenSource, MysqlPageBinding, SnapshotSource, bind_mysql_frozen,
        };
        match self {
            Self::Frozen { request, reader } => Ok(Box::new(FrozenSource::new(
                BoundFrozenReader::new(reader, bind_mysql_frozen, Into::into),
                &request,
            )?)),
            Self::Paged { request, reader } => {
                Ok(Box::new(SnapshotSource::new(BoundPagedReader::new(reader, MysqlPageBinding), &request)?))
            }
        }
    }
}

impl MysqlProvider {
    pub fn engine(&self) -> ResolvedEngine {
        self.connector.owner
    }

    pub fn source_shutdown(&self) -> culprit_core::telemetry::SourceShutdown {
        self.connector.source_shutdown()
    }

    pub async fn probe(&self) -> Result<ServerInfo> {
        let mut conn = crate::read::ReadSession::application(self.connector.clone(), Scope::Server);
        let result =
            probe::probe(&mut conn, &self.connector).await.map(|probe| probe.server_info(self.connector.owner.spec()));
        conn.finish(result).await
    }

    pub async fn acquire(
        &self,
        connection: &str,
        options: &SnapshotOptions,
        validate_event_wire: ScanEventWireValidation,
    ) -> Result<culprit_mysql_knowledge::scan::MysqlAcquisition> {
        collect::acquire(&self.connector, self.environment, connection, options, validate_event_wire).await
    }

    /// A statement the scan recorded is digest text (`COUNT ( * )`, `LIMIT ?`): planned as far as it runs, and when its
    /// placeholders stop it, said so instead of the server's syntax error.
    pub async fn explain_recorded(&self, statement: &str) -> Result<MysqlPlan> {
        let text = fingerprint::runnable(statement);
        self.explain(&text, ExplainMode::Estimated).await.map_err(|e| {
            if !fingerprint::has_placeholders(&text)
                || !matches!(e.code, ErrorCode::QueryFailed | ErrorCode::InvalidInput)
            {
                return e;
            }
            recorded_without_values(self.connector.flavor())
        })
    }

    pub async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<MysqlPlan> {
        let mut plan = self.explain_statement(sql, mode).await?;
        if self.connector.flavor() == Flavor::Mariadb {
            plan.edit_portable(|plan| {
                plan.facts.flavor = Some("MariaDB".into());
                plan.props.insert("flavor".into(), "MariaDB".into());
                Ok(())
            })?;
        }
        Ok(plan)
    }

    pub async fn interrupt_session(
        &self,
        target: &SessionActionTarget,
        action: SessionAction,
    ) -> Result<SessionActionOutcome> {
        if self.environment.is_production() {
            return Err(SessionActionTarget::production());
        }
        sessions::interrupt(self.connector.clone(), target, action).await
    }

    pub async fn lock_waits(&self) -> Result<Vec<LiveLockWait>> {
        let mut conn = crate::read::ReadSession::application(self.connector.clone(), Scope::Server);
        let out = async {
            query_one(&mut conn, "SELECT VERSION() AS version").await?;
            deadlocks::lock_waits(&mut conn, self.connector.flavor()).await
        }
        .await;
        conn.finish(out).await
    }

    pub async fn deadlocks(&self, since_hours: f64) -> Result<culprit_model::plan::deadlock::DeadlockReport> {
        let mut conn = crate::read::ReadSession::application(self.connector.clone(), Scope::Server);
        let out = deadlocks::recent(&mut conn, since_hours).await;
        conn.finish(out).await
    }

    pub async fn recorded_changes(&self, since: &str) -> Result<Vec<culprit_mysql_knowledge::catalog::CatalogChange>> {
        let Some(database) = self.connector.database.clone() else {
            return Ok(Vec::new());
        };
        // No default database: these catalog reads must not count as the application's statements.
        let mut conn = crate::read::ReadSession::application(self.connector.clone(), Scope::Server);
        let out = recorded::changes(&mut conn, &database, since).await;
        conn.finish(out).await
    }

    pub async fn wait_sample(
        &self,
        seconds: u32,
    ) -> Result<culprit_model::waits::WaitSample<culprit_mysql_knowledge::scan::pressure::WaitReading>> {
        let mut conn = crate::read::ReadSession::application_window(
            self.connector.clone(),
            Scope::Server,
            std::time::Duration::from_secs(seconds.into()),
        );
        let result = crate::pressure::sample(&mut conn, seconds).await;
        conn.finish(result).await
    }

    /// Servers whose workload comes from the slow query log table compare any two periods straight from the log.
    pub async fn period_stats(
        &self,
        baseline: &culprit_model::period::Period,
        recent: &culprit_model::period::Period,
        population: Option<&culprit_model::NativeIdentity>,
    ) -> Result<Option<culprit_model::period::PeriodData>> {
        SnapshotOptions { workload_population: population.cloned(), ..Default::default() }
            .require_default_workload_population()?;
        let mut conn = crate::read::ReadSession::application(self.connector.clone(), Scope::Server);
        let result = async {
            let probe = probe::probe(&mut conn, &self.connector).await?;
            if probe.performance_schema || !probe.slow_log_table() {
                return Ok(None);
            }
            let runs = slowlog::read(
                &mut conn,
                &probe.database,
                &slowlog::sql_time(&baseline.start),
                Some(&slowlog::sql_time(&recent.end)),
            )
            .await?;
            let logged_since = runs.iter().map(|r| r.at).reduce(f64::min);
            Ok(Some(slowlog::periods(&runs, baseline, recent, logged_since, self.connector.owner.grammar())))
        }
        .await;
        conn.finish(result).await
    }

    pub async fn query_progress(
        &self,
        session: &str,
        with_plan: bool,
    ) -> Result<culprit_mysql_knowledge::request_work::MysqlProgress> {
        progress::query_progress(&self.connector, session, with_plan).await
    }

    pub async fn live(&self) -> Result<LiveReply> {
        let mut conn = crate::read::ReadSession::application(self.connector.clone(), Scope::Server);
        let acquired = async {
            let now = query_one(&mut conn, "SELECT DATE_FORMAT(UTC_TIMESTAMP(), '%Y-%m-%dT%H:%i:%sZ') AS now")
                .await?
                .map(|row| row.string("now"))
                .unwrap_or_default();
            let flavor = self.connector.flavor();
            // MariaDB's process list also has the time in milliseconds and progress for ALTER TABLE, LOAD DATA and others.
            let extra = match flavor {
                Flavor::Mariadb => {
                    "p.TIME_MS AS ms, p.PROGRESS AS progress, p.STAGE AS stage, p.MAX_STAGE AS max_stage"
                }
                Flavor::Mysql => "NULL AS ms, NULL AS progress, NULL AS stage, NULL AS max_stage",
            };
            let rows = sessions::live_rows(&mut conn, &self.connector, self.environment.is_production(), extra).await?;
            let blocking = deadlocks::blocking_evidence(&mut conn, flavor).await;
            let last_statements = deadlocks::last_statements(&mut conn, self.connector.owner.grammar()).await;
            Ok((now, rows, blocking, last_statements))
        }
        .await;
        let (now, rows, blocking, last_statements) = crate::read::confirmed_result(&mut conn, acquired).await?;
        let deadlocks::BlockingEvidence { blockers, locks, resources, mut notes } = blocking;

        let sessions: Vec<Session> = rows
            .rows
            .iter()
            .filter(|r| {
                !r.text("info").is_some_and(|i| {
                    culprit_model::workload::StatementOrigin::from_sql_for_grammar(&i, self.connector.owner.grammar())
                        .0
                        .is_culprit()
                })
            })
            .map(|r| {
                let id = r.string("id");
                let command = r.string("command");
                let in_transaction = r.number("trx_ms").is_some();
                let state = match command.as_str() {
                    "Sleep" if in_transaction => "idle in transaction".to_string(),
                    "Sleep" => "idle".to_string(),
                    _ => "active".to_string(),
                };
                let active = state == "active";
                let wait = if active { r.text("state").filter(|s| !s.is_empty()) } else { None };
                Session {
                    resource_usage: None,
                    progress_eligible: None,
                    sql_context: None,
                    activity_key: None,
                    action_target: rows.target(r),
                    blocked_by: blockers.get(&id).cloned(),
                    user: r.text("user_name"),
                    application: None,
                    host: r.text("host"),
                    database: r.text("db"),
                    command: active.then(|| command.to_uppercase()),
                    waiting_on_lock: native::activity::waiting_on_lock(wait.as_deref(), blockers.contains_key(&id)),
                    wait: wait.map(|w| with_progress(w, r)),
                    wait_ms: None,
                    wait_resources: resources.get(&id).cloned(),
                    elapsed_ms: r.number("ms").or_else(|| r.number("seconds").map(|s| s * 1000.0)),
                    transaction_ms: r.number("trx_ms"),
                    cpu_ms: None,
                    reads: None,
                    // An idle session in a transaction shows its last statement: usually what took the locks.
                    sql: r
                        .text("info")
                        .filter(|s| !s.is_empty())
                        .or_else(|| in_transaction.then(|| last_statements.get(&id).cloned()).flatten()),
                    state,
                    id,
                }
            })
            .collect();
        let mut wait_counts: Vec<(String, u32)> = Vec::new();
        for session in sessions.iter().filter(|s| s.state == "active") {
            let waiting = session.wait.as_deref().unwrap_or("").to_ascii_lowercase();
            let category = if session.waiting_on_lock == Some(true) {
                "Lock"
            } else if waiting.starts_with("waiting") {
                "Waiting"
            } else {
                "Running"
            }
            .to_string();
            match wait_counts.iter_mut().find(|(kind, _)| kind == &category) {
                Some((_, count)) => *count += 1,
                None => wait_counts.push((category, 1)),
            }
        }
        if sessions.iter().any(|s| {
            s.blocked_by.is_none()
                && s.wait.as_deref().is_some_and(|w| w.to_ascii_lowercase().contains("metadata lock"))
        }) {
            notes.push(unresolved_metadata_lock());
        }
        let session_actions = rows.session_actions();
        Ok(LiveReply { notes, taken_at: now, sessions, lock_waits: locks, wait_counts, session_actions })
    }

    pub async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.read(sql, limit).await
    }

    pub async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        let statement = culprit_model::sql::read_only_statement_for_grammar(sql, self.connector.owner)?;
        preview::read(self.connector.clone(), statement.to_owned(), limit).await
    }

    pub async fn execute(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        let statement = culprit_model::sql::single_statement_for_grammar(sql, self.connector.owner.grammar())?;
        let mut conn = self.connector.connect(Scope::Database).await?;
        let started = Instant::now();
        // Sessions open read-only; a write the person chose to run gets a read-write session and commits (autocommit).
        conn.query_drop(tagged("SET SESSION TRANSACTION READ WRITE")).await.map_err(map_error)?;
        // MySQL's timeout only stops SELECTs; MariaDB's stops anything, so it is lifted for a change the person ran.
        if let Some(lift) = self.connector.flavor().no_timeout() {
            conn.query_drop(tagged(lift)).await.map_err(map_error)?;
        }
        let result = run_in_transaction(&mut conn, statement, limit, true).await;
        let _ = conn.disconnect().await;
        let mut result = result?;
        result.elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        Ok(result)
    }
}

/// A process-list state with MariaDB's progress report, when the statement has one (ALTER TABLE, LOAD DATA, …).
fn with_progress(state: String, r: &rows::Rec) -> String {
    progress_label(state, r.number("progress"), r.number("stage"), r.number("max_stage"))
}

fn progress_label(state: String, progress: Option<f64>, stage: Option<f64>, max: Option<f64>) -> String {
    let Some(progress) = progress.filter(|p| *p > 0.0) else {
        return state;
    };
    let percent = format::digits(format!("{progress:.0}"));
    match (stage, max) {
        (Some(stage), Some(max)) if max > 1.0 => t!(
            "provider.mysql.live.progress_stage",
            state = state,
            stage = format::digits(format!("{stage:.0}")),
            stages = format::digits(format!("{max:.0}")),
            percent = percent
        ),
        _ => t!("provider.mysql.live.progress", state = state, percent = percent),
    }
}

fn not_mysql(engine: &EngineId) -> Error {
    Error::invalid(t!("provider.mysql.not_mysql", engine = engine.to_string()))
}

/// A statement EXPLAIN doesn't take (`verb` lowercased).
fn cant_explain(flavor: Flavor, verb: &str) -> Error {
    Error::new(
        culprit_core::ErrorCode::Unsupported,
        t!("provider.mysql.explain.cant_explain", server = flavor.name(), verb = verb.to_ascii_uppercase()),
    )
    .with_hint(t!("provider.mysql.explain.cant_explain_hint"))
}

/// A write (`verb` lowercased) the server refused to plan in Culprit's read-only session; `values`: an INSERT … VALUES,
/// which searches nothing.
fn no_plan_for_write(flavor: Flavor, verb: &str, values: bool) -> Error {
    Error::new(
        culprit_core::ErrorCode::Unsupported,
        t!("provider.mysql.explain.read_only_write", server = flavor.name(), verb = verb.to_ascii_uppercase()),
    )
    .with_hint(if values {
        t!("provider.mysql.explain.insert_values_hint")
    } else {
        t!("provider.mysql.explain.explain_the_select_hint")
    })
}

/// The command that returned no plan.
#[derive(Clone, Copy, Debug)]
enum PlanCommand {
    Explain,
    Analyze,
    ExplainAnalyze,
}

fn no_plan(command: PlanCommand) -> Error {
    Error::internal(match command {
        PlanCommand::Explain => t!("provider.mysql.explain.no_plan.explain"),
        PlanCommand::Analyze => t!("provider.mysql.explain.no_plan.analyze"),
        PlanCommand::ExplainAnalyze => t!("provider.mysql.explain.no_plan.explain_analyze"),
    })
}

/// MySQL before 8.0.18 (`version` as the server reports it) has no EXPLAIN ANALYZE.
fn cant_measure(version: &str) -> Error {
    let short = version.split('-').next().unwrap_or(version);
    Error::new(culprit_core::ErrorCode::Unsupported, t!("provider.mysql.explain.cant_measure", version = short))
        .with_hint(t!("provider.mysql.explain.cant_measure_hint"))
}

fn analyze_reads_only() -> Error {
    Error::invalid(t!("provider.mysql.explain.analyze_reads_only"))
        .with_hint(t!("provider.mysql.explain.analyze_reads_only_hint"))
}

/// A recorded statement whose placeholders stop it from being planned.
fn recorded_without_values(flavor: Flavor) -> Error {
    Error::invalid(t!("provider.mysql.explain.recorded_without_values", server = flavor.name()))
        .with_hint(t!("provider.mysql.explain.recorded_without_values_hint"))
}

fn unresolved_metadata_lock() -> String {
    t!("provider.mysql.live.unresolved_metadata_lock")
}

/// What running a statement says: how many rows it returned (`notice`: why Culprit stopped reading them), or, for a
/// change the person ran (`committed`), how many it changed; a change that returned rows says it committed.
fn result_messages(count: u64, notice: Option<String>, columns: bool, committed: bool) -> Vec<String> {
    let rows = format::digits(count.to_string());
    if committed && !columns {
        // Nothing was read back, so nothing was cut short: there is no notice to give.
        return vec![t!("provider.mysql.result.rows_changed", n = count, count = rows)];
    }
    let mut messages = vec![match notice {
        Some(notice) => t!("provider.mysql.result.rows_stopped", n = count, count = rows, notice = notice),
        None => t!("provider.mysql.result.rows", n = count, count = rows),
    }];
    if committed {
        messages.push(t!("provider.mysql.result.committed"));
    }
    messages
}

/// The driver enables multi-statements. Culprit checks the boundary under both backslash modes and refuses
/// executable comments before sending SQL.
/// `committed`: a change the person ran, which commits as it finishes (autocommit).
async fn run_in_transaction(conn: &mut Conn, statement: &str, limit: usize, committed: bool) -> Result<ResultSet> {
    read_result(conn, &tagged(statement), limit, committed).await.map_err(map_error)
}

async fn read_result(
    conn: &mut Conn,
    tagged_statement: &str,
    limit: usize,
    committed: bool,
) -> mysql_async::Result<ResultSet> {
    read_result_tracked(conn, tagged_statement, limit, committed, &culprit_read::ReadProgress::default()).await
}

async fn read_result_tracked(
    conn: &mut Conn,
    tagged_statement: &str,
    limit: usize,
    committed: bool,
    progress: &culprit_read::ReadProgress,
) -> mysql_async::Result<ResultSet> {
    let mut result = conn.query_iter(tagged_statement).await?;
    let columns_meta = result.columns();
    let columns: Vec<String> = columns_meta
        .as_deref()
        .map(|cols| cols.iter().map(|c| c.name_str().into_owned()).collect())
        .unwrap_or_default();
    let types: Vec<ColumnType> =
        columns_meta.as_deref().map(|cols| cols.iter().map(|c| c.column_type()).collect()).unwrap_or_default();
    let mut rows: Vec<Vec<Json>> = Vec::new();
    let mut budget = culprit_model::limits::ResultBudget::new(limit);
    while let Some(row) = result.next().await? {
        progress.rows.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let values = row.unwrap();
        let charged = rows::decoded_value_bytes(&values);
        progress.bytes.fetch_add(charged as u64, std::sync::atomic::Ordering::Relaxed);
        if budget.truncated() {
            continue;
        }
        let bytes = values.iter().fold(0usize, |n, v| {
            n.saturating_add(match v {
                Value::Bytes(b) => culprit_model::limits::text_bytes(b),
                _ => 64,
            })
        });
        if !budget.retain(culprit_model::limits::row_bytes(values.len(), bytes)) {
            continue;
        }
        rows.push(values.iter().enumerate().map(|(i, v)| json_value(v, types.get(i))).collect());
    }
    let affected = result.affected_rows();
    result.drop_result().await?;
    progress.drained.store(true, std::sync::atomic::Ordering::Release);
    let count = if columns.is_empty() { affected } else { rows.len() as u64 };
    let messages = result_messages(count, budget.notice(), !columns.is_empty(), committed);
    Ok(ResultSet { columns, rows, truncated: budget.truncated(), elapsed_ms: 0.0, messages })
}

fn json_value(value: &Value, kind: Option<&ColumnType>) -> Json {
    match value {
        Value::NULL => Json::Null,
        Value::Int(i) => Json::from(*i),
        Value::UInt(u) => Json::from(*u),
        Value::Float(f) => serde_json::Number::from_f64(f64::from(*f)).map(Json::Number).unwrap_or(Json::Null),
        Value::Double(d) => serde_json::Number::from_f64(*d).map(Json::Number).unwrap_or(Json::Null),
        Value::Bytes(bytes) => {
            let text = String::from_utf8_lossy(bytes).into_owned();
            match kind {
                Some(
                    ColumnType::MYSQL_TYPE_TINY
                    | ColumnType::MYSQL_TYPE_SHORT
                    | ColumnType::MYSQL_TYPE_LONG
                    | ColumnType::MYSQL_TYPE_LONGLONG
                    | ColumnType::MYSQL_TYPE_INT24
                    | ColumnType::MYSQL_TYPE_YEAR,
                ) => text.parse::<i64>().map(Json::from).unwrap_or(Json::String(text)),
                Some(ColumnType::MYSQL_TYPE_FLOAT | ColumnType::MYSQL_TYPE_DOUBLE) => text
                    .parse::<f64>()
                    .ok()
                    .and_then(serde_json::Number::from_f64)
                    .map(Json::Number)
                    .unwrap_or(Json::String(text)),
                _ => Json::String(text),
            }
        }
        other => Json::String(value_text(other)),
    }
}

/// An `INSERT`/`REPLACE … VALUES` (no SELECT behind it): nothing to search, so nothing to plan.
fn lower_starts_values(statement: &str) -> bool {
    let lower = statement.to_ascii_lowercase();
    matches!(leading_verb(statement).as_str(), "insert" | "replace")
        && (lower.contains(" values") || lower.contains(" value ") || lower.contains(" set "))
        && !lower.contains("select")
}

/// What MySQL and MariaDB can EXPLAIN (`(`, `with`, `table`, `values` start reads too).
const EXPLAINABLE: [&str; 9] = ["select", "with", "table", "values", "(", "insert", "update", "delete", "replace"];
const WRITES: [&str; 4] = ["insert", "update", "delete", "replace"];

/// The statement's first word after any comments, lowercased (`(` for a parenthesized read).
fn leading_verb(statement: &str) -> String {
    let mut text = statement.trim_start();
    loop {
        if let Some(rest) = text.strip_prefix("/*") {
            text = rest.split_once("*/").map_or("", |(_, after)| after).trim_start();
        } else if text.starts_with("-- ") || text.starts_with('#') {
            text = text.split_once(['\n', '\r']).map_or("", |(_, after)| after).trim_start();
        } else {
            break;
        }
    }
    if text.starts_with('(') {
        return "(".into();
    }
    text.chars().take_while(|c| c.is_ascii_alphabetic()).collect::<String>().to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_leading_verb_skips_comments() {
        assert_eq!(super::leading_verb("/* app */ SELECT 1"), "select");
        assert_eq!(super::leading_verb("-- note\nUPDATE t SET a = 1"), "update");
        assert_eq!(super::leading_verb("# note\r\n DO `SLEEP` (?)"), "do");
        assert_eq!(super::leading_verb("(SELECT 1) UNION (SELECT 2)"), "(");
    }

    use super::*;
    use culprit_core::engine_ids;

    use culprit_core::ErrorCode;

    #[test]
    fn values_follow_column_types() {
        assert_eq!(json_value(&Value::Bytes(b"42".to_vec()), Some(&ColumnType::MYSQL_TYPE_LONGLONG)), Json::from(42));
        assert_eq!(json_value(&Value::Bytes(b"1.5".to_vec()), Some(&ColumnType::MYSQL_TYPE_DOUBLE)), Json::from(1.5));
        assert_eq!(
            json_value(&Value::Bytes(b"1.50".to_vec()), Some(&ColumnType::MYSQL_TYPE_NEWDECIMAL)),
            Json::String("1.50".into())
        );
        assert_eq!(json_value(&Value::NULL, None), Json::Null);
    }

    #[test]
    fn only_reads_are_analyzed() {
        let owner = fixture_owner();
        let reads_only = |text| culprit_model::sql::reads_only_for_grammar(text, owner);
        let single_statement = |text| culprit_model::sql::single_statement_for_grammar(text, owner.grammar());
        assert!(reads_only("select 1"));
        assert!(reads_only(" WITH x AS (SELECT 1) SELECT * FROM x"));
        assert!(!reads_only("DELETE FROM orders"));
        assert_eq!(single_statement("  select 1 ;  ").unwrap(), "select 1");
        assert!(single_statement(" ; ").is_err());
    }

    #[test]
    fn rejects_other_engines() {
        let spec = ConnectionSpec { engine: Some(engine_ids::POSTGRES), host: "h".into(), ..Default::default() };
        assert_eq!(MysqlProvider::new(&spec).err().unwrap().code, ErrorCode::InvalidInput);
    }

    /// An error's message and hint, as a person reads them.
    fn said(e: Error) -> (String, Option<String>) {
        (e.message, e.hint)
    }

    // What explaining, running and watching a statement say, word for word: its messages come from locales/en.json.
    #[test]
    fn explain_errors_say_why_in_english() {
        let spec = ConnectionSpec { engine: Some(engine_ids::POSTGRES), host: "h".into(), ..Default::default() };
        assert_eq!(MysqlProvider::new(&spec).err().unwrap().message, "This connection is for postgres, not MySQL");
        assert_eq!(
            said(cant_explain(Flavor::Mariadb, "do")),
            (
                "MariaDB can't EXPLAIN a DO statement".into(),
                Some(
                    "EXPLAIN covers SELECT, INSERT, UPDATE, DELETE and REPLACE. The scan's statement statistics show \
                     this one's measured times."
                        .into()
                )
            )
        );
        assert_eq!(
            said(no_plan_for_write(Flavor::Mysql, "insert", true)),
            (
                "MySQL won't plan an INSERT in a read-only session, and Culprit's sessions are always read-only".into(),
                Some(
                    "An INSERT … VALUES searches no rows, so there's nothing to plan; its cost is the indexes and \
                     triggers on the table."
                        .into()
                )
            )
        );
        assert_eq!(
            said(no_plan_for_write(Flavor::Mariadb, "update", false)),
            (
                "MariaDB won't plan an UPDATE in a read-only session, and Culprit's sessions are always read-only"
                    .into(),
                Some(
                    "Explain the SELECT with the same FROM and WHERE: the server usually finds the rows the same way."
                        .into()
                )
            )
        );
        assert_eq!(
            no_plan_for_write(Flavor::Mysql, "delete", false).message,
            "MySQL won't plan a DELETE in a read-only session, and Culprit's sessions are always read-only"
        );
        assert_eq!(
            no_plan_for_write(Flavor::Mysql, "replace", true).message,
            "MySQL won't plan a REPLACE in a read-only session, and Culprit's sessions are always read-only"
        );
        assert_eq!(no_plan(PlanCommand::Explain).message, "EXPLAIN returned no plan");
        assert_eq!(no_plan(PlanCommand::Analyze).message, "ANALYZE returned no plan");
        assert_eq!(no_plan(PlanCommand::ExplainAnalyze).message, "EXPLAIN ANALYZE returned no plan");
        assert_eq!(
            said(cant_measure("8.0.17-log")),
            (
                "MySQL 8.0.17 can't measure a run: EXPLAIN ANALYZE arrived in MySQL 8.0.18".into(),
                Some(
                    "Explain shows the estimated plan; the scan's statement statistics show each query's measured times."
                        .into()
                )
            )
        );
        assert_eq!(
            said(analyze_reads_only()),
            (
                "Explain Analyze runs the statement, so Culprit only allows it for SELECT".into(),
                Some("Use Explain (estimated) for statements that change data.".into())
            )
        );
        let error =
            connect::map_explain_error(mysql_async::Error::Driver(mysql_async::DriverError::StmtParamsMismatch {
                required: 1,
                supplied: 0,
            }));
        assert_eq!(
            said(error),
            (
                "This statement has `?` parameters, which MySQL needs values for to plan it".into(),
                Some(
                    "Replace each ? with a sample value of its type (a quoted string for text, a number for an id) and \
                     explain again. Queries Culprit captured open from Queries with the plan of a real statement."
                        .into()
                )
            )
        );
        for (flavor, name) in [(Flavor::Mysql, "MySQL"), (Flavor::Mariadb, "MariaDB")] {
            assert_eq!(
                said(recorded_without_values(flavor)),
                (
                    format!(
                        "{name} recorded this statement without its values (each ? stands for one), so it can't be \
                         planned as recorded"
                    ),
                    Some("Open it in the editor, put a real value in place of each ?, and explain it there.".into())
                )
            );
        }
    }

    #[test]
    fn results_and_sessions_say_what_happened_in_english() {
        assert_eq!(result_messages(1, None, true, false), ["1 row"]);
        assert_eq!(result_messages(1500, None, true, false), ["1500 rows"]);
        assert_eq!(result_messages(0, None, true, false), ["0 rows"]);
        assert_eq!(result_messages(1000, Some("stopped at 1000".into()), true, false), ["1000 rows (stopped at 1000)"]);
        assert_eq!(result_messages(3, None, false, true), ["3 rows changed, committed."]);
        assert_eq!(result_messages(1, None, false, true), ["1 row changed, committed."]);
        assert_eq!(result_messages(2, None, true, true), ["2 rows", "Committed."]);
        assert_eq!(result_messages(0, None, false, false), ["0 rows"]);
        assert_eq!(progress_label("altering table".into(), None, None, None), "altering table");
        assert_eq!(progress_label("altering table".into(), Some(0.0), Some(1.0), Some(2.0)), "altering table");
        assert_eq!(
            progress_label("altering table".into(), Some(42.4), Some(1.0), Some(2.0)),
            "altering table · stage 1 of 2, 42%"
        );
        assert_eq!(
            progress_label("copy to tmp table".into(), Some(7.6), Some(1.0), Some(1.0)),
            "copy to tmp table · 8%"
        );
        assert_eq!(progress_label("copy to tmp table".into(), Some(50.0), None, None), "copy to tmp table · 50%");
        assert_eq!(
            unresolved_metadata_lock(),
            "A metadata-lock wait is visible but its holder could not be resolved. Check sys.schema_table_lock_waits, \
             metadata-lock instrumentation and this login's visibility; an unresolved blocker is not an unblocked \
             session."
        );
    }
}

mod group_replication;

mod galera;

mod native_plan;
mod native_profile;
