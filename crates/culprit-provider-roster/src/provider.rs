use async_trait::async_trait;
use culprit_core::{
    ChangeEvent, ListedLocks, LiveState, PopulationAcquisition, QueryProgress, QueryStat, SnapshotAcquisition,
    WaitSample,
    telemetry::{CollectionRequest, CollectionResource, RecipeSelector, RetainedActualPlan, TelemetrySource},
};
use culprit_model::{
    Ability, ComponentVersion, Engine, ServerInfo, SessionAction,
    changes::{Period, PeriodData},
    deadlock::DeadlockReport,
    engine_access::EngineAccess,
    error::{Error, ErrorCode, Result},
    identity::{DatabaseIdentity, NativeIdentity},
    interactive::{ExplainMode, ResultSet},
    message,
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::ResourceDiscoveryRequest;
use culprit_protocol::followed_log::LogPositions;
use culprit_protocol::lost_read::{ReadCheck, RecordedSession, RecordedSessions, SessionJournal};
use culprit_protocol::query_definitions::seen::SeenStatements;
use culprit_protocol::{
    RecordedStatement, RetainedActualPlanRequest, SessionActionOutcome, SessionActionTarget, SourceShutdown,
};

pub type SourceProfileAdmission = culprit_read::SourceProfileAdmission<RecipeSelector>;

/// One statement reported by the database server's own parser without running it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerStatement {
    /// Engine-native statement type label (`SELECT`, `COMMIT TRANSACTION`, `CREATE TABLE`), used for user-facing diagnostics.
    pub label: String,
    /// Whether the server's parser classifies this statement as a pure read.
    pub reads_only: bool,
}

impl ServerStatement {
    pub fn new(label: impl Into<String>, reads_only: bool) -> Self {
        Self { label: label.into(), reads_only }
    }

    pub fn for_engine(engine: Engine, label: impl Into<String>) -> Self {
        let label = label.into();
        let reads_only = engine.spec().is_server_read_statement(&label);
        Self { label, reads_only }
    }
}

/// The selected registration can require a source profile. A profiled read must keep
/// its approval, native identity and budget checks through the last dispatch and close.
#[derive(Clone, Copy)]
pub enum TelemetryRequest<'a> {
    Ordinary(&'a CollectionRequest),
    Profiled { request: &'a CollectionRequest, profile: &'a SourceProfileAdmission },
}

impl<'a> TelemetryRequest<'a> {
    /// Providers without a native profile reader must refuse a profiled request.
    pub fn require_ordinary(self) -> Result<&'a CollectionRequest> {
        match self {
            Self::Ordinary(request) => Ok(request),
            Self::Profiled { .. } => {
                Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")))
            }
        }
    }
}

/// Opt-in bounded background telemetry and resource/interval discovery, separate from interactive [`Provider`] work.
/// Construction must not start database work; async source methods own their native work until `close` settles it.
#[async_trait]
pub trait TelemetryProvider: Send + Sync {
    /// Open an independent, bounded telemetry observation. This opt-in source is separate from report scans.
    /// Construction must not start database work. Async source methods own their native work until `close` settles it.
    /// The request selects a logical collection, independently of this provider's engine and any export destination.
    /// Unsupported collections must return an explicit error; they must not manufacture successful empty streams.
    fn telemetry_source(&self, _request: TelemetryRequest<'_>) -> Result<Box<TelemetrySource>> {
        Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")))
    }

    /// Discover bounded native closed intervals for scheduling. Keep native boundaries, identity and reset evidence;
    /// an unavailable history source is an error. Owned native work must settle before returning a successful page.
    async fn telemetry_intervals(
        &self,
        _request: &culprit_protocol::collector_fleet::IntervalDiscoveryRequest,
        _profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<culprit_protocol::collector_fleet::IntervalDiscoveryPage> {
        Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")))
    }

    /// Read one admitted set of definition revisions with independent settlement.
    async fn telemetry_definitions(
        &self,
        _request: &culprit_protocol::query_definitions::hydration::BodyRequest,
        _profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<culprit_protocol::query_definitions::hydration::BodyBatch> {
        Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")))
    }

    /// The sessions that a next read may use again, in the engine's own words. The operation's record names them first.
    fn idle_sessions(&self) -> Vec<RecordedSession> {
        Vec::new()
    }

    /// Write every new session to this journal before its first read, until another operation brings its own.
    /// An engine that can't be asked about a session has nothing to write.
    fn journal_sessions(&self, _journal: std::sync::Arc<dyn SessionJournal>) {}

    /// Keep the SQL that sessions show of their statements here, until another operation brings its own store. An engine
    /// whose counters bring their SQL along has nothing to keep.
    fn remember_statements(&self, _seen: std::sync::Arc<dyn SeenStatements>) {}

    /// How far the logs of this server were read, for the capture that opens its source next. `None` if nobody keeps that,
    /// and then nothing of an earlier capture may stay. An engine whose log no connection shows has nothing to do.
    fn follow_logs(&self, _logs: Option<std::sync::Arc<dyn LogPositions>>) {}

    /// What the next read does when its server is too busy. The scheduler decides that. An engine whose reads don't look
    /// at the load has nothing to do.
    fn next_read_when_busy(&self, _when_busy: culprit_protocol::recipes::WhenBusy) {}

    /// A read on these sessions was lost, and nobody knows whether it still runs. Ask the server, over connections of
    /// your own. An engine that can't be asked answers `ReadCheck::unknown(EndUnknown::Unsupported)`.
    async fn check_lost_read(&self, sessions: &RecordedSessions) -> ReadCheck;

    /// Resolve native shared-resource identities and supported collection routes using bounded metadata reads.
    /// Permission failures and unsupported kinds are explicit; connection aliases never establish native identity.
    async fn telemetry_resources(&self, _request: &ResourceDiscoveryRequest) -> Result<Vec<CollectionResource>> {
        Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")))
    }
}

/// Database facts and the engine that owns them. A read consumer cannot execute a statement,
/// start a telemetry source or signal a session. Implementations must settle all owned native work
/// and report uncertain shutdown before a subsequent observation.
#[async_trait]
pub trait ScanSource: Send + Sync {
    fn engine(&self) -> Engine;

    /// Native work across this provider's sessions must be settled before another observation starts.
    /// Stateless adapters return `SourceShutdown::Quiescent`. Adapters retaining workers return
    /// `SourceShutdown::Unconfirmed` until every native operation has settled, including after cancellation.
    /// A closed socket alone does not prove native shutdown.
    fn source_shutdown(&self) -> SourceShutdown;

    /// The collector that actually supplied this snapshot. Runtime wrappers need not claim a builtin's version.
    fn collector_version(&self) -> ComponentVersion {
        ComponentVersion::unknown("external provider")
    }

    /// Connect, identify the server and report which capabilities this login can use. Cheap; used by `conn test` and `doctor`.
    /// The database label is the server's own statement about the session reached.
    async fn probe(&self) -> Result<ServerInfo>;

    /// Acquire settled facts from production-safe statistics and catalog reads. Bind the identity of the database
    /// actually reached, using an unknown location when the source cannot establish it.
    async fn acquire(&self, connection: &str, options: &SnapshotOptions) -> Result<SnapshotAcquisition>;
}

/// Optional observations beside the settled scan. An unsupported operation must
/// stay distinguishable from a successful read of an empty population.
#[async_trait]
pub trait ProviderReads: ScanSource {
    /// Acquire shared facts once and return independently selected native workload populations. The requested
    /// snapshot preserves the caller's exact selector; an unselected multi-population source cannot choose one.
    /// Implementations share one total native budget and settle every source before returning success.
    async fn acquire_populations(&self, connection: &str, options: &SnapshotOptions) -> Result<PopulationAcquisition> {
        Ok(PopulationAcquisition::single(self.acquire(connection, options).await?))
    }

    /// Read the requested object, index and lock mode only while a session is blocked.
    /// An empty list means the provider observed no waiting locks. Without that observation,
    /// report the operation as unsupported so callers can distinguish missing evidence.
    async fn lock_waits(&self) -> Result<ListedLocks> {
        Err(Error::new(ErrorCode::Unsupported, message!("provider.lock_waits.unsupported")))
    }

    /// Recent deadlocks from wherever the engine keeps them, newest first, already classified.
    async fn deadlocks_in(&self, _since_hours: f64, engine: EngineAccess) -> Result<DeadlockReport> {
        Err(engine.refused(Ability::Deadlocks))
    }

    /// What the server waits on right now: two readings `seconds` apart (or sessions sampled every second). Reads
    /// statistics views only; safe on production.
    async fn wait_sample(&self, _seconds: u32) -> Result<WaitSample> {
        Err(EngineAccess::admitted(self.engine()).refused(Ability::WaitSample))
    }

    /// Every query's runs and time in two periods, from a source that keeps history by interval (Query Store).
    /// `None` when the engine only keeps running totals; callers then compare Culprit's own scans.
    async fn period_stats(
        &self,
        _baseline: &Period,
        _recent: &Period,
        population: Option<&NativeIdentity>,
    ) -> Result<Option<PeriodData>> {
        if population.is_some() {
            return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("model.workload.population_unavailable")));
        }
        Ok(None)
    }

    /// A plan linked to an exact execution sample in the report. A missing sample permits the normal plan lookup.
    async fn sampled_execution_plan(&self, _target: &DatabaseIdentity, _query: &QueryStat) -> Result<Option<Plan>> {
        Ok(None)
    }

    /// A plan the engine kept for a query (Query Store keeps every plan a query used). `None` when the engine keeps no plans.
    async fn stored_plan(&self, _query_id: &str, _plan_id: &str) -> Result<Option<Plan>> {
        Ok(None)
    }

    /// Read an independently retained actual plan without executing the query. Native provenance qualifies the
    /// read and statement relation; it does not assign the retained execution to a workload population.
    async fn last_actual_plan(&self, _request: &RetainedActualPlanRequest) -> Result<RetainedActualPlan> {
        Err(EngineAccess::admitted(self.engine()).refused(Ability::LastActualPlan))
    }

    /// How far along another session's running statement is. `with_plan` asks for the plan as well; engines whose
    /// plan doesn't change while it runs (Postgres, MySQL) only send it when asked, SQL Server always sends its live
    /// counters.
    async fn query_progress(&self, _session: &str, _with_plan: bool) -> Result<QueryProgress> {
        Err(Error::new(
            ErrorCode::Unsupported,
            message!("provider.query_progress.unsupported", engine = self.engine().label()),
        ))
    }

    /// Changes the database timestamps itself since `since` (UTC, ISO 8601): tables, procedures and views created or
    /// altered, settings changed at runtime, the configuration reloaded. Catalog views only; safe on production. Changes
    /// the engine doesn't date are found by comparing Culprit's scans instead.
    async fn recorded_changes_in(&self, _since: &str, engine: EngineAccess) -> Result<Vec<ChangeEvent>> {
        Err(Error::new(
            ErrorCode::Unsupported,
            message!("provider.recorded_changes.unsupported", engine = engine.profile().label()),
        ))
    }
}

/// An interactive read session. A catalog lookup can run a bounded query through
/// this interface without receiving the ability to write or signal another session.
#[async_trait]
pub trait QuerySession: Send + Sync {
    /// The plan of `sql`. A plan carries its facts (`Plan::facts`, each step's `PlanNode::facts`): the inputs every
    /// check and insight reads. A provider for an engine Culprit parses hands the engine's native plan text to
    /// `culprit_plans::parse_plan`; one for another engine fills the facts in, leaving unknown what it doesn't
    /// know. The plan's display properties are for reading and stand in for no fact.
    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan>;

    async fn live(&self) -> Result<LiveState>;

    /// Return up to `limit` rows. For `run` and [`preview`](Self::preview), built-in providers require SQL
    /// classified as a single read before acquiring a session or sending a request. SQL Server wraps the read in a
    /// transaction it rolls back. PostgreSQL, YugabyteDB and MySQL use read-only transactions. ClickHouse sets
    /// `readonly=1`. SQLite opens the file read-only and enables `query_only`.
    /// The caller owns environment and confirmation rules.
    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet>;

    /// A table preview: the same read-only guarantees, with a short server-side execution budget. Built-in drivers
    /// apply PREVIEW_TIMEOUT and cancel native work. External providers opt in by implementing a bounded path.
    async fn preview(&self, _sql: &str, _limit: usize) -> Result<ResultSet> {
        Err(Error::new(ErrorCode::Unsupported, message!("provider.preview.unsupported"))
            .with_hint(message!("provider.preview.hint")))
    }
}

/// One database engine. Implementations open their own connections from the configuration they were built with.
/// Interactive futures must release their sessions when dropped. Native work must observe an
/// [`culprit_core::limits::OperationGuard`] handle; result collectors use [`culprit_core::limits::ResultBudget`] and
/// drain completion/errors even after display retention stops.
#[async_trait]
pub trait Provider: ProviderReads + QuerySession {
    /// Background telemetry reader for this provider when implemented; `None` for interactive-only embedders.
    fn as_telemetry(&self) -> Option<&dyn TelemetryProvider> {
        None
    }

    /// Require background telemetry support on this provider, failing closed with `Unsupported` when absent.
    fn telemetry(&self) -> Result<&dyn TelemetryProvider> {
        self.as_telemetry()
            .ok_or_else(|| Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")))
    }

    /// An embedded provider can select its own catalog dialect while retaining the bounded read lifecycle.
    fn editor_catalog_queries(&self) -> Option<culprit_protocol::editor::EditorCatalogQueries> {
        culprit_core::own_policies(&self.engine().id()).editor_catalog
    }

    /// The estimated plan of a statement someone else's session recorded (a query from a scan, a session's current
    /// statement), never run. Unlike [`QuerySession::explain`], whoever asks didn't write its text, so an engine whose
    /// planner runs the code a statement reaches may resolve the native identity to the login's own copy or refuse.
    /// The source ID is opaque; each provider owns its native identity and trust checks. Unscoped log input carries
    /// no native identity. Everyone else plans the supplied SQL as `explain` would.
    async fn explain_recorded(&self, statement: RecordedStatement<'_>) -> Result<Plan> {
        self.explain(statement.sql(), ExplainMode::Estimated).await
    }

    /// Estimated plan of `sql` with one or more virtual indexes (`CREATE INDEX ...`) registered only in this session's
    /// planner memory (PostgreSQL/YSQL `hypopg`). Never creates a real index or modifies the database.
    async fn explain_hypothetical(&self, _sql: &str, _indexes: &[String]) -> Result<Plan> {
        Err(Error::new(
            ErrorCode::Unsupported,
            message!("provider.virtual_index.unsupported", engine = self.engine().label()),
        ))
    }

    /// The live reply and, when established by that read, the database identity of its native session.
    async fn live_with_database(&self) -> Result<(LiveState, Option<DatabaseIdentity>)> {
        Ok((self.live().await?, None))
    }

    /// Run a statement that changes data (or that Culprit can't prove only reads) in a read-write session and commit it.
    /// Callers have already asked for confirmation where the environment requires it.
    async fn execute(&self, _sql: &str, _limit: usize) -> Result<ResultSet> {
        Err(EngineAccess::admitted(self.engine()).refused(Ability::Writes))
    }

    /// The statements the server itself would run for `sql`, classified without running anything; `None` when the
    /// engine (or this login) can't tell. Confirms Culprit's own classifier with the server's parser before a read or
    /// a measured run, so a lexing difference can't hide a second statement.
    async fn statement_types(&self, _sql: &str) -> Result<Option<Vec<ServerStatement>>> {
        Ok(None)
    }

    /// What `interrupt_session` supports on this engine: the engine's own (`Profile::session_actions`) unless this
    /// provider can do less.
    fn session_actions(&self) -> Vec<SessionAction> {
        self.engine().spec().session_actions()
    }

    /// Recheck an original native observation before signalling. Implementations refuse changed sources,
    /// generations, Culprit's own sessions and system sessions. Numeric signalling is not generation-atomic;
    /// success means signal acceptance, not confirmed completion. Never reconnect or retry a possibly sent signal.
    async fn interrupt_session(
        &self,
        _target: &SessionActionTarget,
        _action: SessionAction,
    ) -> Result<SessionActionOutcome> {
        Err(Error::new(
            ErrorCode::Unsupported,
            message!("provider.interrupt_session.unsupported", engine = self.engine().label()),
        ))
    }
}
