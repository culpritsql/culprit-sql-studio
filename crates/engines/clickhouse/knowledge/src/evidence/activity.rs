//! Lifetime proofs and exact request counters for ClickHouse process-list reads.
use super::*;
use crate::reads::{Activity, DeclaredRead, Identity, current_work::ProcessRow};
use culprit_check_kit::request_work::{OwnRequestWork, RequestWorkGuidance};
use culprit_model::{
    ActivityKey, ActivityScopeBasis, Counter, MaintenanceKind, NativeActivityIdentity, UtcInstant,
    identity::FocusedRequestBinding, plan::PayloadUnavailable,
};
use culprit_protocol::{
    activity::{ActivityWait, ActivityWaitClass},
    request_work::{RequestWorkEvidence, RequestWorkPoint, request_work_key, valid_request_work_fields},
};

/// Scope, source and statement identity of the declared current-process read.
pub struct RequestWorkDeclaration {
    source: &'static str,
    scope: ActivityScopeBasis,
}

pub const CURRENT_REQUEST_WORK: RequestWorkDeclaration =
    RequestWorkDeclaration { source: Activity::READ.source.name, scope: ActivityScopeBasis::SessionDatabase };

impl RequestWorkDeclaration {
    pub const fn source(&self) -> &'static str {
        self.source
    }

    pub fn scope(&self) -> ActivityScopeBasis {
        self.scope
    }

    pub fn matches_identity(&self, actor: &ActivityKey, basis: ActivityScopeBasis, statement: &NativeIdentity) -> bool {
        basis == self.scope && clickhouse_running_statement(actor).as_ref() == Some(statement)
    }
}

impl OwnRequestWork for ClickhouseFact {
    fn request_source() -> &'static str {
        CURRENT_REQUEST_WORK.source()
    }

    fn identifies_request(actor: &ActivityKey, scope: ActivityScopeBasis, statement: &NativeIdentity) -> bool {
        CURRENT_REQUEST_WORK.matches_identity(actor, scope, statement)
    }

    fn request_guidance(_: &[&Self]) -> RequestWorkGuidance {
        RequestWorkGuidance::new(culprit_model::message!("view.current_request_work.clickhouse.absent"))
    }
}

pub fn clickhouse_running_actor(user: &str, query_id: &str, witness: &str) -> Result<ActivityKey> {
    let generation = identity_key(&NativeIdentity::new(query_id).qualified("witness_us", witness))?;
    Ok(ActivityKey {
        session: NativeActivityIdentity { id: user.into(), generation },
        request: Some(NativeActivityIdentity { id: query_id.into(), generation: witness.into() }),
        transaction: None,
    })
}

pub fn clickhouse_running_statement(actor: &ActivityKey) -> Option<NativeIdentity> {
    let request = actor.request.as_ref()?;
    if !actor.is_valid()
        || actor.transaction.is_some()
        || !request.generation.parse::<u64>().is_ok_and(|at| at > 0 && at.to_string() == request.generation)
        || clickhouse_running_actor(&actor.session.id, &request.id, &request.generation).ok().as_ref() != Some(actor)
    {
        return None;
    }
    Some(
        NativeIdentity::new("clickhouse-running-query")
            .qualified("user", &actor.session.id)
            .qualified("query_id", &request.id)
            .qualified("witness_us", &request.generation),
    )
}

/// Whole-second native server uptime samples bracketing the process-list read.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseProcessInterval {
    pub before_seconds: u32,
    pub after_seconds: u32,
}

impl ClickHouseProcessInterval {
    const SECOND: i64 = 1_000_000;
    const REQUEST_GRID: i64 = 15 * Self::SECOND;

    fn start_bounds(&self, elapsed_us: i64) -> Option<(i64, i64)> {
        let upper = self.longest();
        (self.before_seconds <= self.after_seconds && elapsed_us > 0 && elapsed_us <= upper)
            .then(|| (self.observed_from() - elapsed_us - 1, upper - elapsed_us + 1))
    }
    /// No request has run for longer than its server.
    fn longest(&self) -> i64 {
        (i64::from(self.after_seconds) + 1) * Self::SECOND
    }
    fn observed_from(&self) -> i64 {
        i64::from(self.before_seconds) * Self::SECOND
    }

    pub fn original_witness(&self, elapsed_us: i64) -> Option<String> {
        let (_, latest) = self.start_bounds(elapsed_us)?;
        let instant = mark_after(latest, Self::REQUEST_GRID)?;
        (instant > 0 && instant <= self.observed_from()).then(|| instant.to_string())
    }

    pub fn binding(&self, elapsed_us: i64, original: &str) -> Result<FocusedRequestBinding> {
        let at: i64 = original
            .parse()
            .ok()
            .filter(|at| *at > 0)
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        let (earliest, latest) =
            self.start_bounds(elapsed_us).ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
        if latest < at && at <= self.observed_from() {
            Ok(FocusedRequestBinding::Matched)
        } else if earliest > at {
            Ok(FocusedRequestBinding::ParticipantChanged)
        } else {
            Err(CollectionStop::SourceUnavailable.error())
        }
    }
}

const SECOND: i64 = 1_000_000;
const SERVER_GRID: i64 = 30 * SECOND;
/// `uptime()` has whole seconds. So a later look can take the same start for up to one second later than this one did, and
/// for up to two if a second passes while it looks.
const LATER_LOOK: i64 = 2 * SECOND;

/// The mark by which every later look knows the same start again.
fn mark_after(latest_start: i64, grid: i64) -> Option<i64> {
    latest_start.checked_add(LATER_LOOK)?.div_euclid(grid).checked_add(1)?.checked_mul(grid)
}

#[derive(Clone, Copy)]
struct Bounds {
    earliest: i64,
    latest: i64,
}

impl Bounds {
    fn first_witness(self, grid: i64, observed: i64) -> Option<i64> {
        let witness = mark_after(self.latest, grid)?;
        self.contains_witness(witness, observed).then_some(witness)
    }
    fn contains_witness(self, witness: i64, observed: i64) -> bool {
        witness > 0 && self.latest < witness && witness <= observed
    }
}

pub struct ActivityClocks {
    wall_from: i64,
    run: Option<String>,
    pub processes: ClickHouseProcessInterval,
    boot: Bounds,
}

impl ActivityClocks {
    pub fn read(before: &Identity, after: &Identity) -> Result<Self> {
        let wall_from = before.clock()?.timestamp_micros();
        let wall_until = after.clock()?.timestamp_micros();
        // uptime() truncates native server uptime to whole seconds.
        let uptime_from = i64::from(before.uptime_s) * SECOND;
        let uptime_until = (i64::from(after.uptime_s) + 1) * SECOND;
        let boot = Bounds {
            earliest: (wall_from - uptime_from - SECOND).max(wall_until - uptime_until),
            latest: (wall_from - uptime_from).min(wall_until - uptime_until + SECOND),
        };
        if before.server_uuid != after.server_uuid
            || before.run().zip(after.run()).is_some_and(|(before, after)| before != after)
            || before.uptime_s > after.uptime_s
            || wall_until < wall_from
            || boot.earliest > boot.latest
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(Self {
            wall_from,
            run: before.run().map(str::to_owned),
            processes: ClickHouseProcessInterval { before_seconds: before.uptime_s, after_seconds: after.uptime_s },
            boot,
        })
    }
    /// The server only says for how many whole seconds it has run. This is the latest start that fits.
    pub fn server_started_at(&self) -> Option<UtcInstant> {
        UtcInstant::from_millis(self.boot.latest.div_euclid(1000)).ok()
    }

    /// A name for this run of the server, the same in every capture. Without the server's own name for it, that is a mark
    /// after its start. Two captures can choose different ones, because neither knows the start exactly.
    pub fn server_witness(&self) -> Option<String> {
        let mark = || Some(self.boot.first_witness(SERVER_GRID, self.wall_from)?.to_string());
        self.run.clone().or_else(mark)
    }

    /// Whether an earlier capture gave this name to the run that is still going on.
    pub fn is_still(&self, witness: &str) -> bool {
        let is_its_mark = |at| self.boot.contains_witness(at, self.wall_from);
        self.run.as_deref() == Some(witness) || witness.parse().is_ok_and(is_its_mark)
    }
}

/// Qualify one node lifetime from the same-session samples. An uncertain lifetime has no epoch.
pub fn observed_partition(before: &Identity, after: &Identity) -> Result<culprit_protocol::SourcePartition> {
    Ok(culprit_protocol::SourcePartition::InstanceLocal {
        member: Some(before.node_identity()),
        epoch: ActivityClocks::read(before, after)?.server_witness(),
    })
}

/// Check the original witness, rather than issuing another witness for a different lifetime.
pub fn verifies_partition(identity: &Identity, original: &culprit_protocol::SourcePartition) -> Result<bool> {
    let clocks = ActivityClocks::read(identity, identity)?;
    let is_the_member = original.member() == Some(&identity.node_identity());
    Ok(is_the_member && original.native_epoch().is_none_or(|epoch| clocks.is_still(epoch)))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
#[serde(deny_unknown_fields)]
pub struct RequestCounters {
    pub elapsed_us: Counter,
    pub read_rows: Counter,
    pub read_bytes: Counter,
    pub written_rows: Counter,
    pub written_bytes: Counter,
    pub memory_bytes: Option<Counter>,
    pub cpu_us: Option<Counter>,
    /// How long `sleep()` and `sleepEachRow()` have slept so far, over all threads. Absent before the first sleep has
    /// ended, and before version 21.10.
    pub slept_us: Option<Counter>,
}

/// Its name in `ProfileEvents`.
const SLEPT: &str = "SleepFunctionMicroseconds";

impl RequestCounters {
    /// The counter only rises when a sleep ends, so it doesn't say whether the query sleeps at this moment. One that has
    /// slept for at least half of its time does so because its statement asks for it.
    fn pause<Lock>(&self) -> Option<ActivityWait<Lock>> {
        let slept = self.slept_us.map(Counter::get).filter(|slept| *slept > 0)?;
        (slept.saturating_mul(2) >= self.elapsed_us.get()).then(|| ActivityWait {
            class: Some(ActivityWaitClass::OwnPause),
            identified_resources: vec![],
            native_type: Some(SLEPT.into()),
            elapsed_ms: None,
            owners: vec![],
            resources: None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
#[serde(rename_all = "kebab-case")]
pub enum RequestWorkScope {
    SessionDatabase,
}

impl From<RequestWorkScope> for ActivityScopeBasis {
    fn from(scope: RequestWorkScope) -> Self {
        match scope {
            RequestWorkScope::SessionDatabase => CURRENT_REQUEST_WORK.scope(),
        }
    }
}

/// A typed native projection for both activity and current request work. The native process-list
/// statement projection is intentionally unavailable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
#[serde(deny_unknown_fields)]
#[ts(rename = "ClickHouseCurrentRequestWorkObservation")]
pub struct CurrentRequestWork {
    pub observed_at: String,
    pub actor: ActivityKey,
    pub database: String,
    #[ts(type = "\"session-database\"")]
    pub scope: RequestWorkScope,
    pub statement_identity: NativeIdentity,
    pub statement: DefinitionPayload,
    #[ts(inline)]
    pub work: RequestCounters,
    pub interval: ClickHouseProcessInterval,
}

impl RequestWorkEvidence for CurrentRequestWork {
    const ENGINE: culprit_model::EngineId = culprit_clickhouse_portable::ID;

    fn point_in(&self, _context: &culprit_protocol::NativeReadContext) -> Option<RequestWorkPoint<'_>> {
        self.is_valid().then_some(RequestWorkPoint {
            scope: self.scope.into(),
            statement: &self.statement,
            database: &self.database,
            actor: &self.actor,
            statement_identity: &self.statement_identity,
            observed_at: &self.observed_at,
        })
    }
}

impl CurrentRequestWork {
    pub fn is_valid(&self) -> bool {
        valid_request_work_fields(&self.observed_at, &self.actor, &self.database, self.scope.into(), &self.statement)
            && CURRENT_REQUEST_WORK.matches_identity(&self.actor, self.scope.into(), &self.statement_identity)
            && self.actor.request.as_ref().is_some_and(|request| {
                i64::try_from(self.work.elapsed_us.get()).is_ok_and(|elapsed| {
                    matches!(self.interval.binding(elapsed, &request.generation), Ok(FocusedRequestBinding::Matched))
                })
            })
    }

    pub(crate) fn into_activity_row<Session, Lock>(self) -> culprit_protocol::activity::RequestPoint<Session, Lock> {
        use culprit_protocol::activity::{
            ActivityBlockingStatus, ActivityCounters, RequestPoint, RequestResourceCounters,
        };
        let work = self.work;
        let pause = work.pause();
        RequestPoint {
            key: self.actor,
            statement_identity: Some(self.statement_identity),
            code: None,
            session_context: None,
            scope: self.scope.into(),
            state: "running".into(),
            database: Some(self.database),
            blocking_status: ActivityBlockingStatus::Unknown,
            waiting_on_lock: None,
            idle: false,
            command: None,
            last_request_age_ms: None,
            open_transactions: None,
            transaction_age_ms: None,
            elapsed_ms: Some(Counter::new(work.elapsed_us.get() / 1000)),
            session_counters: ActivityCounters::default(),
            request_counters: Some(ActivityCounters {
                resources: Some(Box::new(RequestResourceCounters {
                    elapsed_us: work.elapsed_us,
                    read_rows: work.read_rows,
                    read_bytes: work.read_bytes,
                    written_rows: work.written_rows,
                    written_bytes: work.written_bytes,
                    memory_bytes: work.memory_bytes,
                    cpu_us: work.cpu_us,
                })),
                ..Default::default()
            }),
            wait: pause,
            query_hash: None,
            client: None,
            statement: self.statement,
            previous: None,
            statement_maintenance: None,
        }
    }

    pub fn key(&self) -> Result<String> {
        request_work_key(self.is_valid(), &self.actor, &self.statement_identity, &self.database, self.scope.into())
    }

    pub(super) fn redact_statement(&mut self) {
        let Self { observed_at, actor, database, scope, statement_identity, statement, work, interval } = self;
        culprit_model::redact::public((observed_at, actor, database, scope, statement_identity, work, interval));
        statement.redact_for_grammar(culprit_clickhouse_portable::PROFILE.grammar);
    }

    pub fn redact_for_sharing(&mut self) -> Result<()> {
        let request = self.actor.request.as_ref().ok_or_else(|| CollectionStop::InvalidPage.error())?;
        let actor = clickhouse_running_actor(
            &culprit_model::without_secrets(&self.actor.session.id),
            &culprit_model::without_secrets(&request.id),
            &request.generation,
        )?;
        let statement_identity =
            clickhouse_running_statement(&actor).ok_or_else(|| CollectionStop::InvalidPage.error())?;
        culprit_model::hide_secrets([&mut self.database]);
        self.actor = actor;
        self.statement_identity = statement_identity;
        self.redact_statement();
        Ok(())
    }
}

/// Why a poll has no name for a request by which a later one could find it again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unnamed {
    /// It has run for about 20 seconds at most, so no earlier poll had it either.
    JustBegun,
    /// It can have run for hours. Its client chose a `query_id` of more than 128 bytes, for example.
    Unusable,
}

impl ProcessRow {
    pub fn matches_owner(&self, owner: &Identity) -> bool {
        self.node == owner.node && self.database == owner.database
    }

    fn work(
        &self,
        actor: ActivityKey,
        interval: ClickHouseProcessInterval,
        observed_at: &str,
    ) -> Option<CurrentRequestWork> {
        Some(CurrentRequestWork {
            observed_at: observed_at.into(),
            statement_identity: clickhouse_running_statement(&actor)?,
            actor,
            database: self.database.clone(),
            scope: RequestWorkScope::SessionDatabase,
            statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            work: RequestCounters {
                elapsed_us: Counter::new(u64::try_from(self.elapsed_us).ok()?),
                read_rows: Counter::new(self.read_rows),
                read_bytes: Counter::new(self.read_bytes),
                written_rows: Counter::new(self.written_rows),
                written_bytes: Counter::new(self.written_bytes),
                memory_bytes: self.memory_bytes.map(Counter::new),
                cpu_us: self.cpu_us.map(Counter::new),
                slept_us: self.slept_us.map(Counter::new),
            },
            interval,
        })
    }

    pub fn maintenance(&self) -> Option<MaintenanceKind> {
        match self.maintenance.as_str() {
            "OPTIMIZE" => Some(MaintenanceKind::TableOptimize),
            "BACKUP" => Some(MaintenanceKind::Backup),
            "CHECK" => Some(MaintenanceKind::IntegrityCheck),
            _ => None,
        }
    }

    pub fn activity(
        &self,
        interval: ClickHouseProcessInterval,
        observed_at: &str,
    ) -> std::result::Result<CurrentRequestWork, Unnamed> {
        let Some(witness) = interval.original_witness(self.elapsed_us) else {
            return Err(if self.elapsed_us <= interval.longest() { Unnamed::JustBegun } else { Unnamed::Unusable });
        };
        let actor = clickhouse_running_actor(&self.user, &self.query_id, &witness).ok();
        actor.and_then(|actor| self.work(actor, interval, observed_at)).ok_or(Unnamed::Unusable)
    }

    pub fn focused(
        &self,
        original: &ActivityKey,
        interval: ClickHouseProcessInterval,
        observed_at: &str,
    ) -> Result<(FocusedRequestBinding, Option<CurrentRequestWork>)> {
        let request = original.request.as_ref().ok_or_else(|| CollectionStop::InvalidPage.error())?;
        if self.user != original.session.id || self.query_id != request.id {
            return Err(CollectionStop::SourceChanged.error());
        }
        let binding = interval.binding(self.elapsed_us, &request.generation)?;
        let work = if binding == FocusedRequestBinding::Matched {
            Some(
                self.work(original.clone(), interval, observed_at)
                    .ok_or_else(|| CollectionStop::InvalidPage.error())?,
            )
        } else {
            None
        };
        Ok((binding, work))
    }
}
