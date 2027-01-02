//! Original pg_stat_activity participants shared by PostgreSQL and YSQL, before host lock evidence is attached.
use crate::activity::ActivityRow;
use culprit_model::identity::SessionLifecycle;
use culprit_model::{
    ActivityKey, ActivityScopeBasis, Counter, GrammarProfile, NativeIdentity, Result,
    coverage::{UnfitRow, UnfitRows},
    derived_diagnosis::{DerivedPartKind, DerivedUnseen, PreparedTransaction},
    identity::valid_activity_label,
    parse_utc_instant,
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::{
    CollectionStop,
    activity::{
        ActivityBlockingStatus, ActivityCounters, ActivityLock, ActivityPoint, ActivitySessionContext, ActivityWait,
        ActivityWaitClass, BareSession, CountedSessions, CountedWaiters, NativeSessionDetails, RunKey, RunningRequest,
        fitting_rows,
    },
    derived_diagnosis::responsibility::PartName,
};
use std::collections::BTreeMap;

/// A request can't name more sessions and transactions than this that it waits for.
const MAX_UNSEEN_OWNERS: usize = 64;

/// "Waiting due to a call to `pg_sleep` or a sibling function."
/// <https://www.postgresql.org/docs/18/monitoring-stats.html#WAIT-EVENT-TIMEOUT-TABLE>
const OWN_PAUSE: &str = "Timeout: PgSleep";

pub type BackendPoint = ActivityPoint<BackendSample, std::convert::Infallible>;

/// Backend metadata shared by PostgreSQL and YSQL. Only the enclosing session
/// can establish which engine supplied it.
#[derive(
    Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners,
)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, validate = Self::validate_admission_context)]
pub struct BackendSample {
    #[serde(deserialize_with = "Option::deserialize")]
    pub database_oid: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub database_name: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub backend_type: Option<String>,
    /// The transaction that the session has open, if the server says which one it is beside the session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub transaction: Option<String>,
    /// The transaction began with the query that the session runs or ran last, so nothing else ran in it before.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub began_with_query: bool,
    /// How many wait for the session, if the server was asked for everybody who waits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub waiters: Option<CountedWaiters>,
    /// Why no session is shown for a transaction that this one waits for.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[ts(optional, as = "Option<BTreeMap<String, DerivedUnseen>>")]
    pub unseen_owners: BTreeMap<String, DerivedUnseen>,
    /// For how long the session has run nothing. The host keeps it with what every engine says about a session, so it is
    /// not saved here as well.
    #[serde(skip)]
    #[ts(skip)]
    pub idle_ms: Option<Counter>,
}

/// A name of a transaction or a node, which the server gave.
fn is_name(text: &str) -> bool {
    !text.is_empty() && text.len() <= 512
}

impl BackendSample {
    fn validate_admission_context(
        &self,
        visitor: &mut culprit_model::OwnerVisitor<'_, culprit_model::EngineId>,
    ) -> culprit_model::OwnerWalkResult {
        visitor.check_context(is_of_the_family)
    }

    pub fn lifecycle(idle: bool) -> SessionLifecycle {
        if idle { SessionLifecycle::Idle } else { SessionLifecycle::Running }
    }

    pub fn is_client_backend(&self) -> bool {
        self.backend_type.as_deref() == Some("client backend")
    }

    pub fn client_database_oid(&self) -> Option<&str> {
        self.database_oid.as_deref().filter(|_| self.is_client_backend())
    }
}

/// YugabyteDB's sessions are PostgreSQL's backends, and both engines save them alike.
fn is_of_the_family(engine: &culprit_model::EngineId) -> bool {
    matches!(engine.as_str(), "postgres" | "yugabyte")
}

/// Put a participant and its locks into the types of the host that keeps them. Neither engine reads the age of a login
/// or the client's library.
pub fn bind_backend<Native, Lock, HostLock>(
    point: ActivityPoint<BackendSample, Lock>,
    native: impl FnOnce(BackendSample) -> Native,
    lock: impl FnMut(Lock) -> HostLock,
) -> ActivityPoint<Option<Box<ActivitySessionContext<Native>>>, HostLock> {
    let lifecycle = BackendSample::lifecycle(point.idle);
    point.map_native(
        |mut backend| {
            let last_request_end_age_ms = backend.idle_ms.take();
            let native = Some(Box::new(native(backend)));
            Some(Box::new(ActivitySessionContext {
                last_request_end_age_ms,
                native,
                ..ActivitySessionContext::without_details(lifecycle)
            }))
        },
        lock,
    )
}

pub fn key_has_established_generation(key: &ActivityKey) -> bool {
    key.is_valid() && culprit_model::time::is_canonical_utc_instant(&key.session.generation)
}

pub fn valid_backend(
    database_oid: Option<&str>,
    database_name: Option<&str>,
    backend_type: Option<&str>,
    key: &ActivityKey,
) -> bool {
    database_oid.is_none_or(|value| value.parse::<u32>().is_ok_and(|oid| oid.to_string() == value))
        && database_name.is_none_or(|value| !value.is_empty() && value.len() <= 512)
        && backend_type.is_none_or(valid_activity_label)
        && key_has_established_generation(key)
        && key
            .request
            .as_ref()
            .is_none_or(|request| request.id == "statement" && parse_utc_instant(&request.generation).is_ok())
}

impl culprit_protocol::activity::SingleEngineSession for BackendSample {}

impl BareSession for BackendSample {
    fn lifecycle_of(_: &ActivityKey, idle: bool) -> SessionLifecycle {
        Self::lifecycle(idle)
    }
}

impl NativeSessionDetails for BackendSample {
    fn fits_engine(&self, engine: &culprit_model::EngineId) -> bool {
        is_of_the_family(engine)
    }

    fn is_valid_in<Host>(&self, context: &ActivitySessionContext<Host>, key: &ActivityKey, idle: bool) -> bool {
        context.lifecycle == Self::lifecycle(idle)
            && valid_backend(
                self.database_oid.as_deref(),
                self.database_name.as_deref(),
                self.backend_type.as_deref(),
                key,
            )
            && self.transaction.as_deref().is_none_or(is_name)
            && self.waiters.is_none_or(|counted| counted.at_least > 0 || counted.longest_ms.is_none())
            && self.unseen_owners.len() <= MAX_UNSEEN_OWNERS
            && self.unseen_owners.iter().all(|(owner, why)| {
                is_name(owner)
                    && match why {
                        DerivedUnseen::OnNode { node } => is_name(node),
                        DerivedUnseen::Withheld { user, application } => {
                            user.iter().chain(application).all(|name| is_name(name))
                        }
                        DerivedUnseen::Prepared(PreparedTransaction::Named { name, .. }) => is_name(name),
                        _ => true,
                    }
            })
    }

    fn has_established_generation(&self, key: &ActivityKey) -> bool {
        key_has_established_generation(key)
    }

    /// PostgreSQL's poll reads how old a transaction is, but nothing that names it.
    fn open_transaction(&self) -> Option<&str> {
        self.transaction.as_deref()
    }

    fn transaction_began_with_request(&self) -> bool {
        self.began_with_query
    }

    fn counted_waiters(&self) -> Option<CountedWaiters> {
        self.waiters
    }

    fn unseen_owner(&self, owner: &str) -> Option<&DerivedUnseen> {
        self.unseen_owners.get(owner)
    }

    /// The query ID names a statement everywhere, and the row already has it.
    fn history_name(&self) -> Option<culprit_model::NativeIdentity> {
        None
    }

    /// The question about a wait reads only the sessions that are still there.
    fn remembers_ended_work(&self) -> bool {
        false
    }

    fn query_memory(&self) -> Option<&[culprit_protocol::activity::QueryMemory]> {
        None
    }

    fn transaction_log(&self) -> Option<culprit_protocol::activity::TransactionLog> {
        None
    }

    /// The server gives a worker of its own a type, and no client can choose one. TimescaleDB starts a worker with the name
    /// of its job and the job's number in brackets, which PostgreSQL then shows as its type.
    ///
    /// <https://github.com/timescale/timescaledb/blob/main/src/bgw/job.c>, `ts_bgw_job_start`
    fn works_for(&self) -> Option<(DerivedPartKind, PartName)> {
        let worker = self.backend_type.as_deref()?;
        if worker == "autovacuum worker" {
            return Some((DerivedPartKind::Maintenance, PartName::new(worker)));
        }
        let (_, number) = worker.strip_suffix(']')?.rsplit_once(" [")?;
        let is_job = !number.is_empty() && number.bytes().all(|digit| digit.is_ascii_digit());
        is_job.then(|| (DerivedPartKind::Job, PartName::new(worker).identified(NativeIdentity::new(number))))
    }

    /// The server doesn't name the plan of a statement that still runs.
    fn plan_id(&self) -> Option<&str> {
        None
    }

    /// The server measures the statement that the client sent. A text with several of them is measured as a whole and has
    /// the ID of the one that runs, which is rare.
    fn run_keys(&self, request: RunningRequest<'_>) -> Vec<RunKey> {
        RunKey::of_statement(request.query_hash).into_iter().collect()
    }

    fn hide_for_sharing(&mut self) {
        culprit_model::hide_secrets(&mut self.database_name);
        self.unseen_owners.values_mut().for_each(DerivedUnseen::hide_secrets);
    }
}

impl ActivityRow {
    pub fn into_point(self) -> Result<BackendPoint> {
        self.into_point_with_locks()
    }
    pub fn into_point_with_locks<L: culprit_protocol::activity::ActivityLock>(
        self,
    ) -> Result<ActivityPoint<BackendSample, L>> {
        let statement_identity = self.statement_identity();
        let idle = self.key.request.is_none();
        let (elapsed_ms, last_request_age_ms) = if idle { (None, self.elapsed_ms) } else { (self.elapsed_ms, None) };
        let point = ActivityPoint {
            session_context: BackendSample {
                database_oid: self.database_oid,
                database_name: self.database.clone(),
                backend_type: self.backend_type,
                began_with_query: self.began_with_query,
                idle_ms: self.idle_ms,
                ..BackendSample::default()
            },
            blocking_status: ActivityBlockingStatus::Known,
            last_request_age_ms,
            transaction_age_ms: self.transaction_ms,
            open_transactions: Some(u32::from(self.open_transaction)),
            session_counters: ActivityCounters::default(),
            request_counters: (!idle).then(ActivityCounters::default),
            key: self.key,
            idle,
            scope: if self.session_database {
                ActivityScopeBasis::SessionDatabase
            } else {
                ActivityScopeBasis::OtherDatabase
            },
            state: self.state,
            database: self.database,
            command: None,
            elapsed_ms,
            waiting_on_lock: self.waiting_on_lock,
            wait: self.wait.map(|native_type| ActivityWait {
                class: (native_type == OWN_PAUSE).then_some(ActivityWaitClass::OwnPause),
                identified_resources: self
                    .waited_lock
                    .map(|lock| ObservedWaitResource {
                        kind: WaitResourceKind::DataLock,
                        native: NativeIdentity::new(lock),
                    })
                    .into_iter()
                    .collect(),
                native_type: Some(native_type),
                elapsed_ms: self.lock_wait_ms,
                owners: vec![],
                resources: None,
            }),
            query_hash: self.query_id,
            statement_identity,
            code: None,
            client: Some(ActivityClient { application: self.application_name, user: self.username, host: self.host }),
            statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            previous: self.previous,
            statement_maintenance: None,
        };
        point.is_valid().then_some(point).ok_or_else(|| CollectionStop::InvalidPage.error())
    }
}

pub struct BackendBatch<R, L = std::convert::Infallible> {
    pub observed_at: String,
    pub native_rows: u32,
    pub counted: CountedSessions,
    pub unread_lock_waits: Option<culprit_model::coverage::UnreadLockWaits>,
    pub limited: bool,
    /// The rows that can't be true. `records` lacks them.
    pub unfit: Vec<UnfitRows>,
    pub records: Vec<PointOf<R, L>>,
}

/// A row, and the session that it is about if it says enough.
pub type PointOf<R, L> = (R, Option<ActivityPoint<BackendSample, L>>);

/// The sessions that the rows are about. One that can't be true costs itself, and so does one whose number somebody else has by
/// now. A row that names a session and nothing else stays.
pub fn fitting_sessions<R, L: ActivityLock>(
    rows: Vec<(R, Option<ActivityRow>)>,
    unfit: &mut Vec<UnfitRows>,
    point: impl Fn(&R, ActivityRow) -> Result<ActivityPoint<BackendSample, L>>,
) -> Result<Vec<PointOf<R, L>>> {
    let (mut records, mut wrong) = (Vec::with_capacity(rows.len()), None);
    for (row, actor) in rows {
        match actor.map(|actor| point(&row, actor)).transpose() {
            Ok(point) => records.push((row, point)),
            Err(error) => {
                UnfitRows::record(unfit, UnfitRow::Impossible);
                wrong.get_or_insert(error);
            }
        }
    }
    if let Some(error) = wrong.filter(|_| records.is_empty()) {
        return Err(error);
    }
    // Each start has six digits behind the second and is in UTC, so the later one is the larger text.
    let fitting = fitting_rows(records, |(_, point)| point.as_ref(), str::cmp)?;
    fitting.unfit.into_iter().for_each(|rows| rows.add_to(unfit));
    Ok(fitting.rows)
}
pub async fn acquire<R: culprit_protocol::NativeRow, F: std::future::Future<Output = Result<Vec<R>>>>(
    database_oid: &str,
    grammar: &GrammarProfile,
    limit: usize,
    query: impl FnOnce(usize) -> F,
) -> Result<BackendBatch<R>> {
    acquire_with_locks(database_oid, grammar, limit, query).await
}
pub async fn acquire_with_locks<
    R: culprit_protocol::NativeRow,
    L: ActivityLock,
    F: std::future::Future<Output = Result<Vec<R>>>,
>(
    database_oid: &str,
    grammar: &GrammarProfile,
    limit: usize,
    query: impl FnOnce(usize) -> F,
) -> Result<BackendBatch<R, L>> {
    let read = crate::activity::acquire(database_oid, grammar, limit, query).await?;
    let mut unfit = read.unfit;
    let records = fitting_sessions(read.rows, &mut unfit, |_, actor| actor.into_point_with_locks())?;
    Ok(BackendBatch {
        observed_at: read.observed_at,
        native_rows: read.native_rows,
        counted: read.counted,
        unread_lock_waits: read.unread_lock_waits,
        limited: read.limited,
        unfit,
        records,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::NativeActivityIdentity;

    #[test]
    fn a_worker_of_the_server_says_what_it_works_for() {
        let work = |backend_type: Option<&str>| {
            BackendSample { backend_type: backend_type.map(str::to_owned), ..BackendSample::default() }.works_for()
        };
        let vacuum = PartName::new("autovacuum worker");
        assert_eq!(work(Some("autovacuum worker")), Some((DerivedPartKind::Maintenance, vacuum)));
        let job = "Refresh Continuous Aggregate Policy [1001]";
        let named = PartName::new(job).identified(NativeIdentity::new("1001"));
        assert_eq!(work(Some(job)), Some((DerivedPartKind::Job, named)));
        let others = ["client backend", "parallel worker", "autovacuum launcher", "logical replication worker", "x []"];
        assert!(others.iter().all(|other| work(Some(other)).is_none()));
        assert_eq!(work(None), None);
    }

    #[test]
    fn a_session_names_its_transaction_and_says_who_waits_for_it_only_if_the_server_did() {
        let key = ActivityKey {
            session: NativeActivityIdentity { id: "42".into(), generation: "2020-01-01T11:50:00.000000Z".into() },
            request: None,
            transaction: None,
        };
        let poll = BackendSample { backend_type: Some("client backend".into()), ..BackendSample::default() };
        assert_eq!((poll.open_transaction(), poll.counted_waiters(), poll.unseen_owner("t1")), (None, None, None));
        let saved = serde_json::to_value(&poll).unwrap();
        assert_eq!(saved.as_object().unwrap().len(), 3, "a server that says nothing of it needs no room for it");
        assert_eq!(serde_json::from_value::<BackendSample>(saved).unwrap(), poll);

        let counted = |at_least, longest: Option<u64>| {
            Some(CountedWaiters { at_least, longest_ms: longest.map(culprit_model::Counter::new) })
        };
        let elsewhere = DerivedUnseen::OnNode { node: "n2".into() };
        let known = BackendSample {
            transaction: Some("t0".into()),
            waiters: counted(2, Some(1_500)),
            unseen_owners: BTreeMap::from([("t1".into(), elsewhere.clone())]),
            ..poll.clone()
        };
        assert_eq!((known.open_transaction(), known.counted_waiters()), (Some("t0"), counted(2, Some(1_500))));
        assert_eq!((known.unseen_owner("t1"), known.unseen_owner("t0")), (Some(&elsewhere), None));
        let saved = serde_json::to_string(&known).unwrap();
        assert_eq!(serde_json::from_str::<BackendSample>(&saved).unwrap(), known);

        let valid = |change: &dyn Fn(&mut BackendSample)| {
            use culprit_protocol::activity::ActivitySession as _;
            let mut sample = known.clone();
            change(&mut sample);
            sample.is_valid(&key, true)
        };
        let owners = |n: usize| -> BTreeMap<_, _> {
            (0..n).map(|at| (format!("t{at}"), DerivedUnseen::NoSessionShowsIt)).collect()
        };
        assert!(valid(&|_| ()) && valid(&|sample| sample.waiters = counted(0, None)));
        assert!(valid(&|sample| sample.waiters = counted(1, None)));
        assert!(!valid(&|sample| sample.waiters = counted(0, Some(1))), "nobody waits, so nobody waited for long");
        assert!(!valid(&|sample| sample.transaction = Some(String::new())));
        assert!(valid(&|sample| sample.transaction = Some("t".repeat(512))));
        assert!(!valid(&|sample| sample.transaction = Some("t".repeat(513))));
        assert!(valid(&|sample| sample.unseen_owners = owners(64)));
        assert!(!valid(&|sample| sample.unseen_owners = owners(65)));
        let unnamed = DerivedUnseen::OnNode { node: String::new() };
        assert!(!valid(&|sample| sample.unseen_owners = BTreeMap::from([("t1".into(), unnamed.clone())])));
        let withheld = |user: &str| DerivedUnseen::Withheld { user: Some(user.into()), application: None };
        assert!(valid(&|sample| sample.unseen_owners = BTreeMap::from([("900".into(), withheld("payroll"))])));
        assert!(!valid(&|sample| sample.unseen_owners = BTreeMap::from([("900".into(), withheld(""))])));
        let unnamed = BTreeMap::from([(String::new(), DerivedUnseen::NotListed)]);
        assert!(!valid(&|sample| sample.unseen_owners.clone_from(&unnamed)));
    }

    #[test]
    fn a_session_that_runs_nothing_says_for_how_long() {
        let row = |state: &str| ActivityRow {
            key: ActivityKey {
                session: NativeActivityIdentity { id: "42".into(), generation: "2020-01-01T11:50:00.000000Z".into() },
                request: None,
                transaction: Some("2020-01-01T11:55:00.000000Z".into()),
            },
            session_database: true,
            database_oid: Some("7".into()),
            database: Some("shop".into()),
            backend_type: Some("client backend".into()),
            username: None,
            application_name: None,
            host: None,
            state: state.into(),
            wait: None,
            waiting_on_lock: None,
            lock_wait_ms: None,
            query_id: None,
            elapsed_ms: Some(Counter::new(250_000)),
            transaction_ms: Some(Counter::new(300_000)),
            idle_ms: Some(Counter::new(240_000)),
            open_transaction: true,
            began_with_query: false,
            waited_lock: None,
            previous: None,
        };
        let point = row("idle in transaction").into_point().unwrap();
        let bound = bind_backend(point, |backend| backend, |never| match never {});
        let context = bound.session_context.expect("a session of the family");
        assert_eq!(context.last_request_end_age_ms, Some(Counter::new(240_000)));
        assert_eq!(context.native.expect("its own part").idle_ms, None, "it is kept in one place");
    }

    #[test]
    fn backend_sample_generation_authority_requires_established_utc_generation() {
        use culprit_protocol::activity::ActivitySession as _;
        let sample = BackendSample {
            database_oid: Some("42".into()),
            database_name: Some("shop".into()),
            backend_type: Some("client backend".into()),
            ..Default::default()
        };
        let key = |generation: &str| ActivityKey {
            session: NativeActivityIdentity { id: "42".into(), generation: generation.into() },
            request: None,
            transaction: None,
        };
        assert!(sample.has_session_generation_authority(&key("2020-01-01T11:50:00.000000Z")));
        assert!(sample.has_session_generation_authority(&key("2020-01-01T11:50:00.000001Z")));
        for invalid in [
            "",
            "2020-01-01T11:50:00Z",
            "2020-01-01T11:50:00.0Z",
            "2020-01-01T11:50:00.00000Z",
            "2020-01-01T11:50:00.0000000Z",
            "2020-01-01T11:50:00.000000000Z",
            "2020-01-01T11:50:60.000000Z",
            "2020-01-01T11:50:60Z",
            "2020-01-01T11:50:00",
            "2020-01-01T11:50:00+02:00",
            "2020-01-01T11:50:00-05:00",
            "2020-01-01T11:50:00+00:00",
            "2020-01-01T11:50:00-00:00",
            "2020-01-01 11:50:00Z",
            "2020-01-01t11:50:00z",
            "not-a-generation",
        ] {
            assert!(!sample.has_session_generation_authority(&key(invalid)), "{invalid:?}");
        }
        let valid_session =
            NativeActivityIdentity { id: "42".into(), generation: "2020-01-01T11:50:00.000001Z".into() };
        for corrupt in [
            ActivityKey {
                session: valid_session.clone(),
                request: Some(NativeActivityIdentity { id: String::new(), generation: "x".into() }),
                transaction: None,
            },
            ActivityKey { session: valid_session.clone(), request: None, transaction: Some(String::new()) },
            ActivityKey {
                session: valid_session,
                request: Some(NativeActivityIdentity { id: "statement".into(), generation: "g".into() }),
                transaction: Some("tx".into()),
            },
        ] {
            assert!(!corrupt.is_valid());
            assert!(!sample.has_session_generation_authority(&corrupt), "{corrupt:?}");
        }
    }
}
