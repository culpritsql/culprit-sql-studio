//! Every row runs against servers that answer by the text of a statement, so a row and its reader must agree on that text.
use super::*;
use crate::family::rights;
use crate::{
    backend_activity, family,
    fixtures::{
        cache_rows, job_rows,
        scripted::{AT, BACKEND, REQUEST, member, row},
    },
    instance::{MetadataCatalogs, decode_instance, instance_sql, metadata_sql},
    memory, prepared_transactions,
    reads::{
        fixture_owner,
        focused::ReadEndpoint,
        native::{
            activity::{blocking::capture as locks, decode_row},
            jobs,
            local_context::Context,
            readable_secondary_recovery::acquire as recovery,
            sequences, subscription_writers, transaction_metadata as transaction,
        },
        paged::PageRequest,
        progress::reader::{self as progress, Mode},
    },
    relation_locks,
    retention::{self, RetentionCoverage},
    statements::shipped_catalog,
};
use culprit_model::{ActivityKey, NativeIdentity, UtcInstant, coverage::UnplacedAnswer, error::SourceRefusal};
use culprit_protocol::{
    CollectionStop, CollectionSubject, CollectionTarget, LocalResourceReadScope, NativeReadContext, QueryAllowance,
    list_parts::Took,
    query_definitions::seen::{SeenStatement, SeenStatements},
    request_work::RequestOrigin,
    text_query::{ArrayParameter, MeteredQuery, QueryRead, ReadBinding, Row, SESSION_SETUP_QUERIES, TimedQuery},
};
use std::collections::BTreeSet;

mod blocking;
mod measured_cost;

const HOST: &str = "fixture.invalid";
const PORT: u16 = 9;
const VERSIONS: [u32; 9] = [120_000, 130_000, 140_000, 150_000, 160_000, 170_000, 180_000, 190_000, 200_000];

/// A server's role and two permissions or extension states, which no statement reads at once.
#[derive(Clone, Copy)]
struct Host {
    version: u32,
    standby: bool,
    first: bool,
    second: bool,
    profiled: bool,
    lock_at: &'static str,
    lock_complete: bool,
}

impl Host {
    fn cases(version: u32) -> impl Iterator<Item = Self> {
        (0..16).map(move |case| Self {
            version,
            standby: case & 1 != 0,
            first: case & 2 != 0,
            second: case & 4 != 0,
            profiled: case & 8 != 0,
            lock_at: AT,
            lock_complete: true,
        })
    }

    fn metadata(&self) -> Row {
        let flag = |set| Some(if set { "t" } else { "f" });
        let counters = shipped_catalog(self.version);
        let columns = serde_json::to_string(&counters.columns).unwrap();
        row(&[
            ("build", Some(&format!("PostgreSQL {}.0", self.version / 10_000))),
            ("database_oid", Some("16384")),
            ("database", Some("shop")),
            ("version", Some(&self.version.to_string())),
            ("block_bytes", Some("8192")),
            ("standby", flag(self.standby)),
            ("started_at", Some("2026-11-14T00:00:00Z")),
            ("observed_at", Some(AT)),
            ("full_visibility", flag(true)),
            ("counter_member_access", flag(self.first)),
            ("replay_pause_requested_access", flag(self.first)),
            ("replay_pause_state_access", flag(self.second)),
            ("pgss_schema", Some("public")),
            ("pgss_columns", Some(&columns)),
            ("pgss_info", flag(self.first && counters.info)),
            ("pgss_version", counters.extension_version.as_deref()),
            ("pgss_max_entries", Some("5001")),
        ])
    }

    /// The first state has more tables than one statement of a list takes. When a list ends, there is a new one.
    fn tables(&self, again: bool) -> Vec<Row> {
        let there_are = if self.first { 600 } else { 2 } + u32::from(again);
        let table = |oid: u32| {
            row(&[("table_oid", Some(&oid.to_string())), ("schema_name", Some("public")), ("table_name", Some("t"))])
        };
        (1..=there_are).map(table).collect()
    }

    /// The second state has one statement more than a read lists.
    fn survey(&self) -> Row {
        let statements = (culprit_check_kit::statement_changes::MAX_LISTED + u32::from(self.second)).to_string();
        let work = ["w0", "w1", "w2", "w3", "w4", "calls"].map(|name| (name, Some("1")));
        row(&[&work[..], &[("statements", Some(statements.as_str())), ("observed_at", Some(AT))]].concat())
    }

    /// The first state gives the aggregates their newest column. The second hides the older views and the catalog.
    fn job_views(&self) -> Vec<Row> {
        let hidden = |row: Row| {
            let row = job_rows::replace(&row, "columns", None);
            job_rows::replace(&job_rows::replace(&row, "view_oid", None), "can_select", None)
        };
        let mut views = job_rows::catalog();
        views[4] = aggregates(&views[4], self.first, !self.second);
        if self.second {
            views[1] = hidden(views[1].clone());
            views[2] = hidden(views[2].clone());
        }
        views
    }
}

fn aggregates(view: &Row, granular: bool, materialization: bool) -> Row {
    let name = |name| serde_json::json!({"name": name, "oid": 19});
    let flag = |name| serde_json::json!({"name": name, "oid": 16});
    let mut columns: Vec<_> = [
        "hypertable_schema",
        "hypertable_name",
        "view_schema",
        "view_name",
        "view_owner",
        "materialization_hypertable_schema",
        "materialization_hypertable_name",
    ]
    .map(name)
    .into();
    columns.extend(["materialized_only", "compression_enabled"].map(flag));
    columns.extend(granular.then(|| flag("granular_refresh_enabled")));
    [
        ("columns", Some(serde_json::to_string(&columns).unwrap())),
        ("view_oid", Some("18004".into())),
        ("can_select", Some("t".into())),
        ("materialization_catalog", materialization.then(|| "_timescaledb_catalog".into())),
    ]
    .iter()
    .fold(view.clone(), |row, (field, value)| job_rows::replace(&row, field, value.as_deref()))
}

struct Session {
    host: Host,
    sent: Vec<String>,
    allowance: QueryAllowance,
}

/// What the collector lets a read send that it starts by itself, after the driver has set up the session.
fn allowance(read: &Registration) -> QueryAllowance {
    let budget = CollectionBudget::default().intersection(&read.limit);
    QueryAllowance::of(budget.max_queries - SESSION_SETUP_QUERIES)
}

#[async_trait::async_trait]
impl QueryRead for Session {
    fn connection_generation(&self) -> Option<u64> {
        Some(1)
    }
    async fn query(&mut self, sql: &str, _: usize) -> Result<Vec<Row>> {
        self.send(sql)?;
        Ok(self.answer(sql))
    }
    async fn query_array_rows(&mut self, sql: &str, _: ArrayParameter, limit: usize) -> Result<Vec<Row>> {
        self.query(sql, limit).await
    }
}
impl MeteredQuery for Session {
    fn queries(&self) -> u32 {
        SESSION_SETUP_QUERIES + self.sent.len() as u32
    }
}

impl TimedQuery for Session {
    fn shorten_statements(&mut self, _: std::time::Duration) {}
}

/// A store that has forgotten every statement.
struct Forgetful;
#[async_trait::async_trait]
impl SeenStatements for Forgetful {
    async fn known(&self, _: &CollectionTarget, ids: &[String]) -> Result<Vec<Option<SeenStatement>>> {
        Ok(vec![None; ids.len()])
    }
    async fn keep(&self, _: &CollectionTarget, _: Vec<SeenStatement>) -> Result<()> {
        Ok(())
    }
}

impl Session {
    fn send(&mut self, sql: &str) -> Result<()> {
        self.allowance.charge(1)?;
        self.sent.push(sql.into());
        Ok(())
    }

    /// In the first state another session has a lock on what the first statement of this kind wants to lock.
    fn refusal(&self, sql: &str) -> Option<culprit_model::Error> {
        use culprit_model::{
            Error, ErrorCode,
            error::{DatabaseCode, DatabaseFailure},
        };
        let is_first = self.sent.iter().filter(|before| *before == sql).count() == 1;
        let is_locked = self.host.first && is_first && sql.contains("lock_timeout");
        is_locked.then(|| Error::database(ErrorCode::Timeout, DatabaseFailure::Other, DatabaseCode::sql_state("55P03")))
    }

    fn answer(&self, sql: &str) -> Vec<Row> {
        let version = self.host.version;
        let is = |known: String| shape(&known) == shape(sql);
        let catalogs = [MetadataCatalogs::Activity, MetadataCatalogs::Statements, MetadataCatalogs::Operational];
        let coverage = |standby| serde_json::to_string(&retention::read::coverage(standby)).unwrap();
        let [sequences, values, holders] = sequences::statements(version, 1);
        match sql {
            _ if is(sequences) => vec![row(&[
                ("sequence_oid", Some("17301")),
                ("database_oid", Some("16384")),
                ("name", Some("public.orders_id_seq")),
                ("step", Some("1")),
                ("min_value", Some("1")),
                ("max_value", Some("2147483647")),
                ("cycle", Some("f")),
                ("all_rows", Some("1")),
                ("free_places", (version < 180_000).then_some("6400")),
                ("shows_locks", Some("true")),
            ])],
            _ if is(values) => vec![row(&[
                ("sequence_oid", Some("17301")),
                ("current_value", Some("7")),
                ("free_places", (version < 180_000).then_some("6400")),
            ])],
            // By now it isn't locked any more.
            _ if is(holders) => vec![],
            _ if sql.starts_with("SELECT k.oid::text AS table_oid") => {
                self.host.tables(self.sent.iter().filter(|before| *before == sql).count() > 1)
            }
            _ if catalogs.into_iter().any(|catalogs| sql == metadata_sql(catalogs)) => vec![self.host.metadata()],
            _ if sql == instance_sql(version).unwrap() => vec![member("127.0.0.1")],
            _ if sql == memory::access_sql() => {
                vec![row(&[("can_read", Some(if self.host.second { "t" } else { "f" }))])]
            }
            _ if sql == family::catalog::withheld_sql() => {
                vec![row(&["tables", "filtered", "sequences"].map(|kind| (kind, Some("f"))))]
            }
            _ if sql == backend_activity::blocking_edges_sql() => {
                vec![row(&[("pid", Some("42")), ("owners", Some("[0,43]"))])]
            }
            _ if is(backend_activity::blocking_owner_context_sql(version, &[43].into())) => {
                vec![session("43", version)]
            }
            _ if is(backend_activity::poll_blockers_sql(version, activity::MAX_BLOCKERS)) => {
                let prepared =
                    [("observed_at", AT), ("owner_pid", "0"), ("blockers", "2"), ("blocking_waiters", "[42]")];
                vec![session("43", version), row(&prepared.map(|(name, value)| (name, Some(value))))]
            }
            _ if sql == prepared_transactions::holders_sql() => vec![prepared_lock()],
            _ if sql.starts_with("WITH k AS ") => vec![self.host.survey()],
            _ if sql.contains("cleanup_holders") => vec![row(&[
                ("native_source", Some(RetentionCoverage::SOURCE)),
                ("native_values", Some(&coverage(self.host.standby))),
            ])],
            _ if sql.contains("timescaledb_information") && sql.contains("view_oid") => self.host.job_views(),
            _ if sql == crate::subscription_writers::query() => {
                vec![crate::subscription_writers::tests::asked(Some("orders"))]
            }
            _ if sql.contains("pg_recovery_process") => recovery_rows(version),
            _ if is(relation_locks::focused_locks_sql()) => {
                vec![snapshot_lock(self.host.lock_at, self.host.lock_complete)]
            }
            _ if sql.contains("pg_stat_progress") || sql.contains("query_bytes") || sql.contains("snapshot_rows") => {
                vec![]
            }
            _ if self.host.second && is(backend_activity::poll_sql(version, 1)) => vec![calm_session(version)],
            _ if sql.contains("pg_stat_activity") || sql.contains("pg_stat_get_activity") => {
                vec![session("42", version)]
            }
            _ => vec![],
        }
    }
}

/// Session 42 waits for a snapshot that session 43 holds, and overflowed its subtransaction cache. A prepared transaction
/// is in its way, too.
fn session(pid: &str, version: u32) -> Row {
    let waits = pid == "42";
    row(&[
        ("observed_at", Some(AT)),
        ("pid", Some(pid)),
        ("backend_type", Some("client backend")),
        ("backend_start", Some(BACKEND)),
        ("query_start", Some(REQUEST)),
        ("transaction_start", Some(REQUEST)),
        ("database_oid", Some("16384")),
        ("database", Some("shop")),
        ("state", Some("active")),
        ("elapsed_ms", Some("60000")),
        ("transaction_ms", Some("60000")),
        ("wait_event_type", waits.then_some("Lock")),
        ("wait_event", waits.then_some("virtualxid")),
        ("lock_wait_ms", waits.then_some("60000")),
        ("owner_pid", Some(pid)),
        ("blockers", Some("2")),
        ("blocking_waiters", Some("[42]")),
        ("native_backend_id", Some("7")),
        ("native_cached_subxids", Some("64")),
        ("native_overflowed", Some("true")),
        ("native_slrus", Some(&if version >= 160_000 { cache_rows::slrus(version) } else { "[]".into() })),
    ])
}

/// The lock of the prepared transaction that session 42 waits for.
fn prepared_lock() -> Row {
    row(&[
        ("pid", Some("42")),
        ("wanted", Some("ShareLock")),
        ("waited", None),
        ("granted", Some("ExclusiveLock")),
        ("number", Some("-1/733")),
        ("xid", Some("733")),
        ("gid", Some("order-17")),
    ])
}

/// Session 42 waits for nobody. A server that names statements says which one it runs.
fn calm_session(version: u32) -> Row {
    const COLUMNS: [&str; 11] = [
        "observed_at",
        "pid",
        "backend_type",
        "backend_start",
        "query_start",
        "transaction_start",
        "database_oid",
        "database",
        "state",
        "elapsed_ms",
        "transaction_ms",
    ];
    let session = session("42", version);
    let named = ("query_id".to_owned(), (version >= 140_000).then(|| "7".to_owned()));
    Row::from_fields(COLUMNS.map(|name| (name.to_owned(), session.text(name))).into_iter().chain([named]))
}

/// What session 42 waits for, and that session 43 holds it. The read asks this from 14 on.
fn snapshot_lock(at: &str, complete: bool) -> Row {
    let owners = serde_json::json!([{
        "pid":"43","actor_matches":true,"single_backend":true,"granted":[],"waiting":[],"active":true,
        "wait_event_type":null,"wait_event":null
    }]);
    row(&[
        ("pid", Some("42")),
        ("observed_at", Some(at)),
        ("waiter_matches", Some("true")),
        ("single_backend", Some("true")),
        ("actor_rows", Some("2")),
        ("snapshot_rows", Some("2")),
        ("blockers_complete", Some(if complete { "true" } else { "false" })),
        ("locktype", Some("virtualxid")),
        ("mode", Some("ShareLock")),
        ("elapsed_ms", Some("60000")),
        ("owners", Some(&owners.to_string())),
    ])
}

fn recovery_rows(version: u32) -> Vec<Row> {
    let raw = |source, id, values: serde_json::Value| {
        row(&[("native_source", Some(source)), ("native_id", Some(id)), ("native_values", Some(&values.to_string()))])
    };
    vec![
        raw(
            "pg_stat_database_conflicts",
            "16384",
            serde_json::json!({
                "datid":"16384","datname":"shop","confl_lock":1,"stats_reset":"2026-11-14T01:00:00Z","observed_at":AT,
                "postmaster_started_at":"2026-11-14T00:00:00Z","stats_fetch_consistency":"cache"
            }),
        ),
        raw(
            "pg_recovery",
            "local",
            serde_json::json!({
                "kind":"standby","name":"this server","server_version_num":version.to_string(),"read_database_oid":"16384",
                "read_standby":true,"observed_at":AT,"full_visibility":true,"receive_lsn":"0/2000",
                "replay_lsn":"0/1000","behind":"4096","receiver":"streaming","streaming_configured":true,"delay_s":"0"
            }),
        ),
    ]
}

struct Admitted;
impl ReadBinding for Admitted {
    fn ensure_active(&self) -> Result<()> {
        Ok(())
    }
    fn check_connection(&self, _: Option<u64>) -> Result<()> {
        Ok(())
    }
    fn bind_server(&self, _: &NativeReadContext, _: Option<&UnplacedAnswer>, _: Option<u64>) -> Result<()> {
        Ok(())
    }
    fn verify_server(&self, _: &NativeReadContext, _: Option<&UnplacedAnswer>, _: Option<u64>) -> Result<()> {
        Ok(())
    }
}

/// The request that an earlier activity read saw on this server.
struct Seen {
    context: NativeReadContext,
    actor: ActivityKey,
    statement: NativeIdentity,
}
impl Seen {
    async fn on(host: Host) -> Result<Self> {
        let mut session = Session { host, sent: vec![], allowance: QueryAllowance::of(u32::MAX) };
        let metadata = native::metadata::activity(&mut session, HOST, PORT).await?;
        let owner = Context::observe(&mut session, &metadata).await?.unwrap();
        let point = decode_row(super::tests::session("42", host.version), "16384")?.facts.unwrap();
        let statement = point.statement_identity.unwrap();
        Ok(Self { context: owner.read_context()?, actor: point.key, statement })
    }
    fn origin(&self) -> RequestOrigin<'_> {
        RequestOrigin {
            target: &self.context.target,
            partition: &self.context.partition,
            database_writable: self.context.database_writable,
            observed_at: AT,
            actor: &self.actor,
            statement_identity: Some(&self.statement),
            code: None,
        }
    }
}

async fn run(read: &Registration, session: &mut Session, host: Host) -> Result<()> {
    let budget = CollectionBudget::default().intersection(&read.limit);
    let grammar = fixture_owner().grammar();
    let profile: Option<&dyn ReadBinding> = host.profiled.then_some(&Admitted);
    let seen = Seen::on(host).await?;
    match read.route {
        Route::Activity => {
            let poll = activity::capture(session, HOST, PORT, &budget, profile, None).await?;
            let coverage = poll.with_last_question(session, Some(&Forgetful)).await.snapshot.coverage;
            assert_eq!((coverage.unread_blockers, coverage.unread_texts), (vec![], None));
            let started = UtcInstant::parse("2026-11-14T00:00:00Z").unwrap();
            assert_eq!(coverage.server_started_at, Some(started), "a restart since the last poll ends every wait");
            Ok(())
        }
        Route::MaintenanceProgress | Route::CurrentRequestWork => {
            let mode =
                if matches!(read.route, Route::MaintenanceProgress) { Mode::Retained } else { Mode::CurrentWork };
            progress::capture(session, (HOST, PORT), 42, Some(seen.origin()), &budget, mode, grammar).await.map(drop)
        }
        Route::Jobs => {
            jobs::capture_with_objectives(session, HOST, PORT, &budget, &Default::default(), None, None).await.map(drop)
        }
        Route::Blocking => {
            let selection = locks::BlockingSelection {
                origin: seen.origin(),
                original_database_oid: Some("16384"),
                budget: &budget,
                grammar,
            };
            Box::pin(locks::capture(session, HOST, PORT, selection, profile, Ok(None))).await.map(drop)
        }
        Route::ReadableSecondaryRecovery => {
            let execution = LocalResourceReadScope::from_context(&seen.context)?;
            let selection =
                recovery::RecoverySelection { execution: &execution, original: seen.origin(), budget: &budget };
            Box::pin(recovery::capture(session, HOST, PORT, selection, profile, Ok(None))).await.map(drop)
        }
        Route::TransactionMetadata => {
            let selection = transaction::TransactionSelection {
                execution: &LocalResourceReadScope::from_context(&seen.context)?,
                key: &seen.actor,
                statement: &seen.statement,
                continuation: None,
            };
            let endpoint = ReadEndpoint { host: HOST.into(), port: PORT, grammar, budget, approved: Ok(None) };
            Box::pin(transaction::capture(session, selection, &endpoint)).await.map(drop)
        }
        Route::SubscriptionWriters => {
            let selection = subscription_writers::SubscriptionSelection {
                execution: &LocalResourceReadScope::from_context(&seen.context)?,
                subscription: &crate::subscription_writers::tests::orders(),
            };
            let endpoint = ReadEndpoint { host: HOST.into(), port: PORT, grammar, budget, approved: Ok(None) };
            Box::pin(subscription_writers::capture(session, selection, &endpoint)).await.map(drop)
        }
        Route::Snapshot(recipe) => {
            let subject = match read.subject {
                Database | RecipeSubject::DatabaseWhenAsked => CollectionSubject::Database,
                Shared(_) => CollectionSubject::Shared { resource: decode_instance(&member("127.0.0.1"))?.identity },
            };
            let owner = fixture_owner();
            let request = PageRequest {
                owner,
                subject,
                approved: None,
                budget,
                recipe,
                host: HOST.into(),
                port: PORT,
                earlier: None,
            };
            let metadata = request.metadata(session).await?;
            let (_, statement, mut observation) = request.describe(session, metadata, profile).await?;
            let is_list = matches!(recipe, Tables | Indexes | Sequences);
            let mut statement = Some(statement);
            while let Some(sent) = statement {
                session.send(&sent.sql)?;
                let time = std::time::Duration::from_millis(1);
                let took = Took { statement: time, read: time };
                if let Some(refusal) = session.refusal(&sent.sql) {
                    statement = observation.after_refusal(&refusal, took).ok_or(refusal)?;
                    continue;
                }
                if is_list {
                    observation.decode(&session.answer(&sent.sql), true)?;
                }
                statement = observation.next_statement(took);
            }
            let after = observation.metadata(session).await?;
            observation.recheck(session, after).await.map(drop)
        }
    }
}

/// A smaller budget and another object change only the numbers in a statement.
fn shape(sql: &str) -> String {
    let mut shape = String::with_capacity(sql.len());
    for letter in sql.chars() {
        if !letter.is_ascii_digit() {
            shape.push(letter);
        } else if !shape.ends_with('#') {
            shape.push('#');
        }
    }
    shape
}

#[tokio::test]
async fn every_read_sends_exactly_the_statements_of_its_row() {
    for read in REGISTRATIONS {
        let mut finished = false;
        for version in VERSIONS {
            let row = read.statements(version);
            let refused = row.is_err();
            let declared: BTreeSet<_> = row.unwrap_or_default().iter().map(|sql| shape(sql)).collect();
            let mut sent = BTreeSet::new();
            let mut finished_here = false;
            for host in Host::cases(version) {
                let mut session = Session { host, sent: vec![], allowance: allowance(read) };
                let outcome = run(read, &mut session, host).await;
                assert!(!session.allowance.refused(), "{} needs more queries than it may send to {version}", read.id);
                assert!(!refused || outcome.is_err(), "{} has no statements for {version}", read.id);
                finished_here |= outcome.is_ok();
                sent.extend(session.sent.iter().map(|sql| shape(sql)));
            }
            if refused {
                continue;
            }
            let undeclared: Vec<_> = sent.difference(&declared).collect();
            assert!(undeclared.is_empty(), "{} sends {version} what its row leaves out: {undeclared:#?}", read.id);
            if finished_here {
                let unsent: Vec<_> = declared.difference(&sent).collect();
                assert!(unsent.is_empty(), "{} never sends {version} a statement of its row: {unsent:#?}", read.id);
            }
            let approved = read.approved.covers(&[version / 10_000]);
            assert!(finished_here || !approved, "{} is approved for {version} and doesn't finish there", read.id);
            finished |= finished_here;
        }
        assert!(finished, "{} finishes on no server, so its row is not proven", read.id);
    }
}

/// The server that answers has to be the one of the question and the one on which the request was seen.
#[tokio::test]
async fn a_question_about_a_standby_ends_on_another_server_before_it_looks_for_the_request() {
    let host = Host::cases(180_000).find(|host| host.standby && host.first && host.second && !host.profiled).unwrap();
    let here = Seen::on(host).await.unwrap();
    let mut elsewhere = Seen::on(host).await.unwrap();
    elsewhere.context.database_writable = Some(true);
    for (asked, seen, answers) in [(&here, &here, true), (&here, &elsewhere, false), (&elsewhere, &here, false)] {
        let mut session = Session { host, sent: vec![], allowance: QueryAllowance::of(u32::MAX) };
        let execution = LocalResourceReadScope::from_context(&asked.context).unwrap();
        let budget = CollectionBudget::default();
        let selection = recovery::RecoverySelection { execution: &execution, original: seen.origin(), budget: &budget };
        let read = Box::pin(recovery::capture(&mut session, HOST, PORT, selection, None, Ok(None))).await;
        let refused = read.err().map(|error| error.code);
        assert_eq!(refused, (!answers).then(|| CollectionStop::SourceChanged.error().code));
        assert_eq!(session.sent.len() > 2, answers, "{:?}", session.sent);
    }
}

#[test]
fn each_capture_keeps_its_queries_and_its_deadline() {
    for read in REGISTRATIONS {
        assert_eq!(read.route.declared().id, read.id);
        assert_eq!(read.guarded_templates().is_ok(), read.is_guarded(), "{}", read.id);
        read.limit.validate().unwrap();
        let queries = match read.route {
            Route::Snapshot(Settings | Definitions) => 6,
            Route::Snapshot(Tables | Indexes) => {
                assert_eq!((read.limit.max_queries, read.limit.total_timeout_ms), (115, 15_000), "{}", read.id);
                assert_eq!((read.limit.statement_timeout_ms, read.limit.max_snapshot_rows), (1_000, 100_000));
                continue;
            }
            Route::Snapshot(Sequences) => {
                assert_eq!((read.limit.max_queries, read.limit.total_timeout_ms), (115, 15_000));
                assert_eq!((read.limit.statement_timeout_ms, read.limit.max_snapshot_rows), (5_000, 100_000));
                continue;
            }
            Route::Snapshot(Statements) => 7,
            Route::Activity | Route::CurrentRequestWork => 8,
            Route::ReadableSecondaryRecovery => 9,
            Route::MaintenanceProgress | Route::Jobs => 11,
            Route::TransactionMetadata => 12,
            Route::SubscriptionWriters => 8,
            Route::Blocking => 27,
            Route::Snapshot(Cleanup) => {
                // One row says what the read covers.
                assert_eq!(read.limit.max_snapshot_rows as usize, crate::retention::MAX_RETENTION_HOLDERS + 1);
                8
            }
            Route::Snapshot(Operational | InstanceOperational | Replication) => 8,
            Route::Snapshot(_) => {
                assert_eq!(read.limit, CollectionBudget::upper_limits());
                continue;
            }
        };
        assert_eq!(read.limit.max_queries, queries, "{}", read.id);
        assert_eq!((read.limit.statement_timeout_ms, read.limit.total_timeout_ms), (1_000, 5_000));
        let tighter =
            CollectionBudget { statement_timeout_ms: 37, total_timeout_ms: 43, max_queries: 1, ..read.limit.clone() };
        assert_eq!(read.route.bounded(&tighter), tighter);
    }
}

#[test]
fn a_read_refuses_only_a_release_that_it_cannot_go_to_and_names_it() {
    assert!(check_release(None, 150_004).is_ok());
    for version in [130_000, 180_006, 190_000, 200_001] {
        assert!(check_release(Some(Releases::Every), version).is_ok(), "{version}");
    }
    for version in [160_000, 190_000, 200_001] {
        assert!(check_release(Some(SINCE_16), version).is_ok(), "{version}");
    }
    let since_15 = &["PostgreSQL 15", "PostgreSQL 16", "PostgreSQL 17", "PostgreSQL 18", "PostgreSQL 19"][..];
    const ONLY_18: Releases = Releases::Only(&[release("18", &[18])]);
    for (approved, version, found, named) in [
        (SINCE_15, 149_999, "PostgreSQL 14", since_15),
        (SINCE_16, 159_999, "PostgreSQL 15", &since_15[1..]),
        (ONLY_18, 170_006, "PostgreSQL 17", &["PostgreSQL 18"]),
        (ONLY_18, 190_000, "PostgreSQL 19", &["PostgreSQL 18"]),
    ] {
        let refused = check_release(Some(approved), version).unwrap_err();
        assert_eq!(refused.diagnostic().unwrap().refusal, Some(SourceRefusal::unapproved_release(found, named)));
    }
}

#[test]
fn a_row_names_the_right_that_opens_what_its_statements_read() {
    let mut wrong = vec![];
    for read in REGISTRATIONS {
        let own: BTreeSet<_> = read.rights.iter().map(|right| right.right).collect();
        let sent: Vec<_> = VERSIONS.iter().filter_map(|version| read.statements(*version).ok()).flatten().collect();
        let timescale = sent.iter().any(|sql| sql.contains("timescaledb_information."));
        let of_views = sent.iter().flat_map(|sql| rights::of_statement(sql).unwrap());
        let needed: BTreeSet<_> =
            of_views.chain(timescale.then_some(jobs::RIGHTS)).flatten().map(|right| right.right).collect();
        if own != needed {
            wrong.push((read.id, own, needed));
        }
    }
    assert!(wrong.is_empty(), "read, rights of its row, rights of its statements: {wrong:#?}");
}

#[test]
fn a_read_without_a_policy_is_approved_for_no_release() {
    assert_eq!(approved("postgres.transaction-metadata"), SINCE_16);
    for read in ["postgres.columns", "postgres.unknown"] {
        assert!(approved(read).is_empty(), "{read}");
    }
}

/// Nobody has seen the next release yet. Its server gets the statements of the newest one that is known.
#[test]
fn a_later_release_gets_the_statements_of_the_newest_known_one() {
    let newest = version_of(RELEASES.last().unwrap());
    let sent = |read: &Registration, version: u32| {
        let statements = read.statements(version).unwrap();
        // Some rows say which server they come from.
        statements.iter().map(|sql| sql.replace(&version.to_string(), "its version")).collect::<Vec<_>>()
    };
    for read in REGISTRATIONS {
        assert_eq!(sent(read, newest + 10_000), sent(read, newest), "{}", read.id);
    }
}

/// `docs/collector.md` names the releases of each read, in the same words as the refusal of another one.
#[test]
fn the_docs_name_the_releases_that_each_read_is_approved_for() {
    let reads: Vec<_> = REGISTRATIONS.iter().filter(|read| read.is_guarded()).collect();
    let line = |cells: Vec<String>| format!("| {} |\n", cells.join(" | "));
    let mut table = line(
        std::iter::once("Read".to_owned())
            .chain(RELEASES.iter().map(|release| format!("PostgreSQL {}", release.name)))
            .collect(),
    );
    table.push_str(&format!("|---|{}\n", "---|".repeat(RELEASES.len())));
    for read in reads {
        let covers = |release: &Release| if read.approved.covers(release.numbers) { "yes" } else { "no" };
        let approved = RELEASES.iter().map(|release| covers(release).to_owned());
        table.push_str(&line(std::iter::once(format!("`{}`", read.id)).chain(approved).collect()));
    }
    let docs = include_str!("../../../../../../../docs/collector.md");
    assert!(docs.contains(&table), "docs/collector.md needs this table:\n{table}");
}
