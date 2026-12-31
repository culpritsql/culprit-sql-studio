//! Every kind of trouble is caused once while the collector runs, and a person reads who is responsible, or that nobody
//! knows it.
//!
//! What every engine can have is caused here at SQL Server. A new kind doesn't compile until [`caused`] has it. On the
//! other products, and for the kinds that only one engine has, a scripted server answers as if it had the trouble, or a list
//! says why there is no proof: [`WITHOUT_A_PROOF`] and, for each product, [`shared_without_a_proof`].
//!
//! Each proof has the schedule of a user who configures nothing. A kind whose read nobody asks then isn't proven.
use super::*;
use crate::registry;
use crate::source_host::tests::startup::{
    investigation_case::{GENERAL, after_the_counters_of_requests, columns, general},
    live_plan, parallel_tasks,
    scripted_server::{Answers, COMPILE_QUEUE, Reply, RunsOn, SLOW_MS, Script, text, with},
};
use culprit_clickhouse_provider::troubles as clickhouse;
use culprit_core::telemetry::RecipeAdmission;
use culprit_mssql::{
    activity::reads::held::memory,
    native_failures::reads::{
        database_target_sql,
        fixture::{database_ring, database_session, error_xml},
    },
    row::{NativeRow, Val},
    sql_parameter::SqlParameter,
};
use culprit_mssql_provider::native_test_support::scripted::compilation;
use culprit_mysql_provider::troubles as mysql;
use culprit_portable_roster::engine_ids::{CLICKHOUSE, MSSQL, MYSQL, POSTGRES, YUGABYTE};
use culprit_postgres_provider::native_test_support::troubles as postgres;
use culprit_protocol::{
    RecipePurpose,
    recipes::{SharedTrigger, Trigger},
};
use culprit_read::scripted_trouble::Trouble;
use culprit_yugabyte_provider::troubles as yugabyte;
use std::io::Write as _;
use without_a_proof::WITHOUT_A_PROOF;

mod at_the_wire;
mod loopback;
#[cfg(all(feature = "mysql-native-tests", feature = "postgres-native-tests", feature = "yugabyte-native-tests"))]
mod on_each_product;
mod run_unknown;
mod seen_by_a_poll;
#[cfg(all(feature = "mysql-native-tests", feature = "postgres-native-tests", feature = "yugabyte-native-tests"))]
mod shared_without_a_proof;
mod shown_by_a_report;
mod without_a_proof;

/// The engines whose servers speak their own protocol here, and the troubles that these servers have.
const AT_THE_WIRE: &[(EngineId, Troubles)] = &[
    (POSTGRES, postgres::troubles),
    (MYSQL, mysql::troubles),
    (YUGABYTE, yugabyte::troubles),
    (CLICKHOUSE, clickhouse::troubles),
];
type Troubles = fn() -> Vec<Trouble>;

/// The session with the trouble.
const OURS: i64 = 71;
const NEEDS_A_ROLE: &str = "The login doesn't have the right ##MS_ServerStateReader##, which this read needs.";
const NOBODY_KNOWS: &str = "What was recorded doesn't show who or what is responsible.";

/// Whether the collector of a user who configures nothing asks this read.
fn is_asked_by_itself(engine: &EngineId, read: &str) -> bool {
    let recipes = registry::declared(engine).unwrap().recipes;
    let recipe = recipes.iter().find(|recipe| recipe.id == read).unwrap_or_else(|| panic!("{engine:?} has no {read}"));
    recipe.purpose.serves(RecipePurpose::Baseline) && !matches!(recipe.admission, RecipeAdmission::Unqualified)
}

/// The reads that no standard schedule has, as far as a proof is written for what they show. Its test runs as soon as the
/// read is approved, and not before.
const NOT_APPROVED: &[&str] = &["mssql.instance-activity"];

/// Whether the test of what this read shows has nothing to do yet. The log then says so.
fn waits_for_its_approval(engine: &EngineId, kind: &str, read: &str) -> bool {
    let waits = !is_asked_by_itself(engine, read);
    assert_eq!(waits, NOT_APPROVED.contains(&read), "{read} is approved, or nobody says that it waits for that");
    if waits {
        proves_nothing(kind, &format!("waits for the approval of {read}"));
    }
    waits
}

/// Nobody may take the "ok" of such a test for a proof. A green test keeps what it prints with `eprintln!` to itself, so
/// this writes past it.
fn proves_nothing(kind: &str, because: &str) {
    std::io::stderr().write_all(format!("NO PROOF YET: {kind} {because}\n").as_bytes()).unwrap();
}

/// A server with the trouble, and what a person reads about it.
struct Caused {
    server: Server,
    lasts: Lasts,
    title: &'static str,
    /// Each of these.
    who: Vec<String>,
}

type Causes = fn() -> Caused;

/// How long the server has its trouble. After that it's healthy.
enum Lasts {
    /// A few minutes, and it's over when the polls haven't seen it for so many seconds.
    Minutes { quiet: u64 },
    /// The history of the server shows it in the last of so many hours.
    Hours(u64),
}

async fn caused(trigger: SharedTrigger) -> Caused {
    let is_responsible = |sql: &str| vec![format!("This statement is responsible.\n\n{sql}")];
    match trigger {
        SharedTrigger::LockWait => {
            let mut server = Server::new(SHOP, vec![]);
            let members = vec![runs(OURS, CLOSES_DAYS), waits_for(72, OURS, COUNTS_STOCK)];
            server.chains = vec![Chain { seen_by: 1, members, holder: Holder::OneStatement, object: "dbo.stock_days" }];
            Caused { server, lasts: A_WAIT, title: "Lock-wait observation", who: is_responsible(CLOSES_DAYS_MASKED) }
        }
        SharedTrigger::LongRequest => {
            let server = polled("SOS_SCHEDULER_YIELD", SLOW_MS);
            let who = vec![format!("{NOBODY_KNOWS}\n\n{SUFFERED}\n\n{FROM_THE_CACHE}")];
            Caused { server, lasts: A_LONG_RUN, title: "Long-running request observation", who }
        }
        SharedTrigger::ClientWait => Caused {
            server: polled("ASYNC_NETWORK_IO", 40_000),
            lasts: A_WAIT,
            title: "A request waited for its client to take the rows",
            who: vec![
                "1 request with the application name app waited because its client didn't take the rows. The connections \
                 came from app_host."
                    .into(),
                FROM_THE_CACHE.into(),
            ],
        },
        SharedTrigger::Deadlock => {
            let mut server = Server::new(SHOP, vec![]);
            let party =
                |session, query: Query, row| Party { session, hash: query.hash, sql: query.sql, sent: None, row };
            let parties = vec![party(OURS, SMALLER_ONES[3], "8194443284a0"), party(72, CLOSES_DAYS, "61a06abd401c")];
            let at = clock::now() + chrono::TimeDelta::seconds(20);
            server.deadlocks = Some(vec![ScriptedDeadlock { at, object: "dbo.stock_days", parties }]);
            let who = "These two statements waited for each other, so neither could go on. They belong to Session 71 and \
                       Session 72.";
            Caused { server, lasts: A_WAIT, title: "Deadlock", who: vec![who.into()] }
        }
        SharedTrigger::LoggedFailure => {
            // Five times, the same statement met a row that somebody else had changed.
            let server = with_a_log(|_, _, now| ring_of(5, 3960, now));
            Caused { server, lasts: A_WAIT, title: "Failure in the server’s log", who: suffered_and_nobody_is_known() }
        }
        SharedTrigger::HeavyStatement => Caused {
            server: with_one_hour_of(ran(CLOSES_DAYS.id, 1_000, 3_000_000, 0)).await,
            lasts: Lasts::Hours(4),
            title: "One statement had 83% of all recorded run time in an hour",
            who: is_responsible(CLOSES_DAYS_MASKED),
        },
        SharedTrigger::FailingStatement => Caused {
            server: {
                let failed = Work { failed: true, ..ran(CLOSES_DAYS.id, 100, 1_000, 0) };
                let mut server = with_one_hour_of(failed).await;
                server.scripts = vec![Script {
                    recipe: "mssql.query-compilation",
                    asks: |_, sql| sql == compilation::selected_sql(),
                    answers: |_, _, _| vec![Ok(vec![with(&compilation::row(), &[("query_id", Val::Int(CLOSES_DAYS.id))])])],
                }];
                server
            },
            lasts: Lasts::Hours(4),
            title: "One statement failed in 100 of its 1.1K runs in an hour",
            who: suffered_and_nobody_is_known(),
        },
    }
}

/// A wait comes and goes. Its incident is over when no poll has seen it for so long.
const A_WAIT: Lasts = Lasts::Minutes { quiet: 15 * 60 };
/// The same statement can come again, so its incident is over after an hour without a run that takes too long.
const A_LONG_RUN: Lasts = Lasts::Minutes { quiet: 60 * 60 };
/// The same for what a statement did in an hour. One quiet hour can be a pause of a job.
const QUIET_HOURS: usize = 3;
/// How a person sees it.
const CLOSES_DAYS_MASKED: &str = "UPDATE dbo.stock_days SET closed = ? WHERE shop_id = ?";
const SUFFERED: &str = "This statement waited, failed or was slow.";
/// What a request runs whose text comes with its plan.
const FROM_THE_CACHE: &str = "SELECT id FROM dbo.items WHERE secret";
const FAILURES: &str = "mssql.database-native-failures";

/// Every poll sees one request that waits like this.
fn polled(kind: &'static str, ms: i64) -> Server {
    polled_in(OURS, kind, ms)
}

fn polled_in(session: i64, kind: &'static str, ms: i64) -> Server {
    let wait = Wait { session, kind, page: "", ms, has_statement: true, owner: Owner::Nobody };
    let mut server = Server::new(SHOP, vec![vec![wait]; 6]);
    // SQL Server doesn't say whether a statement outside a procedure is one of its own.
    let unknown = [("cloud_internal", Val::Null), ("engine_internal", Val::Null)];
    server.plans.insert(session, live_plan::plan_of(session, &unknown));
    server.scripts = vec![
        Script {
            recipe: GENERAL,
            asks: |before, sql| sql.contains("work_elapsed_ms") && !after_the_counters_of_requests(before),
            answers: general,
        },
        // Whoever waits for its client keeps its memory meanwhile. Of all others the question is how far their plan is.
        if kind == "ASYNC_NETWORK_IO" {
            let recipe = "mssql.current-request-memory";
            Script { recipe, asks: |_, sql| sql.contains("AS grant_sql_handle"), answers: its_memory }
        } else {
            Script { recipe: live_plan::PROFILE, asks: live_plan::PROFILES, answers: live_plan::progress }
        },
    ];
    server
}

fn its_memory(server: &Server, _: &[SqlParameter], now: DateTime<Utc>) -> Vec<Reply> {
    let session = server.waits[0][0].session;
    let request = server.found(session, now).unwrap();
    let began = columns(&request).into_iter().find(|(name, _)| *name == "request_generation").unwrap().1;
    let grant = with(&memory::fixture::row(), &columns(&request));
    let granted = [
        ("grant_session_id", Val::Int(session)),
        ("grant_requested_without_offset", began.clone()),
        ("grant_granted_without_offset", began),
        ("grant_observed_without_offset", text(now.format("%Y-%m-%dT%H:%M:%S%.3f").to_string())),
    ];
    vec![Ok(vec![with(&grant, &granted)])]
}

/// Three hours as they usually are, one with this too, and the usual ones again. The server says for every statement how
/// much of the log it wrote.
async fn with_one_hour_of(trouble: Work) -> Server {
    let usual = || {
        [ran(CLOSES_DAYS.id, 1_000, 10_000, 0), ran(COUNTS_STOCK.id, 1_000, 600_000, 0)]
            .map(|work| Work { log_bytes: Some(1 << 20), ..work })
            .to_vec()
    };
    let mut hours = vec![usual(); 4 + QUIET_HOURS];
    hours[3].push(trouble);
    let hours = history(3, &[CLOSES_DAYS, COUNTS_STOCK], hours).await;
    let mut server = Server::new(SHOP, vec![]);
    server.edition = ENTERPRISE;
    server.hours = Some(RecordedHours { on_own_server: true, ..hours });
    server
}

/// Its event session has these events in memory. The session for the history of deadlocks is another one.
fn with_a_log(events: Answers) -> Server {
    let mut server = Server::new(SHOP, vec![]);
    server.scripts = vec![
        Script { recipe: FAILURES, asks: |_, sql| sql.contains("has_attention"), answers: event_session },
        Script { recipe: FAILURES, asks: |_, sql| sql == database_target_sql(), answers: events },
    ];
    server
}

/// It stays the same while the read goes on.
fn event_session(_: &Server, _: &[SqlParameter], now: DateTime<Utc>) -> Vec<Reply> {
    vec![Ok(vec![with(&database_session(), &[("observed_at", text(in_utc(now)))])])]
}

/// So many times the same error of the same statement.
fn ring_of(times: usize, error: u32, now: DateTime<Utc>) -> Vec<Reply> {
    let statement =
        format!(r#"<action name="sql_text" package="sqlserver"><value>{}</value></action>"#, CLOSES_DAYS.sql);
    let event = error_xml(&in_utc(now), error, 16, false).replace("</event>", &format!("{statement}</event>"));
    let events = event.repeat(times);
    let ring =
        format!(r#"<RingBufferTarget truncated="0" eventCount="{times}" droppedCount="0">{events}</RingBufferTarget>"#);
    let bytes = Val::Int((ring.len() * 2) as i64);
    let target = [("observed_until", text(in_utc(now))), ("target_bytes", bytes), ("target_xml", text(ring))];
    vec![Ok(vec![with(&database_ring(), &target)])]
}

fn in_utc(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}

fn suffered_and_nobody_is_known() -> Vec<String> {
    vec![format!("{NOBODY_KNOWS}\n\n{SUFFERED}\n\n{CLOSES_DAYS_MASKED}")]
}

impl Caused {
    /// In an elastic pool, where the login has rights on its database alone. There only a role shows what a session did
    /// before others waited for it. So the polls name the session, and nobody names its statement.
    fn in_a_pool(mut self, shows_the_rest: bool) -> Self {
        let server = &mut self.server;
        if !server.chains.is_empty() {
            self.who = vec![format!("Session {OURS} kept 1 request waiting.")];
        }
        server.edition = AZURE;
        server.runs_on = Some(RunsOn::a_pool(server.since, shows_the_rest));
        if let Some(hours) = &mut server.hours {
            hours.on_own_server = false;
        }
        self
    }

    /// This pool hides when its server was started, and nothing else.
    fn without_a_start(self) -> Self {
        self.in_a_pool(true)
    }

    fn without_a_role(self) -> Self {
        let mut caused = self.in_a_pool(false);
        // The text of a running request comes in one statement with the finished runs of its plan, which need the role.
        caused.who.retain(|who| who != FROM_THE_CACHE);
        let from_the_cache = format!("\n\n{SUFFERED}\n\n{FROM_THE_CACHE}");
        for who in &mut caused.who {
            if let Some(without) = who.strip_suffix(&from_the_cache) {
                *who = without.to_owned();
            }
        }
        caused
    }

    async fn tells_its_incident(self) {
        let problems = self.problems().await;
        assert!(problems.is_empty(), "{}", problems.join("\n\n"));
    }

    /// What is wrong with it, or nothing.
    async fn problems(self) -> Vec<String> {
        let Self { server, lasts, title, who } = self;
        let lacks_a_role = server.runs_on.is_some() && !server.chains.is_empty();
        let answers = server.runs_on.as_ref().is_none_or(|on| on.shows_the_rest);
        let mut questions: BTreeSet<_> =
            server.scripts.iter().filter(|_| answers).map(|script| script.recipe).collect();
        let collector = Collector::new(vec![server.on_the_standard_schedule()]).await;
        collector.has_the_schedule_of_a_user();
        let log = Log::with_all_incomplete(is_a_poll);
        match lasts {
            Lasts::Minutes { quiet } => works_with(&collector, UNTIL_THE_HOUR_IS_READ + quiet, &log).await,
            Lasts::Hours(hours) => works_at_the_end_with(&collector, hours + QUIET_HOURS as u64, &log).await,
        }

        let mut problems = log.0.all_incomplete();
        for (recipe, _) in &collector.servers.lock().unwrap()[SHOP].investigated {
            questions.remove(recipe);
        }
        problems.extend(questions.iter().map(|recipe| format!("nobody asked {recipe}")));
        let pages = collector.told_about(SHOP, 5).await;
        problems.extend(what_is_wrong(&pages, title, &who));
        let printed = printed(&pages);
        if printed.contains(NEEDS_A_ROLE) != lacks_a_role {
            problems.push(format!("whether a role is missing is told wrongly here:\n{printed}"));
        }
        problems
    }
}

/// What is wrong with the one incident that has this title, or nothing.
fn what_is_wrong(pages: &[WarehouseWindowReport], title: &str, who: &[String]) -> Vec<String> {
    let incidents = answers(pages).into_iter().filter(|answer| answer.kind == DerivedAnswerKind::Incident);
    let incidents: Vec<_> = incidents.filter(|answer| answer.title.starts_with(title)).collect();
    let [incident] = incidents[..] else {
        return vec![format!("{} incidents are called {title:?}, of these:\n{}", incidents.len(), list(pages))];
    };
    let mut problems = vec![];
    if incident.is_open {
        problems.push("it is still open".into());
    }
    let printed = printed(pages);
    let about = &printed[printed.find(title).unwrap()..];
    // The next case, or the history of all of them.
    let ends = (2..9).map(|number| format!("\n\n{number}. ")).chain(["\nRecorded diagnostic history".into()]);
    let about = &about[..ends.filter_map(|end| about.find(&end)).min().unwrap()];
    let opened = all_said(pages, incident);
    for who in who.iter().filter(|who| !about.contains(*who) && !opened.contains(*who)) {
        problems.push(format!("nobody reads {who:?} here:\n{about}\nand not here either:\n{opened}"));
    }
    problems
}

/// Whether a user's collector can see it.
fn is_seen(trigger: SharedTrigger) -> bool {
    trigger != SharedTrigger::LoggedFailure || is_asked_by_itself(&MSSQL, FAILURES)
}

async fn each_is_told(when: fn(&Lasts) -> bool, on: fn(Caused) -> Caused) {
    let mut problems = vec![];
    for trigger in SharedTrigger::ALL.iter().copied() {
        let caused = on(caused(trigger).await);
        if when(&caused.lasts) {
            if !is_seen(trigger) && waits_for_its_approval(&MSSQL, Trigger::Shared(trigger).name(), FAILURES) {
                continue;
            }
            problems.extend(caused.problems().await.into_iter().map(|problem| format!("{trigger:?}: {problem}")));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n\n"));
}

#[tokio::test(start_paused = true)]
async fn each_trouble_that_every_engine_can_have_opens_an_incident_that_says_who_is_responsible() {
    each_is_told(|lasts| matches!(lasts, Lasts::Minutes { .. }), |caused| caused).await;
}

/// They take most of the time, so they run beside the others.
#[tokio::test(start_paused = true)]
async fn each_trouble_that_shows_after_hours_opens_an_incident_that_says_who_is_responsible() {
    each_is_told(|lasts| matches!(lasts, Lasts::Hours(_)), |caused| caused).await;
}

/// The role costs an answer what only it shows, and the history of the incident says so.
#[tokio::test(start_paused = true)]
async fn each_trouble_is_told_the_same_in_a_pool_that_shows_most_of_its_server_to_a_role_alone() {
    each_is_told(|lasts| matches!(lasts, Lasts::Minutes { .. }), Caused::without_a_role).await;
}

/// A session is still the same one there, so whatever is asked about it gets its answer.
#[tokio::test(start_paused = true)]
async fn each_trouble_is_told_the_same_in_a_pool_that_hides_only_its_start() {
    each_is_told(|lasts| matches!(lasts, Lasts::Minutes { .. }), Caused::without_a_start).await;
}

#[tokio::test(start_paused = true)]
async fn each_trouble_that_shows_after_hours_is_told_the_same_in_such_a_pool() {
    each_is_told(|lasts| matches!(lasts, Lasts::Hours(_)), Caused::without_a_role).await;
}

#[tokio::test(start_paused = true)]
async fn each_trouble_that_shows_after_hours_is_told_the_same_in_a_pool_that_hides_only_its_start() {
    each_is_told(|lasts| matches!(lasts, Lasts::Hours(_)), Caused::without_a_start).await;
}

/// The server had no memory for the statement. That counts even once.
#[tokio::test(start_paused = true)]
async fn an_error_of_the_server_itself_opens_an_incident_with_its_statement() {
    if waits_for_its_approval(&MSSQL, "ExtendedEvent", FAILURES) {
        return;
    }
    let server = with_a_log(|_, _, now| ring_of(1, 701, now));
    Caused { server, lasts: A_WAIT, title: "SQL Server logged error 701", who: suffered_and_nobody_is_known() }
        .tells_its_incident()
        .await;
}

#[test]
fn a_kind_that_only_one_engine_has_is_proven_or_says_why_not() {
    let own = |engine: EngineId| {
        let questions = crate::registry::registration(engine.clone()).unwrap().questions();
        questions.own.iter().flat_map(|kinds| kinds.iter()).map(move |(name, _)| (engine.clone(), *name))
    };
    let roster = culprit_portable_roster::builtin_roster();
    let declared: Vec<_> = roster.engines().flat_map(|engine| own(engine.id())).collect();
    let polled = seen_by_a_poll::OWN.iter().map(|(kind, _)| (MSSQL, *kind));
    let logged = is_asked_by_itself(&MSSQL, FAILURES).then_some((MSSQL, "ExtendedEvent"));
    let left_out = WITHOUT_A_PROOF.iter().flat_map(|(engine, why, kinds)| {
        assert!(!why.is_empty());
        kinds.iter().map(|kind| (engine.clone(), *kind))
    });
    let caused = AT_THE_WIRE.iter().flat_map(|(engine, troubles)| {
        // MySQL and MariaDB have some of them both.
        let kinds: BTreeSet<_> = at_the_wire::asked(engine, troubles()).map(|trouble| trouble.kind).collect();
        let own = kinds.into_iter().filter(|kind| !SharedTrigger::NAMES.contains(kind));
        own.map(|kind| (engine.clone(), kind))
    });
    let reported = shown_by_a_report::kinds().into_iter().map(|kind| (MSSQL, kind));
    let mut known: Vec<_> = polled.chain(reported).chain(logged).chain(caused).chain(left_out).collect();
    for kind in &declared {
        let at = known.iter().position(|one| one == kind);
        known.swap_remove(at.unwrap_or_else(|| panic!("no test causes {kind:?} in a running collector")));
    }
    assert_eq!(known, [], "these are listed twice, or no engine has them");
}
