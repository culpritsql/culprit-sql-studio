//! Which operator of its plan a running statement is at, from the poll that finds it to what a person reads.

use super::investigation_case::{
    Case, GENERAL, GENERAL_ANSWER, NEIGHBOR, Told, after_the_counters_of_requests, columns, general, last_revisions,
    running,
};
use super::scripted_server::{AZURE, Collector, ENTERPRISE, Owner, Reply, SLOW_MS, Script, Server, Wait, text, with};
use chrono::{DateTime, Utc};
use culprit_admission::disk::slow::{self, Disk};
use culprit_mssql::activity::reads::held::{
    current_execution_profile_fixture as profile,
    current_request_work_fixture::{runs_in, text_only, without_finished_run},
    fixture::census_row,
};
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql::sql_parameter::SqlParameter;
use std::collections::BTreeMap;
use tokio::time::{Duration, Instant};

const SLOW: i64 = 42;
pub(super) const PROFILE: &str = "mssql.current-execution-profile";
const LONG_RUNNING: &str = "Long-running request";
const NO_AVERAGE: &str = "SQL Server hasn’t recorded a finished run of this plan yet.";

/// Azure SQL Database never says whether a statement is one of its own.
const ON_AZURE: [(&str, Val); 1] = [("cloud_internal", Val::Null)];

/// The plan that the request names, after some finished runs, with what the server says about its text.
fn plan(origin: &[(&str, Val)]) -> NativeRow {
    plan_of(SLOW, origin)
}

/// The plan of the statement that has the number of its session as its hash.
pub(super) fn plan_of(statement: i64, origin: &[(&str, Val)]) -> NativeRow {
    let hash = format!("{statement:016X}");
    let xml = profile::XML.replace("0123456789ABCDEF", &hash);
    let request = census_row(SLOW, Some(0), "Running");
    let handle = request.columns().find(|(name, _)| *name == "sql_handle").unwrap().1;
    let Val::Text(handle) = handle else { panic!("{handle:?}") };
    let own = [
        ("plan_bytes", Val::Int((xml.encode_utf16().count() * 2) as i64)),
        ("plan", text(xml)),
        ("query_hash", text(format!("0x{hash}"))),
        ("sql_handle", text(format!("0x{handle}"))),
    ];
    with(&with(&profile::cache("", 4), &own), origin)
}

pub(super) fn progress(server: &Server, parameters: &[SqlParameter], now: DateTime<Utc>) -> Vec<Reply> {
    let (session, point) = running(server, parameters, now).unwrap();
    let request = server.found(session, now).unwrap();
    let worker = |task| with(&profile::task("", task), &columns(&request));
    let workers = || [1, 2].map(|task| with(&worker(task), &[("worker_session_id", Val::Int(session))])).to_vec();
    let guard = with(&profile::guard(), &columns(&point));
    let plan = &server.plans[&session];
    let cached = || vec![text_only(plan)];
    vec![
        Ok(vec![point.clone()]),
        Ok(workers()),
        Ok(vec![profile::layout(true, true)]),
        Ok(cached()),
        Ok(vec![profile::profile(1, 1), profile::profile(2, 4_200_000), guard]),
        Ok(workers()),
        Ok(cached()),
        Ok(vec![point]),
        Ok(runs_in(plan)),
    ]
}

pub(super) const PROFILES: fn(&str, &str) -> bool =
    |before, sql| sql.contains("work_elapsed_ms") && after_the_counters_of_requests(before);

/// The request gets its live numbers while it runs, and they stay with the incident when it has ended.
fn case(edition: i64, plan: NativeRow, says: Vec<&'static str>) -> Case {
    let trigger = Wait {
        session: SLOW,
        kind: "SOS_SCHEDULER_YIELD",
        page: "",
        ms: SLOW_MS,
        has_statement: true,
        owner: Owner::Nobody,
    };
    let numbers = ["2 operator-thread rows across 1 native operator", "Table Scan operator on dbo.items", "4200000"];
    Case {
        edition,
        trigger,
        ends_after: Some(2),
        scripts: vec![Script { recipe: PROFILE, asks: PROFILES, answers: progress }],
        plan: Some(plan),
        lacks: None,
        names_right: None,
        stops_after: None,
        asked: vec![GENERAL, GENERAL, PROFILE],
        // The question about the request and the one about its operators each ask for the finished runs by themselves.
        statements: if edition == AZURE { 26 } else { 35 },
        told: vec![
            Told {
                title: LONG_RUNNING,
                session: SLOW,
                says: numbers.into_iter().chain(says.clone()).collect(),
                said: [GENERAL_ANSWER].into_iter().chain(says).collect(),
            },
            Told { title: LONG_RUNNING, session: NEIGHBOR, says: vec![GENERAL_ANSWER], said: vec![] },
        ],
    }
}

/// The usual incident is a new query whose bad plan has never got to its end.
#[tokio::test(start_paused = true)]
async fn a_query_that_never_finished_shows_which_operator_of_its_plan_is_running() {
    case(AZURE, without_finished_run(&plan(&ON_AZURE)), vec![NO_AVERAGE]).holds().await;
}

/// A question that doesn't fit a statement of unknown origin costs neither the general answer nor the live numbers.
#[tokio::test(start_paused = true)]
async fn a_plan_that_azure_does_not_place_still_shows_which_operator_is_running() {
    case(AZURE, plan(&ON_AZURE), vec![]).holds().await;
}

/// SQL Server names a database only for the text of a module, so nobody can say whose statement this is either.
#[tokio::test(start_paused = true)]
async fn a_statement_outside_a_procedure_still_shows_which_operator_is_running() {
    case(ENTERPRISE, plan(&[("engine_internal", Val::Null)]), vec![]).holds().await;
}

/// Of a longer text only the beginning is read, and Culprit's own mark could be behind it.
#[tokio::test(start_paused = true)]
async fn a_procedure_of_more_than_2048_characters_still_shows_which_operator_is_running() {
    let long = [("text_complete", Val::Bool(false)), ("source_text_bytes", Val::Int(9_000))];
    case(ENTERPRISE, plan(&long), vec![]).holds().await;
}

/// The first session of the slow statements. They are all slow when the first poll sees them.
const FIRST: i64 = 51;
const SESSIONS: i64 = 10;
/// How long each piece of work on the collector's own disk takes.
const PIECE: Duration = Duration::from_millis(150);
const ON_TIME: Duration = Duration::from_secs(75);

struct Seen {
    incidents: usize,
    /// When each plan was asked for, in seconds after the poll that found the statements.
    plans: Vec<i64>,
    counters: usize,
    /// The longest time between two polls of any database.
    gap: Duration,
    /// How many incidents have the numbers of the plan, and how many of them say that another session was asked.
    answered: usize,
    taken_over: usize,
}

/// So many of the first sessions run one statement, and so many of them in the same program.
const SAME_STATEMENT: i64 = 6;
const SAME_PROGRAM: i64 = 4;

/// The other sessions have a program of their own, and its procedure runs the statement in another call. The server names
/// only the inner one then, so each of them is work of its own, whatever it runs.
fn in_their_programs(row: NativeRow) -> NativeRow {
    let session = row.columns().find(|(name, _)| *name == "session_id").unwrap().1.clone();
    let Val::Int(session) = session else { panic!("{row:?}") };
    if session < FIRST + SAME_PROGRAM {
        return row;
    }
    with(&row, &[("program_name", text(format!("program {session}"))), ("request_nest_level", Val::Int(2))])
}

/// Ten sessions of one database are slow at once. Another database is in the same pool.
async fn ten_slow_sessions() -> Seen {
    let slow = |session| Wait {
        session,
        kind: "SOS_SCHEDULER_YIELD",
        page: "",
        ms: SLOW_MS + session,
        has_statement: true,
        owner: Owner::Nobody,
    };
    let sessions = FIRST..FIRST + SESSIONS;
    let mut shop = Server::new("shop", vec![sessions.clone().map(slow).collect(); 100]);
    let work: fn(i64) -> i64 = |session| if session < FIRST + SAME_STATEMENT { FIRST } else { session };
    (shop.work, shop.as_polled) = (Some(work), in_their_programs);
    shop.plans.extend(sessions.map(|session| (session, plan_of(work(session), &ON_AZURE))));
    shop.scripts.push(Script { recipe: PROFILE, asks: PROFILES, answers: progress });
    let counters = |before: &str, sql: &str| sql.contains("work_elapsed_ms") && !after_the_counters_of_requests(before);
    shop.scripts.push(Script { recipe: GENERAL, asks: counters, answers: general });
    let servers = vec![(shop, "west"), (Server::new("beside", vec![]), "west")];
    let collector = Collector::with(servers, None).await;
    slow::becomes(Disk { piece: PIECE, write: Duration::ZERO });
    let script = async {
        let (mut last, mut gap) = (BTreeMap::<String, (usize, Instant)>::new(), Duration::ZERO);
        let began = Instant::now();
        while began.elapsed() < Duration::from_secs(600) {
            tokio::time::sleep(Duration::from_millis(50)).await;
            for (database, server) in &*collector.servers.lock().unwrap() {
                let (polls, at) = last.entry(database.clone()).or_insert((server.censuses, Instant::now()));
                if server.censuses > *polls {
                    if *polls > 0 {
                        gap = gap.max(at.elapsed());
                    }
                    (*polls, *at) = (server.censuses, Instant::now());
                }
            }
        }
        gap
    };
    let gap = super::shard::during(&collector.runtime, &collector.config, &collector.log, script).await;
    slow::becomes(Disk::default());
    collector.delivers_the_rest().await;
    let delivered = collector.delivered().await;
    let last = last_revisions(&delivered, "shop");
    let says = |sentence: &str| last.iter().filter(|text| text.contains(sentence)).count();
    let servers = collector.servers.lock().unwrap();
    let shop = &servers["shop"];
    let of = |recipe: &str| shop.investigated.iter().filter(|(asked, _)| *asked == recipe).collect::<Vec<_>>();
    Seen {
        incidents: last.len(),
        plans: of(PROFILE).iter().map(|(_, at)| (*at - shop.first_census.unwrap()).num_seconds()).collect(),
        counters: of(GENERAL).len(),
        gap,
        answered: says("2 operator-thread rows across 1 native operator"),
        taken_over: says("This was read from session"),
    }
}

/// Four runs of the same work are one incident. Two more programs run the same statement with the same plan, and they take
/// over what was read for the first one. Four sessions run statements of their own, and each gets a read. The polls stay
/// in time, also on a slow disk.
#[tokio::test(start_paused = true)]
async fn sessions_that_do_the_same_work_share_one_live_plan_and_no_poll_waits() {
    let seen = ten_slow_sessions().await;
    let taken_over = (SAME_STATEMENT - SAME_PROGRAM) as usize;
    let plans = 1 + (SESSIONS - SAME_STATEMENT) as usize;
    let incidents = plans + taken_over;
    println!("plans after {:?} s, {} counters, longest gap {:?}", seen.plans, seen.counters, seen.gap);
    assert_eq!((seen.incidents, seen.counters, seen.plans.len()), (incidents, incidents, plans));
    assert_eq!((seen.answered, seen.taken_over), (incidents, taken_over));
    assert!(seen.gap <= ON_TIME, "{:?} without a poll", seen.gap);
}
