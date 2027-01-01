//! The troubles that a poll of SQL Server shows, each for one database and for a whole server. A person who watches a
//! server reads as much about each of them as a person who watches one of its databases: above all, who is responsible.
use super::*;
use crate::source_host::tests::startup::one_target::{MEMORY, QUIET_POLLS, SERVER, after_polls, opened, works_in};
use culprit_mssql::{
    activity::reads::{
        held::{current_request_work_fixture::point, worker_starvation::fixture as workers},
        query_memory,
        session_context::RESERVED_PAGES,
    },
    request_work::compiler::reads::fixture as gateway,
};
use culprit_mssql_provider::native_test_support::scripted::compilation;

/// The request that waits. What it waits for, session 71 has.
const WAITS: i64 = 72;
/// The poll of a whole server.
const OF_A_SERVER: &str = "mssql.instance-activity";
/// The other database of the server.
const NEXT_DOOR: &str = "reports";

/// Two tests for each kind, for one database and for a whole server. So each is right or wrong by itself, and they run
/// beside each other. A new kind needs one entry here and nothing else.
macro_rules! each_alone {
    [$(($test:ident, $kind:literal, $caused:expr)),+ $(,)?] => {
        pub(super) const OWN: &[(&str, Causes)] = &[$(($kind, || $caused)),+];

        mod of_a_database {
            use super::*;
            $(
                #[tokio::test(start_paused = true)]
                async fn $test() {
                    $caused.tells_its_incident().await;
                }
            )+
        }

        /// The server has the same trouble, and the collector watches all its databases at once.
        mod of_a_server {
            use super::*;
            $(
                #[tokio::test(start_paused = true)]
                async fn $test() {
                    of_a_whole_server($caused).await;
                }
            )+
        }
    };
}

each_alone![
    (request_memory, "RequestMemory", another_has_the_memory()),
    // Nobody else compiles anything that the server can name, but the history of the database has the largest
    // compilations.
    (compilation_admission, "CompilationAdmission", {
        let mut server = beside_each_other(COMPILE_QUEUE, "", 0);
        server.scripts = vec![
            Script {
                recipe: "mssql.focused-compiler-admission",
                asks: |_, sql| sql.contains("r.session_id=@P2 AND r.request_id=@P3"),
                answers: |server, _, now| {
                    let request = server.listed(server.of_the_chain(WAITS, now).unwrap());
                    let batch = culprit_mssql::activity::reads::held::fixture::details(0, COUNTS_STOCK.sql);
                    vec![Ok(vec![request]), Ok(vec![batch]), Ok(vec![gateway::row()])]
                },
            },
            Script {
                recipe: "mssql.query-compilation",
                asks: |_, sql| sql == compilation::heaviest_sql(),
                answers: |_, _, _| vec![Ok(vec![compilation::row()])],
            },
        ];
        // The server counts who has a place at a gateway, and doesn't say which sessions they are.
        let why = "SQL Server says that a request waited for its turn to compile. It doesn't say which compilations were \
                   ahead of it.";
        Caused { server, lasts: A_WAIT, title: "Compilation-admission", who: vec![why.into()] }
    }),
    (worker_starvation, "WorkerStarvation", {
        let mut server = beside_each_other("THREADPOOL", "", 0);
        server.scripts = vec![Script {
            recipe: "mssql.worker-starvation",
            asks: |_, sql| sql.contains("worker_row_kind"),
            answers: |server, _, now| {
                let request = server.of_the_chain(OURS, now).unwrap();
                let task = with(&workers::row(server.edition), &columns(&request));
                let task = with(&task, &[("worker_session_id", Val::Int(OURS))]);
                workers::batch(&task).map(Ok).into()
            },
        }];
        Caused { server, lasts: A_WAIT, title: "Which observed work held workers", who: names_it() }
    }),
    // The service slows down everybody who writes, so the one that wrote the most waits too.
    (log_rate, "LogRateGovernance", {
        const GOVERNED: &str = "INSTANCE_LOG_RATE_GOVERNOR";
        let mut server = beside_each_other(GOVERNED, "", 0);
        server.chains[0].members[0].state = State::Runs { wait: Some(GOVERNED) };
        server.as_polled = |row| {
            if session_of(&row) != OURS {
                return row;
            }
            let own = [
                ("open_transaction_count", Val::Int(1)),
                ("transaction_id", Val::Int(9_001)),
                ("transaction_start", value(&row, "request_generation")),
                ("transaction_opened_by_user", Val::Bool(true)),
                ("transaction_log_bytes", Val::Int(6 << 30)),
            ];
            with(&row, &own)
        };
        Caused { server, lasts: A_WAIT, title: "Log-governance wait", who: names_it() }
    }),
    (page_wait, "PageWait", {
        let server = beside_each_other("PAGELATCH_EX", "7:1:4144", OURS);
        Caused { server, lasts: A_WAIT, title: "Page-wait", who: names_it() }
    }),
    // The poll only sees a request that waits for its own tasks. A question finds the page and who has it.
    (page_task_wait, "PageTaskWait", {
        let mut server = polled_in(parallel_tasks::COORDINATOR, "CXCONSUMER", SLOW_MS);
        server.scripts.extend(parallel_tasks::SCRIPTS);
        Caused { server, lasts: A_WAIT, title: parallel_tasks::TASK_WAIT, who: vec!["Session 43".into()] }
    }),
];

/// The kinds that every engine can have. Those of the other engines prove them for one database.
macro_rules! each_shared_one {
    [$(($test:ident, $trigger:ident)),+ $(,)?] => {
        mod shared_of_a_server {
            use super::*;
            $(
                #[tokio::test(start_paused = true)]
                async fn $test() {
                    of_a_whole_server(caused(SharedTrigger::$trigger).await).await;
                }
            )+
        }
    };
}

each_shared_one![(lock_wait, LockWait), (long_request, LongRequest), (client_wait, ClientWait)];

async fn of_a_whole_server(mut caused: Caused) {
    if waits_for_its_approval(&MSSQL, caused.title, OF_A_SERVER) {
        return;
    }
    // Each database has a Query Store of its own, so nobody asks for one after the poll of a server.
    caused.server.scripts.retain(|script| script.recipe != "mssql.query-compilation");
    caused.server.edition = ENTERPRISE;
    caused.server = caused.server.watched_as_a_whole();
    caused.tells_its_incident().await;
}

/// Most waits are over within seconds. The poll comes every minute, but the operational read that finds the way to a server
/// comes every five, so the question can't wait for the next one.
#[tokio::test(start_paused = true)]
async fn a_whole_server_is_asked_about_its_trouble_before_the_next_poll() {
    let mut server = polled("SOS_SCHEDULER_YIELD", SLOW_MS);
    server.edition = ENTERPRISE;
    server.waits.insert(0, vec![]);
    let collector = Collector::new(vec![server.watched_as_a_whole().on_the_standard_schedule()]).await;
    collector.has_the_schedule_of_a_user();
    works(&collector, 5 * 60).await;
    let servers = collector.servers.lock().unwrap();
    let shop = &servers[SHOP];
    let [_, saw_it, next, ..] = shop.polled_at[..] else { panic!("only {} polls came", shop.polled_at.len()) };
    let asked = shop.investigated.iter().find(|(recipe, _)| *recipe == GENERAL).map(|(_, at)| *at);
    assert!(
        asked.is_some_and(|at| saw_it <= at && at < next),
        "the poll of {saw_it} saw it, asked at {asked:?}, next poll {next}"
    );
}

/// Session 71 has all the memory for queries.
fn another_has_the_memory() -> Caused {
    let mut server = beside_each_other("RESOURCE_SEMAPHORE", "", 0);
    server.as_polled = |row| {
        let pages = if session_of(&row) == OURS { Val::Int(8_192) } else { Val::Int(0) };
        with(&row, &[(RESERVED_PAGES, pages)])
    };
    server.scripts = vec![
        Script { recipe: GENERAL, asks: |_, sql| sql == query_memory::query(), answers: memory_queue },
        Script {
            recipe: "mssql.focused-request-memory",
            asks: |_, sql| sql.contains("resource_grantee_count"),
            answers: memory_of_both,
        },
    ];
    Caused { server, lasts: A_WAIT, title: "Request memory", who: names_it() }
}

/// One poll finds both sessions, and they are still there when the collector asks about them.
fn beside_each_other(wait: &'static str, resource: &'static str, behind: i64) -> Server {
    let mut server = Server::new(SHOP, vec![]);
    let state = State::WaitsFor { session: behind, kind: wait, resource };
    let members = vec![runs(OURS, CLOSES_DAYS), Member { state, ..waits_for(WAITS, behind, COUNTS_STOCK) }];
    server.chains = vec![Chain { seen_by: 1, members, holder: Holder::OneStatement, object: "dbo.stock_days" }];
    server.chains_last = true;
    server
}

/// A person reads which session it was. What it ran comes with a question, and the shared kinds prove that.
fn names_it() -> Vec<String> {
    vec![format!("Session {OURS}")]
}

/// Both are in the same queue, and only one of them has memory. A database shows only those that work in it.
fn memory_queue(server: &Server, _: &[SqlParameter], now: DateTime<Utc>) -> Vec<Reply> {
    let entry = |(session, kibibytes): (i64, i64)| {
        let request = server.of_the_chain(session, now)?;
        Some(format!("{session},0,2,0,{kibibytes},{};", words(&request, "request_generation")))
    };
    let entries = [(OURS, 65_536), (WAITS, 0)].into_iter().filter_map(entry).collect::<String>();
    vec![Ok(vec![query_memory::fixture::answer(&entries)])]
}

fn memory_of_both(server: &Server, _: &[SqlParameter], now: DateTime<Utc>) -> Vec<Reply> {
    let of = |session: i64| {
        let request = server.of_the_chain(session, now)?;
        let grant = with(&memory::fixture::row(), &columns(&request));
        let asked = value(&request, "request_generation");
        let waits = session == WAITS;
        let unless = |value: Val| if waits { Val::Null } else { value };
        let when = |value: Val| if waits { value } else { Val::Null };
        let changes = [
            ("grant_session_id", Val::Int(session)),
            ("grant_requested_without_offset", asked.clone()),
            ("grant_granted_without_offset", unless(asked)),
            ("grant_observed_without_offset", text(now.format("%Y-%m-%dT%H:%M:%S%.3f").to_string())),
            ("grant_granted_memory_kb", unless(Val::Int(65_536))),
            ("grant_wait_time_ms", when(Val::Int(4_000))),
            ("grant_queue_id", when(Val::Int(0))),
            ("grant_wait_order", when(Val::Int(0))),
            ("grant_is_next_candidate", when(Val::Int(1))),
        ];
        Some(with(&grant, &changes))
    };
    vec![Ok([WAITS, OURS].into_iter().filter_map(of).collect())]
}

fn value(row: &NativeRow, name: &str) -> Val {
    columns(row).into_iter().find(|(column, _)| *column == name).unwrap().1
}

fn words(row: &NativeRow, name: &str) -> String {
    let Val::Text(words) = value(row, name) else { panic!("{name} is no text") };
    words
}

fn session_of(row: &NativeRow) -> i64 {
    let Val::Int(session) = value(row, "session_id") else { panic!("nobody has this row") };
    session
}

/// The poll of the database can't say who has the memory, because that one works in another database of the server.
#[tokio::test(start_paused = true)]
async fn memory_that_a_query_of_another_database_has_is_one_incident_of_the_server_that_names_it() {
    let after_quiet_polls = || {
        let mut server = another_has_the_memory().server;
        (server.edition, server.chains[0].seen_by) = (ENTERPRISE, QUIET_POLLS);
        server
    };
    // The server sees it first. Which one tells of it if the database is first, `one_target` proves.
    let mut shop = after_quiet_polls();
    shop.chains[0].seen_by += 2;
    shop.chains[0].members.retain(|member| member.session == WAITS);
    let mut whole = Server::new(SERVER, vec![]).watched_as_the_server_of(&shop);
    whole.chains = after_quiet_polls().chains;
    whole.chains_last = true;
    whole.as_polled = |row| {
        let polled = (another_has_the_memory().server.as_polled)(row);
        let (id, database) = if session_of(&polled) == OURS { (9, NEXT_DOOR) } else { (8, SHOP) };
        works_in(&polled, id, database)
    };
    let collector = after_polls(vec![shop, whole], QUIET_POLLS + 6).await;
    let delivered = collector.delivered().await;
    assert_eq!(opened(&delivered), [(SERVER, vec![MEMORY])].into());
    let last = delivered.incidents.last().unwrap();
    let participants = string(last, "Participants");
    for named in [NEXT_DOOR, SHOP] {
        assert!(participants.contains(named), "{named}: {participants}\n{}", claims(last));
    }
    let told = printed(&collector.told_about(SERVER, 1).await);
    assert!(told.contains(&names_it()[0]), "{told}");
}

/// The client took its rows before anybody asked about the request, so nobody can learn any more what it ran. The incident
/// says that, and not that nobody asked.
#[tokio::test(start_paused = true)]
async fn a_request_whose_client_went_on_before_the_question_came_says_that_it_had_ended() {
    let mut server = polled("ASYNC_NETWORK_IO", 40_000);
    server.waits.truncate(2);
    server.scripts = vec![
        Script { recipe: GENERAL, asks: |_, sql| sql.contains("work_elapsed_ms"), answers: |_, _, _| over(&point("")) },
        Script {
            recipe: "mssql.current-request-memory",
            asks: |_, sql| sql.contains("AS grant_sql_handle"),
            answers: |_, _, _| over(&memory::fixture::row()),
        },
    ];
    let title = "A request waited for its client to take the rows";
    let why = "The session had already ended or begun something else when Culprit asked for its SQL text";
    Caused { server, lasts: A_WAIT, title, who: vec![why.into()] }.tells_its_incident().await;
}
