//! A server that is short of one thing, and what a whole collector still asks it.
//!
//! A shortage must leave room for the safe part of its investigation. Each question goes out
//! once as the first one that notices the shortage, and once after another read was refused and the others wait.

use super::investigation_case::{GENERAL, after_the_counters_of_requests, general};
use super::scripted_server::{
    AZURE, Collector, ENTERPRISE, LASTING_MS, Owner, Reply, SLOW_MS, Script, Server, Wait, with_open_transaction,
};
use super::shard::{Accepted, minutes_before_an_hour_ends};
use super::*;
use chrono::{DateTime, Utc};
use culprit_model::LimitedResource::{self, Cpu, DataReads, LogWrites, MemoryGrants, Workers};
use culprit_mssql::{row::Val, sql_parameter::SqlParameter, statement_texts::asks_for_client_text};
use culprit_mssql_provider::native_test_support::scripted::{RecordedHours, ScriptError};
use culprit_protocol::CollectionStatus;
use std::{collections::BTreeMap, sync::Mutex};

const SHOP: &str = "shop";
/// A new collector calls each schedule like its read.
const POLL: &str = "mssql.activity";
const PARTICIPANTS: &str = "mssql.blocking-statements";
const BLOCKING: &str = "mssql.blocking";
const WORKERS: &str = "mssql.worker-starvation";
const MEMORY: &str = "mssql.focused-request-memory";
/// The first two find nobody who waits, so the read of the history has its turn before the incident.
const QUIET_POLLS: usize = 2;
const POLLS: usize = 5;

/// The question went out, and that's all that counts here.
fn no_answer(_: &Server, _: &[SqlParameter], _: DateTime<Utc>) -> Vec<Reply> {
    vec![Err(ScriptError::Stopped(CollectionStop::TimedOut))]
}

/// Both questions about a lock ask for the same texts. The short one does it as soon as it knows the load, and the other
/// one after it has read the chain.
fn is_load_check(sql: &str) -> bool {
    sql.contains("scheduler_population_rows") || sql.contains("sys.dm_db_resource_stats")
}

pub(super) fn scripts() -> Vec<Script> {
    let work = |before: &str, sql: &str| sql.contains("work_elapsed_ms") && !after_the_counters_of_requests(before);
    vec![
        Script { recipe: GENERAL, asks: work, answers: general },
        Script {
            recipe: PARTICIPANTS,
            asks: |before, sql| asks_for_client_text(sql) && is_load_check(before),
            answers: no_answer,
        },
        // It asks for the texts first, and without an answer it asks nothing else.
        Script {
            recipe: BLOCKING,
            asks: |before, sql| asks_for_client_text(sql) && !is_load_check(before),
            answers: no_answer,
        },
        Script { recipe: WORKERS, asks: |_, sql| sql.contains("worker_row_kind"), answers: no_answer },
        Script { recipe: MEMORY, asks: |_, sql| sql.contains("resource_grantee_count"), answers: no_answer },
    ]
}

/// The request that opens the incident whose question this is.
fn waiting(question: &str) -> Wait {
    let one = |kind, page, ms, owner| Wait { session: 301, kind, page, ms, has_statement: true, owner };
    match question {
        GENERAL => one("OLEDB", "", SLOW_MS, Owner::Nobody),
        PARTICIPANTS | BLOCKING => one("LCK_M_X", "KEY: 7:72057594047234048 (8194443284a0)", LASTING_MS, Owner::Login),
        WORKERS => one("THREADPOOL", "", LASTING_MS, Owner::Nobody),
        MEMORY => one("RESOURCE_SEMAPHORE", "", LASTING_MS, Owner::Nobody),
        other => panic!("{other} has no incident here"),
    }
}

/// Which questions such a server was asked. With `others_wait`, it refused another read before the incident began.
async fn asked(
    edition: i64,
    load: Vec<(&'static str, Val)>,
    question: &'static str,
    others_wait: bool,
) -> Vec<&'static str> {
    let mut waits = vec![vec![]; QUIET_POLLS];
    waits.resize(POLLS + 1, vec![waiting(question)]);
    let mut server = Server::new(SHOP, waits);
    (server.edition, server.load, server.scripts) = (edition, load, scripts());
    server.as_polled = with_open_transaction;
    if others_wait {
        let first_ends = minutes_before_an_hour_ends(50).await;
        let on_own_server = edition != AZURE;
        let hours = RecordedHours {
            on_own_server,
            has_older: true,
            queries: vec![],
            first_ends,
            hours: vec![vec![]],
            shows_plans: true,
        };
        server.hours = Some(hours);
    }
    let collector = Collector::new(vec![server]).await;
    let log = Asked::default();
    shard::during(&collector.runtime, &collector.config, &log, async {
        while collector.servers.lock().unwrap()[SHOP].censuses < POLLS {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_secs(20)).await;
    })
    .await;
    let servers = collector.servers.lock().unwrap();
    let shop = &servers[SHOP];
    let began = shop.first_census.unwrap() + chrono::TimeDelta::seconds(60 * (QUIET_POLLS as i64 - 1));
    assert_eq!(shop.load_checks.iter().any(|at| *at < began), others_wait, "{:?}", shop.load_checks);
    let mut asked = shop.investigated.iter().map(|(recipe, _)| *recipe).collect::<Vec<_>>();
    asked.sort_unstable();
    asked.dedup();
    asked
}

/// What each kind of server says if it has too little of this and enough of everything else.
fn short_of(edition: i64, resource: LimitedResource) -> Vec<(&'static str, Val)> {
    let percent = |metric| vec![(metric, Val::Float(95.0))];
    let count = |metric, value| vec![(metric, Val::Int(value))];
    match (edition, resource) {
        (AZURE, Cpu) => percent("avg_cpu_percent"),
        (AZURE, Workers) => percent("max_worker_percent"),
        (AZURE, DataReads) => percent("avg_data_io_percent"),
        (AZURE, LogWrites) => percent("avg_log_write_percent"),
        (ENTERPRISE, Cpu) => count("runnable_tasks", 1_000),
        (ENTERPRISE, Workers) => count("worker_queue", 40),
        (ENTERPRISE, MemoryGrants) => vec![("grant_rows", Val::Int(3)), ("grant_waiters", Val::Int(3))],
        _ => panic!("no limit measures {resource:?} on {edition}"),
    }
}

#[tokio::test(start_paused = true)]
async fn each_shortage_is_explained_while_it_lasts_also_if_other_reads_wait_for_its_end() {
    for (edition, resource, question) in [
        (AZURE, Cpu, GENERAL),
        (AZURE, Workers, WORKERS),
        (AZURE, DataReads, GENERAL),
        (AZURE, LogWrites, PARTICIPANTS),
        (ENTERPRISE, Cpu, GENERAL),
        (ENTERPRISE, Workers, WORKERS),
        (ENTERPRISE, MemoryGrants, MEMORY),
        (ENTERPRISE, MemoryGrants, BLOCKING),
    ] {
        for others_wait in [false, true] {
            let asked = asked(edition, short_of(edition, resource), question, others_wait).await;
            match (resource, question) {
                (LogWrites, _) => assert!(!asked.contains(&BLOCKING), "the full lock read can write to the log"),
                (_, BLOCKING) => assert!(!asked.contains(&PARTICIPANTS), "nobody showed that it needs no query memory"),
                _ => {}
            }
            assert!(asked.contains(&question), "{resource:?} on {edition}, others wait: {others_wait}: {asked:?}");
        }
    }
}

/// SQL Server reports pending I/O without distinguishing data from log requests. A read that needs data pages
/// must wait even if it writes no log. Azure's separate log counter permits that same read in the test above.
#[tokio::test(start_paused = true)]
async fn pending_io_limits_both_data_and_log_on_a_server_of_its_own() {
    let pending = || vec![("os_pending_io", Val::Int(64)), ("pending_io_rows", Val::Int(64))];
    for others_wait in [false, true] {
        let work = asked(ENTERPRISE, pending(), GENERAL, others_wait).await;
        assert!(work.contains(&GENERAL), "others wait: {others_wait}: {work:?}");
        let locks = asked(ENTERPRISE, pending(), BLOCKING, others_wait).await;
        assert!(!locks.contains(&PARTICIPANTS) && !locks.contains(&BLOCKING), "others wait: {others_wait}: {locks:?}");
    }
}

/// The question about a lock checks the load itself, and the others behind it wait like every other read.
#[tokio::test(start_paused = true)]
async fn a_shortage_that_a_question_adds_to_and_a_load_that_nobody_knows_still_stop_it() {
    let unknown = |edition| match edition {
        AZURE => vec![("max_worker_percent", Val::Null)],
        _ => vec![("io_waiter_population_rows", Val::Int(257))],
    };
    for edition in [AZURE, ENTERPRISE] {
        for others_wait in [false, true] {
            let busy = asked(edition, short_of(edition, Cpu), BLOCKING, others_wait).await;
            assert!(
                !busy.contains(&PARTICIPANTS) && !busy.contains(&BLOCKING),
                "{edition}, others wait: {others_wait}: {busy:?}"
            );
            let unmeasured = asked(edition, unknown(edition), BLOCKING, others_wait).await;
            assert!(
                !unmeasured.contains(&PARTICIPANTS) && !unmeasured.contains(&BLOCKING),
                "{edition}, others wait: {others_wait}: {unmeasured:?}"
            );
        }
        for question in [GENERAL, WORKERS, MEMORY] {
            let asked = asked(edition, unknown(edition), question, true).await;
            assert_eq!(asked, [""; 0], "{edition}: nobody knows what it is short of");
        }
    }
}

/// The complete polls of each database. A read that the load stopped isn't a failure of this test.
#[derive(Default)]
struct Asked(Mutex<BTreeMap<String, usize>>);

impl ServiceReporter for Asked {
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        if event.schedule == POLL && event.status == CollectionStatus::Complete {
            *self.0.lock().unwrap().entry(event.target.clone()).or_default() += 1;
        }
        Ok(())
    }
    fn source_notice(&self, notice: &SourceNotice) -> Result<()> {
        panic!("collection has to wait: {notice:?}")
    }
    fn delivery(&self, _: Option<&DeliveryEntry>, entry: Result<DeliveryEntry>) -> Result<()> {
        entry.map(drop)
    }
}

impl Accepted for Asked {
    fn accepted(&self, database: &str) -> usize {
        self.0.lock().unwrap().get(database).copied().unwrap_or_default()
    }
}
