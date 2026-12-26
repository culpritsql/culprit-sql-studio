//! What a release has to say about eight kinds of trouble. Each of them goes the whole way: the rows of the server, the
//! collector, the archive, the tables of the warehouse and the product's own read. A test reads the answer that a person
//! gets, never a value on the way there.

use super::product_read::{answers, list, role, sql};
use super::scripted_chain::{Chain, Holder, Member, PROCEDURE, Sent, State};
use super::scripted_deadlock::{Party, ScriptedDeadlock};
use super::scripted_server::{Collector, Owner, Row, Server, Wait, claims, parsed, string};
use super::shard::{self, Accepted, Samples};
use super::short_waits::{OVER_THE_LIMIT_MS, blames_nothing, seen_in};
use super::*;
use culprit_collector::clock;
use culprit_model::derived_diagnosis::{AnsweredStatementKind, DerivedAttributionStatus};
use culprit_mssql_provider::native_test_support::scripted::{
    RecordedHours,
    recorded_hours::{Query, Work},
};
use culprit_protocol::{
    CollectionStatus, DiagnosisRefusal,
    derived_diagnosis::{DerivedAnswerKind, RankedAnswer},
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

mod deadlocks;
mod hours;
mod locks;
mod pages;

const SHOP: &str = "shop";
/// Enough for the hour to be read and for its analysis.
const UNTIL_THE_HOUR_IS_READ: u64 = 600;

const CLOSES_DAYS: Query = Query {
    id: 41,
    plan: 941,
    hash: "00000000000000A1",
    sql: "UPDATE dbo.stock_days SET closed = 1 WHERE shop_id = 17",
};
const COUNTS_STOCK: Query =
    Query { id: 42, plan: 942, hash: "00000000000000B2", sql: "SELECT COUNT(*) FROM dbo.stock WHERE shop_id = 17" };
/// They share the rest of the time.
const SMALLER_ONES: [Query; 4] = [
    Query { id: 61, plan: 961, hash: "00000000000000D1", sql: "SELECT name FROM dbo.customers WHERE id = 17" },
    Query { id: 62, plan: 962, hash: "00000000000000D2", sql: "SELECT total FROM dbo.invoices WHERE id = 17" },
    Query { id: 63, plan: 963, hash: "00000000000000D3", sql: "DELETE FROM dbo.carts WHERE id = 17" },
    Query { id: 64, plan: 964, hash: "00000000000000D4", sql: "UPDATE dbo.visits SET pages = 17 WHERE id = 17" },
];
const ROW: &str = "KEY: 7:72057594047234048 (8194443284a0)";

#[derive(Default)]
struct Log(Samples);

impl ServiceReporter for Log {
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        if event.schedule == "mssql.activity" {
            return self.0.collection(event);
        }
        assert_eq!(event.status, CollectionStatus::Complete, "{}: {:?}", event.schedule, event.diagnostic);
        Ok(())
    }
    fn source_notice(&self, notice: &SourceNotice) -> Result<()> {
        self.0.source_notice(notice)
    }
    fn diagnosis_refused(&self, connection: &str, refusal: &DiagnosisRefusal, _: u64) -> Result<()> {
        panic!("{connection} has a sample without a diagnosis: {refusal:?}")
    }
    fn delivery(&self, _: Option<&DeliveryEntry>, entry: Result<DeliveryEntry>) -> Result<()> {
        entry.map(drop)
    }
}

impl Accepted for Log {
    fn accepted(&self, database: &str) -> usize {
        self.0.accepted(database)
    }
}

/// The collector works for this long, and then everything arrives.
async fn collected(server: Server, seconds: u64) -> Collector {
    let collector = Collector::new(vec![server]).await;
    works(&collector, seconds).await;
    collector
}

/// One start of the service. Another one after it is a restart.
async fn works(collector: &Collector, seconds: u64) {
    let log = Log::default();
    let time = tokio::time::sleep(Duration::from_secs(seconds));
    shard::during(&collector.runtime, &collector.config, &log, time).await;
    shard::everything_is_delivered(&collector.runtime, &collector.config, &log).await;
}

/// The first of the hours ends so many minutes from now. With three it comes long after the polls that saw the trouble.
async fn history(minutes: i64, queries: &[Query], hours: Vec<Vec<Work>>) -> RecordedHours {
    let first_ends = super::shard::minutes_before_an_hour_ends(minutes).await;
    let queries = queries.to_vec();
    RecordedHours { on_own_server: false, has_older: true, queries, first_ends, hours, shows_plans: true }
}

fn ran(query: i64, runs: i64, elapsed_ms: i64, lock_ms: i64) -> Work {
    Work { query, failed: false, runs, elapsed_ms, lock_ms }
}

fn waits_for(session: i64, behind: i64, sql: Query) -> Member {
    let state = State::WaitsFor { session: behind, kind: "LCK_M_X", resource: ROW };
    Member { session, state, command: "UPDATE", hash: Some(sql.hash), sql: sql.sql, sent: Sent::AsBatch, ms: 4_000 }
}

fn runs(session: i64, sql: Query) -> Member {
    Member {
        session,
        state: State::Runs { wait: None },
        command: "UPDATE",
        hash: Some(sql.hash),
        sql: sql.sql,
        sent: Sent::AsBatch,
        ms: 9_000,
    }
}

/// The last revision of the only incident with such a title.
async fn incident(collector: &Collector, title: &str) -> Row {
    let delivered = collector.delivered().await;
    let titles: Vec<_> = delivered.incidents.iter().map(|row| string(row, "Title").to_owned()).collect();
    let mut revisions: Vec<_> =
        delivered.incidents.into_iter().filter(|row| string(row, "Title").contains(title)).collect();
    revisions.sort_by_key(|row| string(row, "Revision").parse::<u32>().unwrap());
    let last = revisions.pop().unwrap_or_else(|| panic!("no incident is about {title}, only {titles:?}"));
    assert!(revisions.iter().all(|row| row["EpisodeId"] == last["EpisodeId"]), "one case, not several");
    last
}

/// The sessions that have this role, in the order of the answer.
fn with_role(incident: &Row, role: &str) -> Vec<String> {
    let participants = parsed(incident, "Participants");
    let has_role = |one: &&Value| super::scripted_server::roles(one).contains(&role);
    let with_role = participants.as_array().unwrap().iter().filter(has_role);
    with_role.map(|one| one["id"].as_str().unwrap().to_owned()).collect()
}

/// How much of all waits for locks in the hour the statement of the case had: its own and all of them, in milliseconds.
fn lock_waits(incident: &Row) -> Vec<(f64, f64)> {
    let shares = parsed(incident, "Shares");
    let amount = |share: &Value, name: &str| share[name].as_f64().unwrap();
    let of_one = |share: &Value| {
        assert_eq!(share["measure"], serde_json::json!({"kind": "wait", "class": "lock"}));
        (amount(share, "own"), amount(share, "whole"))
    };
    shares.as_array().unwrap().iter().map(of_one).collect()
}
