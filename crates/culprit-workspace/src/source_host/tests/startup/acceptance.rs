//! What a release has to say about eight kinds of trouble. Each of them goes the whole way: the rows of the server, the
//! collector, the archive, the tables of the warehouse and the product's own read. A test reads the answer that a person
//! gets, never a value on the way there.

use super::product_read::{
    all_said, answers, list, only_case, only_incident, opened_finding, printed, role, sql, waited,
};
use super::scripted_chain::{Chain, Holder, Member, PROCEDURE, Played, PlayedOn, Sent, State};
use super::scripted_deadlock::{Party, ScriptedDeadlock};
use super::scripted_server::{AZURE, Collector, ENTERPRISE, Owner, Row, Server, Wait, claims, parsed, string};
use super::shard::{self, Accepted, Samples};
use super::short_waits::{OVER_THE_LIMIT_MS, blames_nothing, seen_in};
use super::*;
use crate::checks_synthesis::case_reading::{Ran, TakingPart};
use chrono::{DateTime, Utc};
use culprit_collector::clock;
use culprit_core::WarehouseWindowReport;
use culprit_model::derived_diagnosis::{
    AnsweredStatementKind, DerivedAttributionStatus, DerivedClaimKind, DerivedParticipantRole as Role, DerivedUnseen,
};
use culprit_mssql_provider::native_test_support::scripted::{
    RecordedHours,
    recorded_hours::{Query, Work},
};
use culprit_protocol::{
    DiagnosisRefusal,
    derived_diagnosis::{
        DerivedAnswerKind, DerivedIncident, ListedStatements, RankedAnswer, participants::DerivedParticipantStatement,
    },
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

mod deadlocks;
mod every_trouble;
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

struct Log(Samples, IsSample);
/// Whether this read shows that the collector watches a database or a server.
type IsSample = fn(&str) -> bool;

fn is_a_poll(read: &str) -> bool {
    ["mssql.activity", "mssql.instance-activity"].contains(&read)
}

impl Default for Log {
    fn default() -> Self {
        Self(Samples::default(), is_a_poll)
    }
}

impl Log {
    /// The test says at its end which reads weren't complete.
    fn with_all_incomplete(is_sample: IsSample) -> Self {
        Self(Samples::with_all_incomplete(), is_sample)
    }
}

impl ServiceReporter for Log {
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        let may_be_refused = self.0.missing_rights.lock().unwrap().is_some() && event.refused_followup.is_some();
        // A read that this kind of server doesn't have is complete too, and has saved nothing.
        if may_be_refused || self.1(&event.schedule) && event.capture.is_some() {
            return self.0.collection(event);
        }
        self.0.is_complete(event);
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
    fn incomplete(&self) -> Vec<String> {
        self.0.incomplete()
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
    works_with(collector, seconds, &Log::default()).await;
}

async fn works_with(collector: &Collector, seconds: u64, log: &Log) {
    let hides_its_start = |server: &Server| server.runs_on.as_ref().is_some_and(|on| !on.shows_its_start);
    if collector.servers.lock().unwrap().values().any(hides_its_start) {
        // Only what needs the start or the role may be refused there, with the name of the role that shows it.
        log.0.missing_rights.lock().unwrap().get_or_insert_default();
    }
    let time = tokio::time::sleep(Duration::from_secs(seconds));
    shard::during(&collector.runtime, &collector.config, log, time).await;
    shard::everything_is_delivered(&collector.runtime, &collector.config, log).await;
    let refused = log.0.missing_rights.lock().unwrap().clone().unwrap_or_default();
    assert!(refused.iter().all(|one| one.says.contains("##MS_ServerStateReader##")), "{refused:#?}");
}

/// The first of so many hours is about to end. The collector works at the end of each one and rests in between, because an
/// idle collector takes most of the time that such a test needs. Nobody waits in any of them, so it misses nothing.
async fn works_at_the_end_of(collector: &Collector, hours: u64) {
    works_at_the_end_with(collector, hours, &Log::default()).await;
}

async fn works_at_the_end_with(collector: &Collector, hours: u64, log: &Log) {
    let start = tokio::time::Instant::now();
    for hour in 0..hours {
        tokio::time::sleep_until(start + Duration::from_secs(hour * 3_600)).await;
        works_with(collector, UNTIL_THE_HOUR_IS_READ, log).await;
    }
}

/// The first of the hours ends so many minutes from now. With three it comes long after the polls that saw the trouble.
async fn history(minutes: i64, queries: &[Query], hours: Vec<Vec<Work>>) -> RecordedHours {
    from_hour(shard::minutes_before_an_hour_ends(minutes).await, queries, hours)
}

fn from_hour(first_ends: DateTime<Utc>, queries: &[Query], hours: Vec<Vec<Work>>) -> RecordedHours {
    let queries = queries.to_vec();
    RecordedHours { on_own_server: false, has_older: true, queries, first_ends, hours, shows_plans: true }
}

fn ran(query: i64, runs: i64, elapsed_ms: i64, lock_ms: i64) -> Work {
    Work { query, failed: false, runs, elapsed_ms, lock_ms, log_bytes: None }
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

/// What the answer about one session that kept another one waiting says of a statement.
#[derive(Clone, Copy)]
struct Shown {
    status: DerivedAttributionStatus,
    kind: AnsweredStatementKind,
    sql: &'static str,
    /// How sure it is, and what stands above the SQL.
    words: [&'static str; 2],
}

impl Shown {
    /// The server showed that this statement of session 71 took the lock.
    const RESPONSIBLE: Self = Self {
        status: DerivedAttributionStatus::StatementConfirmed,
        kind: AnsweredStatementKind::Responsible,
        sql: "UPDATE dbo.stock_days SET closed = ",
        words: ["The responsible statement is known.", "This statement is responsible."],
    };
    /// Nobody knows which statement of session 71 it was, so the only one to show is that of session 72.
    const NOT_KNOWN: Self = Self {
        status: DerivedAttributionStatus::ActorOnly,
        kind: AnsweredStatementKind::Suffered,
        sql: "SELECT COUNT(*) FROM dbo.stock WHERE shop_id = ",
        words: [
            "Who is responsible is known. Which of its statements it was isn't.",
            "This statement waited, failed or was slow.",
        ],
    };
    /// One of the statements in the last batch of session 71 did it, and nobody knows which one.
    const IN_THE_LAST_BATCH: Self = Self {
        status: DerivedAttributionStatus::CandidatesOnly,
        kind: AnsweredStatementKind::SupportedBatch,
        sql: "UPDATE dbo.stock_days SET closed = ",
        words: [
            "Statements that may be responsible are known. None of them is confirmed.",
            "This batch may be responsible. Which of its statements it was isn't known.",
        ],
    };

    /// In the list, in the opened case and in the words of the command line.
    fn is_what_a_person_reads(self, pages: &[WarehouseWindowReport], of: &str) {
        const HEADLINE: &str = "Session 71 kept 1 request waiting. The longest had waited 4.0 s.";
        let (answer, case) = only_incident(pages);
        assert_eq!(answer.headline.as_deref(), Some(HEADLINE), "{of}");
        assert_eq!((answer.status, role(answer)), (self.status, Some(self.kind)), "{of}: {answer:#?}");
        let shown = sql(answer).unwrap_or_else(|| panic!("{of}: {answer:#?}"));
        assert!(shown.starts_with(self.sql) && !shown.contains("17"), "{of}: {shown}");
        assert_eq!(case.case.status, self.status, "{of}");
        assert_eq!(waited(case), [("72", "71", Some("dbo.stock_days"), Some(4_000))], "{of}");
        let [head, waiter] = ["71", "72"].map(|session| case.session(session));
        assert_eq!(head.all_roles(), [Role::HeadBlocker].into(), "{of}");
        assert_eq!(waiter.all_roles(), [Role::Affected].into(), "{of}");
        assert_eq!(head.is_responsible(), self.kind == AnsweredStatementKind::Responsible, "{of}: {head:#?}");
        assert!(!waiter.is_responsible() && !waiter.is_supported(), "{of}: {waiter:#?}");
        let printed = printed(pages);
        for said in [HEADLINE, shown].into_iter().chain(self.words) {
            assert!(printed.contains(said), "{of} doesn't say {said:?}:\n{printed}");
        }
    }
}

/// SQL Server names session 99 and shows our login nothing else of it. The case has its number and says why there is no
/// more, and nobody who waited for it is blamed.
fn names_only_the_number_of_session_99(pages: &[WarehouseWindowReport], requests: u32) -> &DerivedIncident {
    let headline = format!(
        "Session 99 kept {requests} requests waiting. The longest had waited 4.0 s. Whether it was waiting itself isn't known."
    );
    let (answer, case) = only_case(pages);
    assert_eq!(answer.headline.as_ref(), Some(&headline));
    assert_eq!(answer.status, DerivedAttributionStatus::Unestablished, "{answer:#?}");
    assert_eq!(role(answer), Some(AnsweredStatementKind::Suffered), "{answer:#?}");
    let blocker = case.only(Role::LastKnownBlocker);
    assert_eq!((blocker.id(), &blocker.unseen), ("99", &Some(DerivedUnseen::NotVisible)));
    assert!(blocker.statements.is_empty() && blocker.sightings.is_empty(), "{blocker:#?}");
    assert!(case.with(Role::HeadBlocker).is_empty(), "nobody moves up to its place: {case:#?}");
    assert_eq!(case.with(Role::Affected).len(), requests as usize);
    assert!(case.blames_no_statement() && case.case.participants.parts.is_empty(), "{case:#?}");
    let why = "No reading shows this session. The login may not see it, or the session had ended.";
    let printed = printed(pages);
    for said in [&headline, why] {
        assert!(printed.contains(said), "it doesn't say {said:?}:\n{printed}");
    }
    case
}
