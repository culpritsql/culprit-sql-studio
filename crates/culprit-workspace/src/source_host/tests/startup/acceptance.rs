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
/// The same statement under three IDs. The third one ran three times in seven hours.
const FOLDERS: &str = "INSERT INTO @folders SELECT child.id FROM dbo.folders child WHERE child.parent_id = 17";
const FOLDERS_HASH: &str = "00000000000000C3";
const EXPANDS_FOLDERS: [Query; 3] = [
    Query { id: 51, plan: 951, hash: FOLDERS_HASH, sql: FOLDERS },
    Query { id: 52, plan: 952, hash: FOLDERS_HASH, sql: FOLDERS },
    Query { id: 53, plan: 953, hash: FOLDERS_HASH, sql: FOLDERS },
];
/// They share the rest of the time.
const SMALLER_ONES: [Query; 4] = [
    Query { id: 61, plan: 961, hash: "00000000000000D1", sql: "SELECT name FROM dbo.customers WHERE id = 17" },
    Query { id: 62, plan: 962, hash: "00000000000000D2", sql: "SELECT total FROM dbo.invoices WHERE id = 17" },
    Query { id: 63, plan: 963, hash: "00000000000000D3", sql: "DELETE FROM dbo.carts WHERE id = 17" },
    Query { id: 64, plan: 964, hash: "00000000000000D4", sql: "UPDATE dbo.visits SET pages = 17 WHERE id = 17" },
];
/// By hour: the runs of the three, their time and the time of the whole database in milliseconds.
const FOLDER_HOURS: [([i64; 3], i64, i64); 7] = [
    ([9_391, 9_389, 2], 710_236, 1_246_205),
    ([7_544, 7_544, 0], 493_746, 881_254),
    ([6_512, 6_511, 1], 664_062, 1_031_863),
    ([4_392, 4_392, 0], 369_220, 601_023),
    ([3_187, 3_187, 0], 124_977, 334_106),
    ([4_732, 4_732, 0], 143_952, 337_289),
    ([6_334, 6_334, 0], 230_476, 538_327),
];
/// By hour: the runs of the update, its lock waits and those of the whole database in milliseconds.
const LOCK_HOURS: [(i64, i64, i64); 7] = [
    (1_014, 4_849, 4_955),
    (975, 6_693, 6_823),
    (723, 3_230, 3_400),
    (999, 3_605, 3_621),
    (1_210, 7_958, 8_588),
    (1_713, 5_865, 5_896),
    (1_050, 6_318, 6_367),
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

/// Six sessions that one poll saw and nobody finds again, so nobody can prove any more that the statement at the head took
/// the lock. The hour that closes later says how much of all waits for locks the same update had.
#[tokio::test(start_paused = true)]
async fn a_chain_that_is_gone_before_anybody_asks_is_one_case_with_its_head_and_the_share_of_its_update() {
    let mut server = Server::new(SHOP, vec![]);
    let members = vec![
        runs(71, CLOSES_DAYS),
        waits_for(72, 71, CLOSES_DAYS),
        waits_for(73, 72, CLOSES_DAYS),
        waits_for(74, 73, CLOSES_DAYS),
        waits_for(75, 73, CLOSES_DAYS),
        waits_for(76, 73, CLOSES_DAYS),
    ];
    server.chains = vec![Chain { seen_by: 1, members, holder: Holder::Gone, object: "dbo.stock_days" }];
    let hour = vec![ran(CLOSES_DAYS.id, 1_014, 9_000, 4_849), ran(COUNTS_STOCK.id, 100, 9_000, 106)];
    server.hours = Some(history(3, &[CLOSES_DAYS, COUNTS_STOCK], vec![hour]).await);
    let collector = collected(server, UNTIL_THE_HOUR_IS_READ).await;

    let case = incident(&collector, "Lock-wait").await;
    assert_eq!(with_role(&case, "head-blocker"), ["71"]);
    // Who waits in the middle holds up others and is held up too.
    assert_eq!(with_role(&case, "intermediate-blocker"), ["72", "73"]);
    assert_eq!(with_role(&case, "affected"), ["72", "73", "74", "75", "76"], "{case:?}");
    assert_eq!(string(&case, "AttributionStatus"), "actor-only");
    assert_eq!(lock_waits(&case), [(4_849.0, 4_955.0)], "{case:?}");
    let pages = collector.told_about(SHOP, 2).await;
    let told = answers(&pages);
    let first = told.first().and_then(|first| sql(first)).unwrap_or_default();
    assert!(first.contains("dbo.stock_days"), "{}", list(&pages));
    assert!(!format!("{pages:?}").contains("shop_id = 17"), "a value of a customer's statement");
}

/// The transaction shows whether the statement at the head can have taken the lock. Everything else is only what the
/// session ran at the time.
#[tokio::test(start_paused = true)]
async fn only_the_statement_that_took_the_lock_is_called_responsible() {
    for (holder, status) in [
        (Holder::OneStatement, "statement-confirmed"),
        (Holder::OpenTransaction, "actor-only"),
        (Holder::WentOn, "actor-only"),
        (Holder::Gone, "actor-only"),
    ] {
        let mut server = Server::new(SHOP, vec![]);
        let members = vec![runs(71, CLOSES_DAYS), waits_for(72, 71, COUNTS_STOCK)];
        server.chains = vec![Chain { seen_by: 1, members, holder, object: "dbo.stock_days" }];
        server.hours = Some(history(3, &[CLOSES_DAYS, COUNTS_STOCK], vec![]).await);
        let collector = collected(server, 300).await;

        let case = incident(&collector, "Lock-wait").await;
        assert_eq!(string(&case, "AttributionStatus"), status, "{holder:?}: {case:?}");
        let pages = collector.told_about(SHOP, 1).await;
        let told = answers(&pages);
        let [answer] = told.as_slice() else { panic!("{told:?}") };
        let is_proven = holder == Holder::OneStatement;
        assert_eq!(read_with_the_proof(&case).is_some(), is_proven, "{case:?}");
        assert!(answer.headline.as_deref().unwrap().contains("71"), "{holder:?}: {answer:?}");
        assert_eq!(role(answer) == Some(AnsweredStatementKind::Responsible), is_proven, "{holder:?}: {answer:?}");
        let shown = sql(answer).unwrap_or_else(|| panic!("{holder:?}: {answer:?}"));
        assert!(!is_proven || shown.contains("UPDATE dbo.stock_days"), "{holder:?}: {answer:?}");
    }
}

/// The follow-up in which the server said that this statement took the lock. No row of a poll shows it.
fn read_with_the_proof(incident: &Row) -> Option<String> {
    let participants = parsed(incident, "Participants");
    let statements = participants.as_array().unwrap().iter().flat_map(|one| one["statements"].as_array().unwrap());
    let proven = statements.filter(|known| known["kind"] == "responsible").collect::<Vec<_>>();
    let relations = proven.first()?["statement"]["relations"].as_array().unwrap();
    let read = relations[0]["said_in"]["capture"]["observation_id"].as_str().expect("a proof without its read");
    let polls = participants.as_array().unwrap().iter().flat_map(|one| one["sightings"].as_array().unwrap());
    for poll in polls {
        assert_ne!(poll["evidence"]["capture"]["observation_id"], read, "a poll doesn't show who took a lock");
    }
    Some(read.to_owned())
}

/// Our login may not see every session. Then the one that has the lock is known only by its number, and it still isn't
/// the fault of whoever waits for it.
#[tokio::test(start_paused = true)]
async fn a_blocker_that_we_may_not_see_keeps_its_number_and_nobody_who_waits_is_blamed() {
    let mut server = Server::new(SHOP, vec![]);
    let members = vec![waits_for(72, 99, CLOSES_DAYS), waits_for(73, 72, COUNTS_STOCK)];
    server.chains = vec![Chain { seen_by: 1, members, holder: Holder::OpenTransaction, object: "dbo.stock_days" }];
    server.hours = Some(history(3, &[CLOSES_DAYS, COUNTS_STOCK], vec![]).await);
    let collector = collected(server, 300).await;

    let case = incident(&collector, "Lock-wait").await;
    assert!(blames_nothing(&case), "{case:?}");
    assert_eq!(with_role(&case, "last-known-blocker"), ["99"], "{case:?}");
    let waits = parsed(&case, "WaitEdges");
    let of = |session: &str| waits.as_array().unwrap().iter().find(|wait| wait["waiter"] == session).unwrap().clone();
    assert_eq!([&of("72")["object"], &of("72")["elapsed_ms"]], [&serde_json::json!("dbo.stock_days"), &"4000".into()]);
    let pages = collector.told_about(SHOP, 1).await;
    let [answer] = answers(&pages)[..] else { panic!("one wait, one case") };
    assert_eq!(answer.status, DerivedAttributionStatus::Unestablished);
    assert_ne!(role(answer), Some(AnsweredStatementKind::Responsible));
    assert!(answer.headline.as_deref().unwrap().contains("99"), "{answer:?}");
}

/// Applications seldom send a statement alone. In a procedure or with parameters it is the same statement, and the answer
/// says where it stands.
#[tokio::test(start_paused = true)]
async fn a_statement_in_a_procedure_or_with_parameters_is_called_responsible_too() {
    for sent in [Sent::InProcedure, Sent::WithParameters] {
        let mut server = Server::new(SHOP, vec![]);
        let members = vec![Member { sent, ..runs(71, CLOSES_DAYS) }, waits_for(72, 71, COUNTS_STOCK)];
        server.chains = vec![Chain { seen_by: 1, members, holder: Holder::OneStatement, object: "dbo.stock_days" }];
        server.hours = Some(history(3, &[CLOSES_DAYS, COUNTS_STOCK], vec![]).await);
        let collector = collected(server, 300).await;

        let case = incident(&collector, "Lock-wait").await;
        assert_eq!(string(&case, "AttributionStatus"), "statement-confirmed", "{sent:?}: {case:?}");
        assert_eq!(string(&case, "Participants").contains(PROCEDURE), sent == Sent::InProcedure, "{case:?}");
        let pages = collector.told_about(SHOP, 1).await;
        let [answer] = answers(&pages)[..] else { panic!("one wait, one case") };
        assert_eq!(role(answer), Some(AnsweredStatementKind::Responsible), "{sent:?}: {answer:?}");
        assert!(sql(answer).unwrap().contains("UPDATE dbo.stock_days"), "{sent:?}: {answer:?}");
    }
}

/// The poll saw the blocker, and it still runs when the collector asks who it is.
#[tokio::test(start_paused = true)]
async fn a_blocker_that_still_runs_shows_its_statement_and_the_procedure_around_it() {
    let mut server = Server::new(SHOP, vec![]);
    let members = vec![Member { sent: Sent::InProcedure, ..runs(71, CLOSES_DAYS) }, waits_for(72, 71, COUNTS_STOCK)];
    server.chains = vec![Chain { seen_by: 1, members, holder: Holder::OpenTransaction, object: "dbo.stock_days" }];
    server.chains_last = true;
    server.hours = Some(history(3, &[CLOSES_DAYS, COUNTS_STOCK], vec![]).await);
    let collector = collected(server, 300).await;

    let case = incident(&collector, "Lock-wait").await;
    let participants = parsed(&case, "Participants");
    let blocker = participants.as_array().unwrap().iter().find(|one| one["id"] == "71").unwrap();
    let [known] = blocker["statements"].as_array().unwrap().as_slice() else { panic!("{blocker}") };
    let known = known["statement"].get("statement").unwrap_or(&known["statement"]);
    assert!(known["sql"]["text"].as_str().unwrap().contains("UPDATE dbo.stock_days"), "{known}");
    assert_eq!(known["code"]["content"]["name"], PROCEDURE, "{known}");
    assert_eq!(known["code"]["phase"], "running", "the statement is known, so nothing says why it isn't");
}

/// An idle session still has its lock. The server keeps its last batch, but that one can have come long after the lock.
/// Then nobody suspects it, and the answer shows the statement that waited. The batch still stands with its session.
#[tokio::test(start_paused = true)]
async fn the_last_batch_of_an_idle_session_is_only_suspected_and_only_if_its_transaction_began_in_it() {
    for (holder, status, kind, table) in [
        (Holder::LastBatch, "candidates-only", AnsweredStatementKind::SupportedBatch, "UPDATE dbo.stock_days "),
        (Holder::OpenTransaction, "actor-only", AnsweredStatementKind::Suffered, "FROM dbo.stock "),
    ] {
        let mut server = Server::new(SHOP, vec![]);
        let idle = Member { state: State::Sleeps, hash: None, ..runs(71, CLOSES_DAYS) };
        let members = vec![idle, waits_for(72, 71, COUNTS_STOCK)];
        server.chains = vec![Chain { seen_by: 1, members, holder, object: "dbo.stock_days" }];
        server.hours = Some(history(3, &[COUNTS_STOCK], vec![]).await);
        let collector = collected(server, 300).await;

        let case = incident(&collector, "Lock-wait").await;
        assert_eq!(string(&case, "AttributionStatus"), status, "{holder:?}: {case:?}");
        assert_eq!(with_role(&case, "head-blocker"), ["71"], "{holder:?}");
        let pages = collector.told_about(SHOP, 1).await;
        let [answer] = answers(&pages)[..] else { panic!("one wait, one case: {}", list(&pages)) };
        let shown =
            sql(answer).unwrap_or_else(|| panic!("{holder:?}: {answer:?}\n{:#}", parsed(&case, "Participants")));
        assert!(shown.contains(table) && !shown.contains("17"), "{holder:?}: {answer:?}");
        // The server keeps the text of the whole batch, and says of no statement in it that it took the lock.
        assert_eq!(role(answer), Some(kind), "{holder:?}: {answer:?}");
        // The archive says the same in its own columns, for whoever asks it directly.
        assert_eq!(string(&case, "Sql"), shown, "{holder:?}");
        assert_eq!(serde_json::json!(kind), string(&case, "SqlKind"), "{holder:?}: {case:?}");
        let participants = parsed(&case, "Participants");
        let idle = participants.as_array().unwrap().iter().find(|one| one["id"] == "71").unwrap();
        assert!(idle["statements"].to_string().contains("UPDATE dbo.stock_days "), "{holder:?}: {idle:#}");
    }
}

/// The statement did most of the work, and no poll ever saw it. Nobody waits, so it's no incident, but whoever asks what
/// costs most here gets it first.
#[tokio::test(start_paused = true)]
async fn a_statement_with_several_ids_is_the_first_answer_with_its_share_of_seven_hours_and_a_hypothesis() {
    let mut server = Server::new(SHOP, vec![]);
    let hours = FOLDER_HOURS.map(|(runs, family_ms, all_ms)| {
        let third_ms = runs[2] * 30;
        let first_ms = (family_ms - third_ms) / 2;
        let elapsed = [first_ms, family_ms - third_ms - first_ms, third_ms];
        let of_the_three = (0..3).map(|at| ran(EXPANDS_FOLDERS[at].id, runs[at], elapsed[at], 0));
        let rest = all_ms - family_ms;
        let others = SMALLER_ONES.iter().zip([rest / 4, rest / 4, rest / 4, rest - 3 * (rest / 4)]);
        let others = others.map(|(query, elapsed_ms)| ran(query.id, 1_000, elapsed_ms, 0));
        of_the_three.chain(others).collect::<Vec<_>>()
    });
    server.hours = Some(history(3, &[&EXPANDS_FOLDERS[..], &SMALLER_ONES].concat(), hours.into()).await);
    let until = 6 * 3_600 + UNTIL_THE_HOUR_IS_READ;
    let collector = collected(server, until).await;

    assert!(collector.delivered().await.incidents.is_empty(), "nobody waited and nothing changed");
    let pages = collector.told_about(SHOP, 8).await;
    let told = answers(&pages);
    let about = |answer: &&&RankedAnswer| sql(answer).is_some_and(|sql| sql.contains("dbo.folders"));
    let [answer] = told.iter().filter(about).collect::<Vec<_>>()[..] else { panic!("one case, not one of each ID") };
    assert_eq!(answer.kind, DerivedAnswerKind::Finding);
    assert_eq!(answer.case_id, told[0].case_id, "the worst comes first: {told:#?}");
    assert_eq!(over_day(&collector, "dbo.folders", "elapsed").await, (2_736_669.0, 4_970_067.0, 7));
}

/// What the last finding about this statement says of its work since the first hour: its own, that of all, and of how
/// many hours.
async fn over_day(collector: &Collector, text: &str, measure: &str) -> (f64, f64, u64) {
    let findings = collector.delivered().await.findings;
    let about = findings.iter().filter(|row| row["Sql"].as_str().is_some_and(|sql| sql.contains(text)));
    let shares = about.flat_map(|row| parsed(row, "SharesOverDay").as_array().unwrap().clone());
    let last = shares.filter(|share| share["measure"]["kind"] == measure).max_by_key(|share| share["periods"].as_u64());
    let last = last.unwrap_or_else(|| panic!("no finding says it of {text}: {findings:#?}"));
    (last["own"].as_f64().unwrap(), last["whole"].as_f64().unwrap(), last["periods"].as_u64().unwrap())
}

/// No poll has to see a wait for this. In every hour nearly all waits for locks were in the same update. They were short,
/// so nobody is alarmed, but whoever asks what waits here for locks gets it, with both numbers. In one hour its waits stand
/// out and in another one its time, and it stays one case.
#[tokio::test(start_paused = true)]
async fn an_update_with_nearly_all_waits_for_locks_is_found_with_its_share_of_seven_hours() {
    let mut server = Server::new(SHOP, vec![]);
    // Beside so many runs of others, nobody asks why the update runs so often.
    let hours = LOCK_HOURS.map(|(runs, own_ms, all_ms)| {
        vec![ran(CLOSES_DAYS.id, runs, own_ms + 2_000, own_ms), ran(COUNTS_STOCK.id, 50_000, 60_000, all_ms - own_ms)]
    });
    server.hours = Some(history(3, &[CLOSES_DAYS, COUNTS_STOCK], hours.into()).await);
    let collector = collected(server, 6 * 3_600 + UNTIL_THE_HOUR_IS_READ).await;

    assert!(collector.delivered().await.incidents.is_empty(), "every hour is like the one before");
    assert_eq!(over_day(&collector, "dbo.stock_days", "wait").await, (38_518.0, 39_650.0, 7));
    let pages = collector.told_about(SHOP, 8).await;
    let told = answers(&pages);
    let about = |answer: &&&RankedAnswer| sql(answer).is_some_and(|sql| sql.contains("dbo.stock_days"));
    let [answer] = told.iter().filter(about).collect::<Vec<_>>()[..] else { panic!("one case: {told:#?}") };
    // It waited for others, so it isn't called responsible.
    assert_eq!((answer.kind, role(answer)), (DerivedAnswerKind::Finding, Some(AnsweredStatementKind::Suffered)));
}

/// Many sessions want the same page for a moment, and the polls see it five times. Who waits for a page may change it
/// itself, and another object can have the page next time, so neither is blamed.
#[tokio::test(start_paused = true)]
async fn a_crowd_at_one_page_is_one_case_with_every_sample_and_blames_nobody_who_waits() {
    let page = "7:1:4144";
    let crowd = |readers: i64, writers: i64| {
        let kinds = [("PAGELATCH_SH", readers), ("PAGELATCH_EX", writers)];
        let kinds = kinds.into_iter().flat_map(|(kind, count)| std::iter::repeat_n(kind, count as usize));
        let wait = |(at, kind): (usize, &'static str)| Wait {
            session: 201 + at as i64,
            kind,
            page,
            ms: OVER_THE_LIMIT_MS,
            has_statement: true,
            owner: Owner::Nobody,
        };
        kinds.enumerate().map(wait).collect::<Vec<_>>()
    };
    let polls = vec![crowd(11, 7), vec![], crowd(3, 2), crowd(4, 1), vec![], crowd(0, 4), crowd(2, 2)];
    let collector = collected(Server::new(SHOP, polls), UNTIL_THE_HOUR_IS_READ).await;

    let case = incident(&collector, "Page-wait").await;
    let said = claims(&case);
    assert!(said.contains(&seen_in(5, 7, 18)), "{said}");
    assert!(said.contains("In all of these samples together, 36 requests waited for it."), "{said}");
    let shared = parsed(&case, "SharedWaits");
    let first = &shared[0];
    let waited_for = &first["waited_for"];
    assert_eq!(
        (&waited_for["kind"], &waited_for["data"]["native"]["id"]),
        (&"resource".into(), &page.into()),
        "{shared:#}"
    );
    let by_type = first["by_type"].as_array().unwrap().iter();
    let by_type = by_type.map(|one| (one["wait_type"].as_str().unwrap(), one["waiters"].as_u64().unwrap()));
    assert_eq!(by_type.collect::<BTreeMap<_, _>>(), [("PAGELATCH_EX", 7), ("PAGELATCH_SH", 11)].into());
    assert!(blames_nothing(&case), "{case:?}");
    let pages = collector.told_about(SHOP, 1).await;
    let [answer] = answers(&pages)[..] else { panic!("one page, one case") };
    assert_eq!(answer.status, DerivedAttributionStatus::Unestablished);
}

/// Each one held what the other one wanted. That SQL Server ended one of them says nothing about whose fault it was.
#[tokio::test(start_paused = true)]
async fn a_deadlock_names_both_statements_and_both_locks_and_blames_nobody_for_being_ended() {
    let mut server = Server::new(SHOP, vec![]);
    let [_, _, _, visits] = SMALLER_ONES;
    let party = |session, query: Query, row| Party { session, hash: query.hash, sql: query.sql, sent: None, row };
    server.deadlocks = Some(vec![ScriptedDeadlock {
        at: clock::now() + chrono::TimeDelta::seconds(20),
        object: "dbo.stock_days",
        parties: [party(81, visits, "8194443284a0"), party(82, CLOSES_DAYS, "61a06abd401c")],
    }]);
    let collector = collected(server, UNTIL_THE_HOUR_IS_READ).await;

    let case = incident(&collector, "Deadlock").await;
    let participants = parsed(&case, "Participants");
    let participants = participants.as_array().unwrap();
    assert_eq!(participants.len(), 2, "{participants:#?}");
    for (session, table) in [("81", "dbo.visits"), ("82", "dbo.stock_days")] {
        let one = participants.iter().find(|one| one["id"] == session).unwrap();
        assert!(one["statements"].to_string().contains(table), "{one:#?}");
    }
    let waits = parsed(&case, "WaitEdges");
    assert_eq!(waits.as_array().unwrap().len(), 2, "each one waits for the other: {waits:#?}");
    let pages = collector.told_about(SHOP, 1).await;
    let told = answers(&pages);
    let [answer] = told.as_slice() else { panic!("{told:?}") };
    assert_eq!(answer.kind, DerivedAnswerKind::Incident);
}

/// Each deadlock is an incident of its own, and it says how often the same one happened that day. From the third one on, one
/// finding calls it a pattern and links all of them.
#[tokio::test(start_paused = true)]
async fn a_deadlock_that_comes_back_is_an_incident_each_time_and_one_finding_with_its_real_number() {
    let mut server = Server::new(SHOP, vec![]);
    let [_, _, _, visits] = SMALLER_ONES;
    let party = |session, query: Query, row| Party { session, hash: query.hash, sql: query.sql, sent: None, row };
    let start = clock::now();
    let deadlock = |seconds| ScriptedDeadlock {
        at: start + chrono::TimeDelta::seconds(seconds),
        object: "dbo.stock_days",
        parties: [party(81, visits, "8194443284a0"), party(82, CLOSES_DAYS, "61a06abd401c")],
    };
    server.deadlocks = Some([20, 200, 380].map(deadlock).into());
    let collector = collected(server, UNTIL_THE_HOUR_IS_READ).await;

    let delivered = collector.delivered().await;
    // Every revision of an incident says the same number, and of the first one nobody knew another.
    let mut said = BTreeMap::<&str, BTreeSet<Option<usize>>>::new();
    for revision in &delivered.incidents {
        assert!(string(revision, "Title").contains("Deadlock"), "{revision:?}");
        let claims = claims(revision);
        let sentence =
            |n: &usize| format!("The same deadlock happened at least {n} times in 24 hours, including this one.");
        let times = (1..=4).find(|n| claims.contains(&sentence(n)));
        assert_eq!(times.is_some(), claims.contains("The same deadlock happened"), "{claims}");
        said.entry(string(revision, "EpisodeId")).or_default().insert(times);
    }
    let mut numbers: Vec<_> = said.values().cloned().collect();
    numbers.sort_unstable();
    assert_eq!(numbers, [None, Some(2), Some(3)].map(|times| BTreeSet::from([times])), "{said:#?}");

    let patterns: Vec<&Row> = delivered.findings.iter().filter(|row| string(row, "CheckId") == "deadlocks").collect();
    assert!(!patterns.is_empty(), "nobody says that it comes back");
    for pattern in patterns {
        let linked: BTreeSet<String> =
            serde_json::from_value(parsed(pattern, "Details")["finding"]["facts"]["incidents"].clone()).unwrap();
        assert_eq!(linked, said.keys().map(|id| (*id).to_owned()).collect(), "{pattern:?}");
        assert!(string(pattern, "Title").contains('3') || string(pattern, "Summary").contains('3'), "{pattern:?}");
    }
    let pages = collector.told_about(SHOP, 1).await;
    let told = answers(&pages);
    let findings = told.iter().filter(|answer| answer.kind == DerivedAnswerKind::Finding).count();
    assert_eq!((told.len(), findings), (4, 1), "{}", list(&pages));
}

/// Long statements are normal, and of a statement in a batch the graph often has only the hash. The answer still has both
/// of them: the long one whole, and the other one with its hash, until the read of the hour brings its text.
#[tokio::test(start_paused = true)]
async fn a_deadlock_has_the_whole_long_statement_and_gets_the_text_that_its_graph_lacks_from_the_query_history() {
    let columns: Vec<_> = (0..400).map(|column| format!("pages_{column} = 98765")).collect();
    let long: &str = format!("UPDATE dbo.visits SET {} WHERE id = 98765", columns.join(", ")).leak();
    let mut server = Server::new(SHOP, vec![]);
    server.deadlocks = Some(vec![ScriptedDeadlock {
        at: clock::now() + chrono::TimeDelta::seconds(20),
        object: "dbo.stock_days",
        parties: [
            Party { session: 81, hash: SMALLER_ONES[3].hash, sql: long, sent: None, row: "8194443284a0" },
            Party {
                session: 82,
                hash: CLOSES_DAYS.hash,
                sql: CLOSES_DAYS.sql,
                sent: Some("EXECUTE dbo.close_shop @shop = 17"),
                row: "61a06abd401c",
            },
        ],
    }]);
    server.hours = Some(history(3, &[CLOSES_DAYS], vec![vec![ran(CLOSES_DAYS.id, 10, 900, 0)]]).await);
    let collector = collected(server, 60).await;
    let shown = |case: &Row, session: &str| {
        let participants = parsed(case, "Participants");
        let one = participants.as_array().unwrap().iter().find(|one| one["id"] == session).unwrap().clone();
        let [statement] = one["statements"].as_array().unwrap().as_slice() else { panic!("{one:#?}") };
        statement["statement"].clone()
    };
    let before = incident(&collector, "Deadlock").await;
    let [whole, unnamed] = ["81", "82"].map(|session| shown(&before, session));
    let text = whole["sql"]["text"].as_str().unwrap();
    assert!(text.len() > 4_096 && text.contains("pages_399 = ") && text.contains("WHERE id = "), "{text}");
    assert!(!text.contains("98765"), "{text}");
    assert_eq!(unnamed["query_hash"], CLOSES_DAYS.hash);
    assert!(unnamed["sql"]["text"].is_null(), "the batch isn't the statement: {unnamed:#?}");
    let batch = unnamed["code"].to_string();
    assert!(batch.contains("dbo.close_shop") && !batch.contains("17"), "{batch}");
    assert_eq!(parsed(&before, "WaitEdges").as_array().unwrap().len(), 2);

    works(&collector, UNTIL_THE_HOUR_IS_READ).await;
    let after = incident(&collector, "Deadlock").await;
    let [still, named] = ["81", "82"].map(|session| shown(&after, session));
    assert_eq!(still["sql"], whole["sql"]);
    let text = named["sql"]["text"].as_str().unwrap();
    assert!(text.contains("UPDATE dbo.stock_days SET closed = ") && !text.contains("17"), "{text}");
    assert_eq!((&named["query_hash"], &named["code"]), (&unnamed["query_hash"], &unnamed["code"]));
    assert!(named["history"].to_string().contains("\"41\""), "the row that has the text: {named:#?}");
}

/// A session waits for another one that is just committing, and that one waits for the log itself. Both are shown. One
/// look can't say that the storage is slow.
#[tokio::test(start_paused = true)]
async fn a_session_that_waits_for_a_commit_shows_the_commit_and_what_that_waits_for() {
    let mut server = Server::new(SHOP, vec![]);
    let commits = Member {
        session: 71,
        state: State::Runs { wait: Some("WRITELOG") },
        command: "COMMIT TRANSACTION",
        hash: None,
        sql: "COMMIT TRANSACTION",
        sent: Sent::AsBatch,
        ms: 9_000,
    };
    let waits = Member {
        command: "EXECUTE",
        hash: None,
        sql: "EXECUTE dbo.book_order @id = 17",
        ..waits_for(72, 71, COUNTS_STOCK)
    };
    let members = vec![commits, waits];
    server.chains = vec![Chain { seen_by: 1, members, holder: Holder::Gone, object: "dbo.orders" }];
    server.hours = Some(history(3, &[COUNTS_STOCK], vec![]).await);
    let collector = collected(server, 150).await;

    let case = incident(&collector, "Lock-wait").await;
    let participants = parsed(&case, "Participants");
    let of = |session: &str| participants.as_array().unwrap().iter().find(|one| one["id"] == session).unwrap();
    let commits = of("71").to_string();
    assert!(commits.contains("WRITELOG") && commits.contains("COMMIT TRANSACTION"), "{commits}");
    let [called] = of("72")["statements"].as_array().unwrap().as_slice() else { panic!("{}", of("72")) };
    let called = called["statement"]["sql"]["text"].as_str().unwrap();
    assert!(called.contains("dbo.book_order") && !called.contains("17"), "{called}");
    assert_eq!(parsed(&case, "ResponsibleParts"), serde_json::json!([]), "one look shows no slow storage");
    assert_eq!(string(&case, "AttributionStatus"), "actor-only");
}

/// The answer is out before the hour closes. Then the first capture is gone from the collector, the service restarts,
/// the hour comes, comes again with other numbers, and its plan comes last. It stays one case that keeps its statement,
/// and each change adds one revision.
#[tokio::test(start_paused = true)]
async fn late_numbers_a_correction_and_a_late_plan_improve_the_same_case_once_each() {
    let mut server = Server::new(SHOP, vec![]);
    let members = vec![runs(71, CLOSES_DAYS), waits_for(72, 71, COUNTS_STOCK)];
    server.chains = vec![Chain { seen_by: 1, members, holder: Holder::OneStatement, object: "dbo.stock_days" }];
    let work = |lock_ms| {
        let others = ran(COUNTS_STOCK.id, 100, 9_000, 106);
        vec![ran(CLOSES_DAYS.id, 1_014, 9_000, lock_ms), others]
    };
    let mut hours = history(59, &[CLOSES_DAYS, COUNTS_STOCK], vec![work(4_000)]).await;
    hours.shows_plans = false;
    let closes = hours.first_ends;
    server.hours = Some(hours);
    let collector = collected(server, 150).await;
    let left_until = |after: i64| {
        let left = closes + chrono::TimeDelta::seconds(after) - clock::now();
        u64::try_from(left.num_seconds()).expect("the step before this one took longer")
    };

    let first = incident(&collector, "Lock-wait").await;
    assert_eq!(string(&first, "AttributionStatus"), "statement-confirmed");
    assert!(lock_waits(&first).is_empty(), "the hour is still open");
    assert!(collector.local_polls().await.is_empty(), "the collector has let go of the first capture");

    works(&collector, left_until(600)).await;
    let with_the_hour = incident(&collector, "Lock-wait").await;
    collector.servers.lock().unwrap().get_mut(SHOP).unwrap().hours.as_mut().unwrap().hours[0] = work(4_849);
    // Until everything of a step has arrived, a quarter of an hour goes by.
    works(&collector, left_until(2_700)).await;
    let corrected = incident(&collector, "Lock-wait").await;
    collector.servers.lock().unwrap().get_mut(SHOP).unwrap().hours.as_mut().unwrap().shows_plans = true;
    works(&collector, 3_600).await;
    let with_the_plan = incident(&collector, "Lock-wait").await;

    let all = [&first, &with_the_hour, &corrected, &with_the_plan];
    for next in all {
        assert_eq!(next["EpisodeId"], first["EpisodeId"], "one case");
        assert_eq!(string(next, "AttributionStatus"), "statement-confirmed");
        assert!(string(next, "Participants").contains("UPDATE dbo.stock_days"), "{next:?}");
    }
    let [open, closed, right] = [vec![], vec![(4_000.0, 4_106.0)], vec![(4_849.0, 4_955.0)]];
    assert_eq!(all.map(lock_waits), [open, closed, right.clone(), right], "a correction replaces the numbers");
    let revisions = all.map(|row| string(row, "Revision").parse::<u32>().unwrap());
    assert!(revisions.is_sorted(), "{revisions:?}");
}
