use super::super::fixture::{asked, lookup_of, owner, reader, replies, waiter};
use super::super::{BlockingRead, RecordedWork};
use super::*;
use crate::activity::blocking::BlockingLookup;
use crate::activity::reads::visibility::MISSING_RIGHT_ERRORS;
use crate::request_work::lock_proof::recorded::{recorded, row};
use crate::row::{NativeRow, Val, replace};
use crate::session::{ReadError, ReadResult, scripted::refusal};
use culprit_model::ErrorCode;
use culprit_protocol::{CollectionBudget, SourceShutdown};
use serde_json::{Value, json};

const ROW: &str = "KEY: 5:72057594047234048 (8194443284a0)";

fn waiting(session: i64, blocker: i64, wait_type: &str, resource: Option<&str>) -> NativeRow {
    let resource = resource.map_or(Val::Null, |resource| Val::Text(resource.into()));
    replace(
        &waiter(),
        &[
            ("session_id", Val::Int(session)),
            ("blocking_session_id", Val::Int(blocker)),
            ("wait_type", Val::Text(wait_type.into())),
            ("wait_resource", resource),
        ],
    )
}

fn running(session: i64) -> NativeRow {
    replace(
        &waiter(),
        &[
            ("session_id", Val::Int(session)),
            ("blocking_session_id", Val::Int(0)),
            ("blocker_generation", Val::Null),
            ("wait_type", Val::Null),
            ("wait_ms", Val::Null),
        ],
    )
}

async fn ends(sessions: Vec<NativeRow>) -> Vec<ChainEnd> {
    ChainEnd::all_in(&asked(sessions).await)
}

/// Nothing here needs SQL Server.
async fn without_a_query(sessions: Vec<NativeRow>) -> Vec<ChainAnswer> {
    let mut reader = reader(vec![], CollectionBudget::default());
    let mut answers = Vec::new();
    reader.find_lock_takers(&ends(sessions).await, None, &mut answers).await.unwrap();
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    answers
}

/// The whole follow-up, in which every session of the poll is gone and SQL Server still knows the texts.
async fn follow_up(sessions: Vec<NativeRow>, last: Vec<ReadResult<Vec<NativeRow>>>) -> (BlockingRead, u32) {
    let asked = asked(sessions.clone()).await;
    let lookup = BlockingLookup {
        recorded: asked.iter().filter_map(RecordedWork::of).collect(),
        ends: ChainEnd::all_in(&asked),
        ..lookup_of(sessions[0].clone()).await
    };
    let mut values = replies(vec![], false, false);
    values.extend(last);
    let mut current = reader(values, CollectionBudget::default());
    let read = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
    (read, current.query_count())
}

fn lock_of<'a>(answers: &'a [ChainAnswer], session: &str) -> Option<&'a LockTaker> {
    answers.iter().find(|answer| answer.key.session.id == session)?.lock.as_ref()
}

fn held_by<'a>(answers: &'a [ChainAnswer], session: &str) -> Option<&'a HeldLock> {
    answers.iter().find(|answer| answer.key.session.id == session)?.held.as_ref()
}

/// A recorded look at the transaction that the sessions here have open.
fn look(case: &str, change: impl FnOnce(&mut Value)) -> NativeRow {
    let mut line = recorded(case);
    line["locks"][0]["owner_id"] = json!("123");
    change(&mut line);
    row(0, &line)
}

#[tokio::test]
async fn only_a_session_that_waits_for_nobody_and_holds_up_others_is_the_end_of_a_chain() {
    let chain =
        vec![waiting(42, 44, "LCK_M_X", Some(ROW)), waiting(44, 55, "LCK_M_X", Some(ROW)), owner(), running(60)];
    let found = ends(chain).await;
    let [end] = found.as_slice() else { panic!("{found:?}") };
    assert_eq!(end.asked.key.session.id, "55");
    assert!(end.head.is_ok());
    let on_a_page = waiting(42, 55, "PAGELATCH_EX", Some("5:1:128"));
    assert!(ends(vec![on_a_page, owner()]).await.is_empty(), "it waits for no lock");
}

#[tokio::test]
async fn a_lock_that_nobody_tried_is_named_only_by_a_word_of_the_server() {
    let untested = |kind: &str| DerivedUnproven::UntestedLock { native_kind: kind.into() };
    for (wait_type, resource, reason) in [
        ("LCK_M_X", Some("METADATA: database_id = 5 STATS(object_id = 77)"), untested("METADATA")),
        ("LCK_M_NEW", Some(ROW), untested("LCK_M_NEW")),
        ("LCK_M_X", Some("APPLICATION: 5:0:[nightlybilling]:(a1b2c3d4)"), DerivedUnproven::NotOfTheStatement),
        ("LCK_M_X", Some("nightlybilling: 5:1"), DerivedUnproven::AnswerIncomplete),
        ("LCK_M_X", None, DerivedUnproven::AnswerIncomplete),
    ] {
        let answers = without_a_query(vec![waiting(42, 55, wait_type, resource), owner()]).await;
        assert_eq!(lock_of(&answers, "55"), Some(&LockTaker::Unknown { reason }), "{resource:?}");
        assert!(!answers[0].is_known());
    }
}

#[tokio::test]
async fn the_waiter_whose_lock_can_be_judged_counts() {
    let hard = waiting(42, 55, "LCK_M_X", Some("METADATA: database_id = 5 STATS(object_id = 77)"));
    let found = ends(vec![hard, waiting(43, 55, "LCK_M_S", Some(ROW)), owner()]).await;
    assert!(found[0].head.is_ok(), "{found:?}");
}

#[tokio::test]
async fn a_chain_that_is_gone_still_says_that_the_last_request_of_the_idle_session_took_the_lock() {
    let sessions = vec![waiting(42, 55, "LCK_M_X", Some(ROW)), owner()];
    let (read, queries) = follow_up(sessions, vec![Ok(vec![]), Ok(vec![look("8v", |_| {})])]).await;
    let taker = LockTaker::LastRequest { basis: DerivedLockBasis::ServerListed };
    assert_eq!(lock_of(&read.answers, "55"), Some(&taker));
    assert_eq!(lock_of(&read.answers, "42"), None, "it waits itself");
    assert_eq!(queries, 11, "one query for the texts and one for the lock");
}

/// The session is the right one, but it has gone on. Nothing that it runs now took the lock that the poll saw.
#[tokio::test]
async fn a_session_that_has_gone_on_proves_nothing() {
    let sessions = vec![waiting(42, 55, "LCK_M_X", Some(ROW)), running(55)];
    for (still_runs, taker) in [
        (true, LockTaker::Statement { basis: DerivedLockBasis::ServerListed }),
        (false, LockTaker::Unknown { reason: DerivedUnproven::StatementChanged }),
    ] {
        let look = look("1a", |line| line["look"]["still_runs"] = json!(still_runs));
        let (read, _) = follow_up(sessions.clone(), vec![Ok(vec![]), Ok(vec![look])]).await;
        assert_eq!(lock_of(&read.answers, "55"), Some(&taker));
        let held = held_by(&read.answers, "55").unwrap();
        assert_eq!((held.seen_at.as_str(), held.transaction.as_str()), ("2026-11-13T11:00:01.123456700Z", "123"));
        assert_eq!(
            held.resource.native.for_the_server(),
            Some(ROW),
            "the transaction still has the lock in both cases"
        );
    }
}

/// Both leave the statement open, but only one of them says that the lock isn't this statement's.
#[tokio::test]
async fn a_statement_that_another_one_started_has_a_reason_of_its_own() {
    let sessions = vec![waiting(42, 55, "LCK_M_X", Some(ROW)), running(55)];
    for (look, reason) in [
        (look("1a", |line| line["look"]["nest_level"] = json!(3)), DerivedUnproven::InsideAnotherStatement),
        (look("1a", |line| line["locks"][0]["owner"] = json!("CURSOR")), DerivedUnproven::NotOfTheStatement),
    ] {
        let (read, _) = follow_up(sessions.clone(), vec![Ok(vec![]), Ok(vec![look])]).await;
        assert_eq!(lock_of(&read.answers, "55"), Some(&LockTaker::Unknown { reason }));
    }
}

/// The session has begun another transaction, so what it has now says nothing about the lock that the poll saw.
#[tokio::test]
async fn a_lock_of_another_transaction_is_never_taken_for_the_one_of_the_poll() {
    let sessions = vec![waiting(42, 55, "LCK_M_X", Some(ROW)), running(55)];
    let look = look("1a", |line| {
        line["look"]["still_runs"] = json!(false);
        line["locks"][0]["owner_id"] = json!("124");
    });
    let (read, _) = follow_up(sessions, vec![Ok(vec![]), Ok(vec![look])]).await;
    let taker = LockTaker::Unknown { reason: DerivedUnproven::StatementChanged };
    assert_eq!((lock_of(&read.answers, "55"), held_by(&read.answers, "55")), (Some(&taker), None));
}

#[tokio::test]
async fn a_right_that_is_missing_has_the_name_that_each_platform_gives_it() {
    let hidden = look("1a", |line| {
        line["look"]["list"] = json!("refused");
        line["look"]["all_visible"] = json!(false);
        line["look"]["requests"] = Value::Null;
    });
    let sessions = vec![waiting(42, 55, "LCK_M_X", Some(ROW)), running(55)];
    let (read, _) = follow_up(sessions, vec![Ok(vec![]), Ok(vec![hidden])]).await;
    let refusal = SourceRefusal::missing_right(rights::SERVER_STATE.named);
    let reason = DerivedUnproven::Refused { refusal };
    assert_eq!(lock_of(&read.answers, "55"), Some(&LockTaker::Unknown { reason }));
}

/// Here a login has rights on its own database only. Microsoft asks for a role on the server before it shows locks.
/// Whatever SQL Server shows without that role is used, and the rest has the name of the role.
#[tokio::test]
async fn in_an_elastic_pool_only_what_is_hidden_is_missing() {
    let in_a_pool = |case: &str, list: &str| {
        look(case, |line| {
            line["look"]["list"] = json!(list);
            line["look"]["all_visible"] = json!(false);
            line["has_service_broker"] = json!(false);
            for hidden in ["event_type", "sent_as_such"] {
                line["look"][hidden] = Value::Null;
            }
            line["started"] = json!("not-asked");
            if list == "refused" {
                line["locks"] = json!([]);
                line["look"]["named_as_blocker"] = json!(true);
            }
        })
    };
    let taker = async |blocker: NativeRow, look| {
        let sessions = vec![waiting(42, 55, "LCK_M_X", Some(ROW)), blocker];
        let (read, _) = follow_up(sessions, vec![Ok(vec![]), Ok(vec![look])]).await;
        assert_eq!(read.missing, [], "the question itself was answered");
        lock_of(&read.answers, "55").cloned().unwrap()
    };
    let listed = DerivedLockBasis::ServerListed;
    assert_eq!(taker(running(55), in_a_pool("1a", "read")).await, LockTaker::Statement { basis: listed });
    assert_eq!(taker(running(55), in_a_pool("1a", "refused")).await, LockTaker::ProbablyStatement);
    assert_eq!(taker(owner(), in_a_pool("8v", "read")).await, LockTaker::LastRequest { basis: listed });
    let LockTaker::Unknown { reason: DerivedUnproven::Refused { refusal } } =
        taker(owner(), in_a_pool("8v", "refused")).await
    else {
        panic!("an idle session")
    };
    let (_, right) = refusal.labels();
    assert!(right.contains("##MS_ServerStateReader## (Azure SQL elastic pool"), "{right}");
}

/// What a server says that refuses this view. The refusal ends the statement, unless a TRY of the statement catches it.
fn refusing(view: &str, answer: NativeRow) -> ReadResult<Vec<NativeRow>> {
    let sql = proof::sql::query();
    let (before, after) = sql.split_once(view).unwrap();
    let is_tried = before.rfind("BEGIN TRY") > before.rfind("END TRY");
    let caught = after.split_once("BEGIN CATCH").and_then(|(_, caught)| caught.split_once("END CATCH")).unwrap().0;
    let is_caught = is_tried && caught.contains(&format!("IF ERROR_NUMBER() NOT IN({MISSING_RIGHT_ERRORS}) THROW;"));
    if is_caught { Ok(vec![answer]) } else { Err(refusal(ErrorCode::PermissionDenied, 300)) }
}

/// SQL Server returns no cursors to a login without the right, and no error. Nobody knows what Azure SQL Database does. The
/// statement asks for them only if the list of locks was refused.
#[tokio::test]
async fn a_server_that_refuses_the_cursors_still_says_what_is_known_without_them() {
    let answer = |case: &str| {
        let answer = look(case, |line| {
            line["locks"] = json!([]);
            line["look"]["list"] = json!("refused");
            line["look"]["all_visible"] = json!(false);
            line["look"]["named_as_blocker"] = json!(true);
            line["look"]["cursors"] = Value::Null;
        });
        refusing("sys.dm_exec_cursors", answer)
    };
    let refusal = SourceRefusal::missing_right(rights::SERVER_STATE.named);
    let reason = DerivedUnproven::Refused { refusal };
    for (blocker, case, taker) in
        [(running(55), "1a", LockTaker::ProbablyStatement), (owner(), "8v", LockTaker::Unknown { reason })]
    {
        let sessions = vec![waiting(42, 55, "LCK_M_X", Some(ROW)), blocker];
        let (read, _) = follow_up(sessions, vec![Ok(vec![]), answer(case)]).await;
        assert_eq!((read.missing, lock_of(&read.answers, "55")), (vec![], Some(&taker)), "{case}");
    }
}

#[tokio::test]
async fn a_stop_leaves_the_lock_open_and_keeps_what_was_read_before() {
    let late = || Err(ReadError::Stopped(CollectionStop::TimedOut));
    let sessions = vec![waiting(42, 55, "LCK_M_X", Some(ROW)), owner()];
    for (last, asked) in [(vec![late()], 10), (vec![Ok(vec![]), late()], 11)] {
        let (read, queries) = follow_up(sessions.clone(), last).await;
        let reason = DerivedUnproven::ReadStopped { stop: CollectionStop::TimedOut };
        assert_eq!(lock_of(&read.answers, "55"), Some(&LockTaker::Unknown { reason }));
        assert_eq!((read.answers.len(), queries), (2, asked));
    }
}
