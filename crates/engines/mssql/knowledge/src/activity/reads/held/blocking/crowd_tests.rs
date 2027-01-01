//! The chain on a busy server, where a poll can't show everybody.
use super::fixture::{SESSIONS, native_lookup, owner, reader, replies, waiter};
use super::*;
use crate::activity::reads::held::fixture::census_row;
use crate::activity::reads::held::page_targets::fixture::participant;
use crate::activity::reads::roster::{self, fixture::position};
use crate::rights;
use crate::row::{NativeRow, Val, replace};
use crate::sql_parameter::SqlParameter;
use culprit_model::{ActivityScopeBasis, coverage::UnreadAnswer, error::SourceRefusal};
use culprit_protocol::activity::{TransactionWaitOwner, UnknownWaitOwner};

/// The first of so many connections that nobody uses at the moment. That is more than a follow-up reads.
const POOL: i64 = 1000;
const POOLED: i64 = 600;

fn pool() -> Vec<NativeRow> {
    (POOL..POOL + POOLED).map(|id| census_row(id, None, "sleeping")).collect()
}

/// A request that waits for this session, and since when.
fn waits(session: i64, blocker: i64, wait_ms: i64) -> NativeRow {
    let own = [("session_id", session), ("blocking_session_id", blocker), ("wait_ms", wait_ms)];
    replace(&waiter(), &own.map(|(name, value)| (name, Val::Int(value))))
}

fn with(rows: &[NativeRow], others: Vec<NativeRow>) -> Vec<NativeRow> {
    rows.iter().cloned().chain(others).collect()
}

/// Whom the follow-up asked about, and what it answers.
struct Seen {
    asked: Vec<i64>,
    read: BlockingRead,
}

impl Seen {
    fn sessions(&self) -> Vec<&str> {
        let mut sessions: Vec<_> = self.read.frame.rows.iter().map(|row| row.key.session.id.as_str()).collect();
        sessions.sort_unstable();
        sessions
    }

    fn row(&self, session: &str) -> &MssqlActivityPoint {
        self.read.frame.rows.iter().find(|row| row.key.session.id == session).unwrap()
    }
}

/// The follow-up about session 42. The first statement lists everybody, and the second one finds `by_now`, of whom the
/// `chain` ends up in the answer.
async fn follow_up(everybody: &[NativeRow], by_now: &[NativeRow], chain: &[NativeRow], most: u32) -> Result<Seen> {
    follow_up_from(roster::fixture::of(everybody), by_now, chain, most).await
}

async fn follow_up_from(list: NativeRow, by_now: &[NativeRow], chain: &[NativeRow], most: u32) -> Result<Seen> {
    let mut values = replies(by_now.to_vec(), !chain.is_empty(), !chain.is_empty());
    if !chain.is_empty() {
        values[SESSIONS + 1] = Ok(vec![participant(position(chain, "42"), &waiter())]);
    }
    values.insert(SESSIONS, Ok(vec![list]));
    let mut budget = crate::activity::reads::held::telemetry::participants::blocking_budget(&CollectionBudget {
        max_queries: u32::MAX,
        ..Default::default()
    });
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(most);
    let mut current = reader(values, budget);
    let read = current.capture_focused_blocking_with_profile(&native_lookup().await, None).await?;
    let [.., SqlParameter::Text(whom), SqlParameter::Text(_)] = &current.session().calls[SESSIONS + 1].parameters[..]
    else {
        panic!("the second statement names the sessions")
    };
    let asked = whom.bytes().zip(1..).filter(|(wanted, _)| *wanted == b'1').map(|(_, session)| session).collect();
    Ok(Seen { asked, read })
}

const MOST: u32 = u32::MAX;

#[tokio::test]
async fn a_full_pool_of_idle_connections_neither_hides_the_chain_nor_costs_anything() {
    let chain = [waiter(), owner()];
    let seen = follow_up(&with(&chain, pool()), &chain, &chain, MOST).await.unwrap();
    assert_eq!((&seen.asked[..], &seen.sessions()[..]), (&[42, 55][..], &["42", "55"][..]));
    assert_eq!(seen.read.outcome.binding, FocusedRequestBinding::Matched);
    assert_eq!(seen.read.closure.status, BlockingClosureStatus::Observed);
    assert_eq!(seen.read.request_end, BlockingRequestState::SameStatement);
    let snapshot = &seen.read.frame.snapshot;
    assert_eq!((snapshot.native_rows, snapshot.coverage.stopped), (POOLED as u32 + 2, None));
}

/// In an elastic pool a login with rights on its own database only sees the sessions and not their transactions.
#[tokio::test]
async fn a_chain_without_its_transactions_names_the_blocker_and_the_right_that_shows_them() {
    let chain = [waiter(), owner()];
    let list = roster::fixture::of(&chain);
    let hidden = roster::fixture::without_transactions(&list);
    let refused = UnreadAnswer::Refused(Box::new(SourceRefusal::missing_right(rights::SERVER_STATE.named)));
    for (list, unread) in [(list, None), (hidden, Some(refused))] {
        let read = follow_up_from(list, &chain, &chain, MOST).await.unwrap().read;
        assert_eq!(read.closure.status, BlockingClosureStatus::Observed);
        let coverage = &read.frame.snapshot.coverage;
        assert_eq!((coverage.records, &coverage.unread_transactions), (2, &unread));
        let blocker = read.frame.rows.iter().find(|row| row.key.session.id == "55").unwrap();
        assert_eq!(blocker.transaction_age_ms.is_none(), unread.is_some());
    }
}

/// Whoever is at the head of a chain has to be named, whatever else it does.
#[tokio::test]
async fn the_head_of_the_chain_is_read_whatever_it_does() {
    use ActivityScopeBasis::{BlockingReference, SessionDatabase, TransactionDatabase};
    let nothing_open = [("open_transaction_count", Val::Int(0)), ("transaction_id", Val::Null)];
    let ended = replace(&owner(), &nothing_open);
    let elsewhere = replace(&ended, &[("scope_basis", Val::Int(4))]);
    let runs = ["request_id", "request_generation", "state"].map(|name| (name, waiter().get(name).unwrap().clone()));
    let runs_elsewhere =
        replace(&replace(&ended, &runs), &[("scope_basis", Val::Int(6)), ("no_current_request", Val::Int(0))]);
    let runs_elsewhere = with_database(&runs_elsewhere, 9);
    for (what, listed, by_now, scope) in [
        ("idle in its transaction", owner(), owner(), TransactionDatabase),
        ("its request has ended, and it has nothing open", ended.clone(), ended.clone(), SessionDatabase),
        ("idle in another database", elsewhere.clone(), elsewhere, BlockingReference),
        ("works in another database", runs_elsewhere, ended, BlockingReference),
    ] {
        let chain = [waiter(), by_now];
        let seen = follow_up(&with(&[waiter(), listed], pool()), &chain, &chain, MOST).await.unwrap();
        assert_eq!((&seen.asked[..], &seen.sessions()[..]), (&[42, 55][..], &["42", "55"][..]), "{what}");
        assert_eq!(seen.read.closure.status, BlockingClosureStatus::Observed, "{what}");
        let head = seen.row("55");
        assert_eq!((head.scope, head.idle), (scope, what != "works in another database"), "{what}");
        assert!(head.client.as_ref().unwrap().application.is_some(), "{what}");
    }
}

/// The second statement has no request of another database, and the chain goes on through one. The answer can't name whom
/// that request waits for, but it says that the chain has no known end, and where to look.
#[tokio::test]
async fn a_blocker_that_waits_in_another_database_is_not_the_head() {
    let elsewhere = |blocker| with_database(&replace(&waits(55, blocker, 900), &[("scope_basis", Val::Int(6))]), 9);
    let name = [("session_database", Val::Text("warehouse".into())), ("state", Val::Text("running".into()))];
    let by_now = replace(&owner(), &name);
    for (blocker, end, status) in [
        (77, BlockingClosureStatus::DepthLimit, ActivityBlockingStatus::Unknown),
        (0, BlockingClosureStatus::Observed, ActivityBlockingStatus::Known),
    ] {
        let none = [("wait_type", Val::Null), ("wait_ms", Val::Null), ("blocker_generation", Val::Null)];
        let listed = if blocker == 0 { replace(&elsewhere(0), &none) } else { elsewhere(blocker) };
        let behind = with_database(&census_row(77, None, "sleeping"), 9);
        let listed = with(&[waiter(), listed, behind], pool());
        let chain = [waiter(), by_now.clone()];
        let seen = follow_up(&listed, &chain, &chain, MOST).await.unwrap();
        assert_eq!((&seen.sessions()[..], seen.read.closure.status), (&["42", "55"][..], end));
        let last = seen.row("55");
        assert_eq!((last.blocking_status, last.idle, last.database.as_deref()), (status, false, Some("warehouse")));
    }
}

fn with_database(row: &NativeRow, database: i64) -> NativeRow {
    let columns = row.columns().map(|(name, value)| (name, value.clone()));
    NativeRow::of(&columns.chain([("session_database_id", Val::Int(database))]).collect::<Vec<_>>())
}

/// A request has one row, however many tasks it has. SQL Server names whom it waits for there, or its own session if its
/// tasks wait for each other.
#[tokio::test]
async fn a_request_with_several_tasks_is_followed_to_whomever_its_row_names() {
    let [other, own] = [("LCK_M_S", 55), ("CXPACKET", 43)]
        .map(|(wait, blocker)| replace(&waits(43, blocker, 900), &[("wait_type", Val::Text(wait.into()))]));
    for (parallel, sessions) in [(other, &["42", "43", "55"][..]), (own, &["42", "43"][..])] {
        let everybody = [waits(42, 43, 900), parallel, owner()];
        let seen = follow_up(&with(&everybody, pool()), &everybody, &everybody[..sessions.len()], MOST).await.unwrap();
        assert_eq!((&seen.asked[..], &seen.sessions()[..]), (&[42, 43, 55][..], sessions));
        assert_eq!(seen.read.closure.status, BlockingClosureStatus::Observed);
    }
}

#[tokio::test]
async fn a_chain_that_ends_at_nobodys_session_says_at_whom() {
    let transaction = |id: &str, owner| ActivityWaitOwner::Transaction { native_id: id.into(), owner };
    let unknown = |id: &str, reason| ActivityWaitOwner::Unknown { native_id: id.into(), reason };
    for (blocker, end) in [
        (-2, transaction("-2", TransactionWaitOwner::Orphaned)),
        (-3, transaction("-3", TransactionWaitOwner::Recovery)),
        (-4, unknown("-4", UnknownWaitOwner::LatchTransition)),
        (-5, unknown("-5", UnknownWaitOwner::UntrackedLatch)),
    ] {
        let chain = [replace(&waits(42, blocker, 900), &[("blocker_generation", Val::Null)])];
        let seen = follow_up(&with(&chain, pool()), &chain, &chain, MOST).await.unwrap();
        assert_eq!((&seen.asked[..], &seen.sessions()[..]), (&[42][..], &["42"][..]));
        assert_eq!(seen.row("42").wait.as_ref().unwrap().owners, [end]);
        assert_eq!(seen.read.closure.status, BlockingClosureStatus::Observed);
    }
}

/// The others have waited longer, and a poll would show them first.
#[tokio::test]
async fn the_chain_makes_no_room_for_the_others_that_wait() {
    let chain = [waits(42, 43, 10), waits(43, 55, 20), owner()];
    let others: Vec<_> = (100..700).map(|session| waits(session, 55, 90_000)).collect();
    let everybody = with(&chain, others);
    let seen = follow_up(&everybody, &everybody, &chain, 4).await.unwrap();
    assert_eq!((&seen.asked[..], &seen.sessions()[..]), (&[42, 43, 55, 100][..], &["42", "43", "55"][..]));
    assert_eq!(seen.read.closure.status, BlockingClosureStatus::Observed);
}

#[tokio::test]
async fn a_chain_with_more_sessions_than_may_be_read_begins_at_the_request_and_says_that_it_goes_on() {
    let chain = [waits(42, 43, 10), waits(43, 55, 20), owner()];
    let seen = follow_up(&with(&chain, pool()), &chain, &chain[..2], 2).await.unwrap();
    assert_eq!((&seen.asked[..], &seen.sessions()[..]), (&[42, 43][..], &["42", "43"][..]));
    assert_eq!(seen.read.closure.status, BlockingClosureStatus::ParticipantLimit);
    assert_eq!(seen.read.closure.missing, Some(1), "the one that holds the lock");
    assert_eq!(seen.read.frame.snapshot.cut_off(), Some((2, POOLED as u32 + 3)));
}

/// The session at the head can run something or be idle, and can run other requests that wait for nobody. If somebody
/// without a session holds the lock, there is no session to count.
#[tokio::test]
async fn an_answer_that_was_cut_off_counts_only_sessions() {
    let runs = |session, request| {
        let nobody = [("wait_type", Val::Null), ("blocker_generation", Val::Null), ("request_id", Val::Int(request))];
        replace(&waits(session, 0, 0), &nobody)
    };
    let waits_for_no_session = |number| replace(&waits(55, number, 30), &[("blocker_generation", Val::Null)]);
    for (head, missing) in [
        (vec![owner()], 1),
        (vec![runs(55, 0)], 1),
        (vec![runs(55, 0), runs(55, 1)], 1),
        (vec![runs(55, 0), replace(&waits(55, 66, 5), &[("request_id", Val::Int(1))]), runs(66, 0)], 2),
        (vec![waits_for_no_session(-2)], 1),
        (vec![waits_for_no_session(-5)], 1),
    ] {
        let chain = with(&[waits(42, 43, 10), waits(43, 55, 20)], head);
        let seen = follow_up(&with(&chain, pool()), &chain, &chain[..2], 2).await.unwrap();
        assert_eq!((&seen.asked[..], &seen.sessions()[..]), (&[42, 43][..], &["42", "43"][..]), "{chain:?}");
        assert_eq!(seen.read.closure.missing, Some(missing), "{chain:?}");
    }
}

/// Every one of 1,200 waits for the next. The answer follows eight of them and counts the others.
#[tokio::test]
async fn a_chain_of_1200_sessions_says_how_many_of_them_the_answer_leaves_out() {
    const FIRST: i64 = 1_000;
    let number = |place: i64| if place == 0 { 42 } else { FIRST + place };
    let mut chain: Vec<_> = (0..1_199).map(|place| waits(number(place), number(place + 1), 10)).collect();
    chain.push(replace(&owner(), &[("session_id", Val::Int(number(1_199)))]));
    let shown = &chain[..500];
    let seen = follow_up(&chain, shown, &shown[..9], MOST).await.unwrap();
    assert_eq!((seen.asked.len(), seen.sessions().len()), (500, 9));
    assert_eq!(seen.read.closure.status, BlockingClosureStatus::DepthLimit);
    assert_eq!(seen.read.closure.missing, Some(1_191));
}

/// A lock that is released goes to the next one that waits, and that can happen between the two statements.
#[tokio::test]
async fn a_chain_that_changes_before_the_details_are_read_is_the_new_one_or_says_that_it_goes_on() {
    let listed = with(&[waiter(), waits(43, 55, 90_000), owner()], pool());
    let next = replace(&waits(43, 0, 0), &[("wait_type", Val::Null), ("blocker_generation", Val::Null)]);
    let by_now = [waits(42, 43, 10), next, owner()];
    let seen = follow_up(&listed, &by_now, &by_now[..2], MOST).await.unwrap();
    assert_eq!((&seen.asked[..], &seen.sessions()[..]), (&[42, 43, 55][..], &["42", "43"][..]));
    assert_eq!(seen.read.closure.status, BlockingClosureStatus::Observed);
    // One of the idle connections has got to work and was faster.
    let by_now = [waits(42, POOL, 10), owner()];
    let seen = follow_up(&listed, &by_now, &by_now[..1], MOST).await.unwrap();
    assert_eq!((&seen.asked[..], &seen.sessions()[..]), (&[42, 43, 55][..], &["42"][..]));
    assert_eq!(seen.read.closure.status, BlockingClosureStatus::ParticipantLimit);
    assert_eq!(seen.read.closure.missing, None, "nobody has counted the new chain");
}

#[tokio::test]
async fn only_the_complete_list_proves_that_the_request_is_gone() {
    let list = roster::fixture::of(&with(&[owner()], pool()));
    let seen = follow_up_from(list.clone(), &[owner()], &[], MOST).await.unwrap();
    assert_eq!(seen.read.outcome.binding, FocusedRequestBinding::ParticipantMissing);
    assert!(seen.read.frame.rows.is_empty());
    let cut_off = roster::fixture::cut_off(&list);
    let stopped = follow_up_from(cut_off, &[owner()], &[], MOST).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&stopped), CollectionStop::RowLimit);
}

/// The session of the request can run a second one. If only that one has a row, the request isn't gone.
#[tokio::test]
async fn a_request_that_got_no_row_is_not_gone() {
    let second = replace(&waits(42, 55, 90_000), &[("request_id", Val::Int(1))]);
    let list = roster::fixture::of(&[waiter(), second.clone(), owner()]);
    let stopped = follow_up_from(list, &[waiter(), second], &[], 1).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&stopped), CollectionStop::RowLimit);
}
