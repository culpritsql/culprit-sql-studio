use super::*;
use crate::{
    activity::MssqlActivityPoint,
    test_support::{
        activity::{ActivitySource, frame, idle, receipts},
        page_waits::{request, waiting},
        request_memory::context,
    },
};
use culprit_model::{Counter, wait_resources::WaitResourceKind};
use culprit_protocol::{UnknownWaitOwner, activity::ActivityWait};

fn waits(session: &str, native: &str, elapsed: Option<u64>, owners: Vec<ActivityWaitOwner>) -> MssqlActivityPoint {
    let mut point = request(session);
    point.waiting_on_lock = native.starts_with("LCK_").then_some(true);
    point.wait = Some(ActivityWait {
        class: crate::activity::waits::activity_wait_class(native),
        identified_resources: Vec::new(),
        native_type: Some(native.into()),
        elapsed_ms: elapsed.map(Counter::new),
        owners,
        resources: None,
    });
    point.client = Some(ActivityClient {
        application: Some("Orders".into()),
        user: Some("shop_app".into()),
        host: Some("web-1".into()),
    });
    point
}

fn blocked_by(owner: &MssqlActivityPoint) -> ActivityWaitOwner {
    let session = owner.key.session.clone();
    ActivityWaitOwner::Session { id: session.id, generation: Some(session.generation) }
}

const BLOCKED: Trouble = Trouble::Condition(Some(ActivityCondition::Blocked));
const LONG_RUNNING: Trouble = Trouble::Condition(Some(ActivityCondition::LongRunning));

struct Words {
    victim: String,
    mechanism: Option<String>,
    action: Option<String>,
}

fn words(trouble: Trouble<'_>, rows: &[MssqlActivityPoint]) -> Words {
    words_when(trouble, rows, DiagnosticLifecycle::Active, None)
}

fn words_when(
    trouble: Trouble<'_>,
    rows: &[MssqlActivityPoint],
    lifecycle: DiagnosticLifecycle,
    issue: Option<&DiagnosticAnalysisIssue>,
) -> Words {
    let context = context();
    let source = ActivitySource::read(&context, &context.observed_from, rows.len());
    let receipts = receipts(&source, rows);
    let frame = frame(&source, rows, &receipts, true);
    let explanation: IncidentExplanation<()> = explain(trouble, lifecycle, issue, &frame, &rows[0]).unwrap();
    let text = |message: Option<Message>| message.map(|message| message.render());
    Words {
        victim: text(explanation.victim_summary).unwrap_or_default(),
        mechanism: text(explanation.mechanism),
        action: text(explanation.action),
    }
}

#[test]
fn a_lock_wait_names_both_sessions_and_what_the_blocker_left_open() {
    let mut blocker = idle("52", "7001");
    blocker.client = Some(ActivityClient { application: Some("Reports".into()), user: None, host: None });
    let waiter = waits("61", "LCK_M_X", Some(12_000), vec![blocked_by(&blocker)]);
    let said = words(BLOCKED, &[waiter.clone(), blocker.clone()]);
    assert_eq!(
        said.victim,
        "Session 61 waited 12.0 s for a lock (LCK_M_X). Session 61 came from application Orders, login shop_app and \
         host web-1."
    );
    let mechanism = said.mechanism.unwrap();
    assert!(mechanism.starts_with(
        "SQL Server named session 52 as the one that blocked it. Session 52 ran nothing at that moment, but it still \
         had an open transaction. Session 52 came from application Reports, an unknown login and an unknown host."
    ));
    assert!(mechanism.ends_with("It isn't known yet which table or row is locked and which statement locked it."));
    assert!(said.action.unwrap().contains("why it left its transaction open"));

    for (open, state) in [(Some(0), "Session 52 ran nothing at that moment."), (None, "ran nothing at that moment.")] {
        blocker.open_transactions = open;
        let said = words(BLOCKED, &[waiter.clone(), blocker.clone()]);
        let mechanism = said.mechanism.unwrap();
        assert!(mechanism.contains(state) && !mechanism.contains("open transaction"), "{mechanism}");
        assert!(said.action.unwrap().contains("what session 52 does in its transaction"));
    }
    let mut busy = request("52");
    busy.open_transactions = Some(1);
    let said = words(BLOCKED, &[waiter, busy]);
    assert!(said.mechanism.unwrap().contains("Session 52 was running a request at that moment."));
    assert!(said.action.unwrap().contains("what session 52 does in its transaction"));
}

#[test]
fn a_blocker_that_the_poll_did_not_see_is_only_named() {
    let waiter = waits("61", "LCK_M_S", Some(3_000), vec![blocked_by(&request("52"))]);
    let mechanism = words(BLOCKED, &[waiter]).mechanism.unwrap();
    assert!(mechanism.starts_with("SQL Server named session 52 as the one that blocked it. It isn't known yet"));
}

#[test]
fn a_wait_without_a_blocking_session_says_what_sql_server_reported() {
    let unknown = ActivityWaitOwner::Unknown { native_id: "-5".into(), reason: UnknownWaitOwner::UntrackedLatch };
    let own = blocked_by(&request("61"));
    for owners in [vec![], vec![unknown], vec![own]] {
        let said = words(BLOCKED, &[waits("61", "LCK_M_S", Some(3_000), owners)]);
        assert!(said.mechanism.unwrap().starts_with("SQL Server didn't name the session that blocked it."));
        assert!(said.action.unwrap().contains("sys.dm_tran_locks"));
    }
    for (owner, reported) in [
        (TransactionWaitOwner::Orphaned, "An orphaned distributed transaction blocked it."),
        (TransactionWaitOwner::Recovery, "waiting for the recovery of the database blocked it."),
        (TransactionWaitOwner::Active, "A transaction without a session blocked it."),
    ] {
        let owners = vec![ActivityWaitOwner::Transaction { native_id: "-2".into(), owner }];
        let said = words(BLOCKED, &[waits("61", "LCK_M_S", Some(3_000), owners)]);
        assert!(said.mechanism.unwrap().contains(reported), "{reported}");
        assert!(said.action.unwrap().contains("sys.dm_tran_locks"));
    }
}

#[test]
fn every_other_wait_says_what_the_request_waited_for() {
    for (native, waited, action) in [
        ("RESOURCE_SEMAPHORE", "the memory to run its query", "sys.dm_exec_query_memory_grants"),
        ("RESOURCE_SEMAPHORE_QUERY_COMPILE", "the memory to compile its query", "parameters"),
        ("THREADPOOL", "a free worker thread (THREADPOOL)", "many threads"),
        ("LOG_RATE_GOVERNOR", "how fast the database may write its log", "smaller batches"),
    ] {
        let mut waiter = waits("61", native, Some(2_000), vec![]);
        let signal = MssqlDiagnosticSignal::request(&waiter).unwrap();
        let said = words(Trouble::Wait(&signal), std::slice::from_ref(&waiter));
        assert!(said.victim.contains(waited) && said.victim.contains("waited 2.0 s"), "{}", said.victim);
        assert_eq!(said.mechanism.unwrap(), "The cause of this wait is not known yet.");
        assert!(said.action.unwrap().contains(action), "{native}");

        waiter.wait.as_mut().unwrap().elapsed_ms = None;
        waiter.client = None;
        let untimed = words(Trouble::Wait(&signal), &[waiter]).victim;
        assert!(untimed.contains(waited) && !untimed.contains(" s ") && !untimed.contains("from"), "{untimed}");
    }
}

#[test]
fn a_request_that_another_session_blocked_without_a_lock_waited_for_no_lock() {
    let blocker = request("52");
    let waiter = waits("61", "PAGELATCH_EX", Some(2_000), vec![blocked_by(&blocker)]);
    let said = words(BLOCKED, &[waiter, blocker]);
    assert!(said.victim.starts_with("Session 61 was blocked for 2.0 s (PAGELATCH_EX)."), "{}", said.victim);
    let mechanism = said.mechanism.unwrap();
    assert!(mechanism.contains("SQL Server named session 52") && !mechanism.contains("table or row"), "{mechanism}");

    let own = waits("61", "CXPACKET", Some(2_000), vec![blocked_by(&request("61"))]);
    let said = words(BLOCKED, &[own]);
    assert_eq!(said.mechanism.unwrap(), "The cause of this wait is not known yet.");
    assert!(said.action.unwrap().contains("Query Store"));
}

#[test]
fn a_long_request_says_how_long_it_ran_and_whether_it_waited() {
    let mut running = request("61");
    running.elapsed_ms = Some(Counter::new(120_000));
    let said = words(LONG_RUNNING, &[running.clone()]);
    assert_eq!(said.victim, "Session 61 had been running the same request for 2 min.");
    let mechanism = said.mechanism.unwrap();
    assert_eq!(mechanism, "At that moment it wasn't waiting for anything. It isn't known yet what takes the time.");
    assert!(said.action.unwrap().contains("Query Store"));

    let mut waiting = waits("61", "CXPACKET", Some(4_000), vec![]);
    waiting.elapsed_ms = None;
    let said = words(LONG_RUNNING, &[waiting]);
    assert!(said.victim.starts_with("Session 61 had been running the same request. "), "{}", said.victim);
    assert!(said.mechanism.unwrap().starts_with("At that moment it was waiting (CXPACKET, 4.0 s so far)."));

    let blocker = request("52");
    let blocked = waits("61", "LCK_M_S", Some(4_000), vec![blocked_by(&blocker)]);
    let said = words(LONG_RUNNING, &[blocked, blocker]);
    assert!(said.mechanism.unwrap().contains("SQL Server named session 52"));
    assert!(said.action.unwrap().contains("session 52"));
}

#[test]
fn the_end_of_the_incident_decides_what_can_still_become_known() {
    let gone = DiagnosticAnalysisIssue::NativeContextGone;
    let mut long = request("61");
    long.elapsed_ms = Some(Counter::new(120_000));
    let lock = waits("61", "LCK_M_S", Some(3_000), vec![]);
    for (trouble, row) in [(LONG_RUNNING, long), (BLOCKED, lock)] {
        let cause =
            |lifecycle, issue| words_when(trouble, std::slice::from_ref(&row), lifecycle, issue).mechanism.unwrap();
        assert!(cause(DiagnosticLifecycle::Resolved, Some(&gone)).contains("had ended before a follow-up"));
        let resolved = cause(DiagnosticLifecycle::Resolved, None);
        assert!(resolved.contains("has ended. It isn't known w"), "{resolved}");
        assert!(cause(DiagnosticLifecycle::Active, None).contains("It isn't known yet w"));
    }
}

#[test]
fn the_wait_for_a_page_keeps_the_words_that_name_the_page() {
    let waiter: MssqlActivityPoint = waiting("61", WaitResourceKind::MemoryPage).request;
    let signal = MssqlDiagnosticSignal::pages(&waiter).next().unwrap();
    assert!(words(Trouble::Wait(&signal), &[waiter]).victim.contains("page 7:1:4144"));
}

#[test]
fn an_idle_session_that_blocks_others_waited_for_nothing() {
    for condition in [None, Some(ActivityCondition::IdleBlocker)] {
        let said = words(Trouble::Condition(condition), &[idle("52", "7001")]);
        assert!(said.victim.is_empty() && said.mechanism.is_none() && said.action.is_none());
    }
}
