use super::*;
use crate::diagnostic_signal::MssqlDiagnosticSignal;
use crate::{
    activity::MssqlActivityPoint,
    test_support::{
        activity::{ActivitySource, frame, idle, receipts},
        page_waits::{holder, identified_request, request, waiting},
        request_memory::context,
        told,
    },
};
use culprit_check_kit::own_signals::{OwnSignal, SeenInPoll};
use culprit_model::{
    Counter, NativeIdentity,
    derived_diagnosis::{DerivedLockBasis, DerivedTransactionStart},
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership, SessionLifecycle},
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::{
    DiagnosticLifecycle, UnknownWaitOwner,
    activity::{
        ActivityBlockingFocusResult, ActivitySessionContext, ActivityWait, BlockingClosureDescription,
        BlockingClosureStatus, ChainAnswer, ChainAnswers, ChainMember, CodeContent, CodeIdentity, CodePhase, HeldLock,
        LockTaker, LockedObject, RequestCode,
    },
    collector_fleet::DiagnosticAnalysisIssue,
    derived_diagnosis::participants::DerivedUnproven,
};
use std::convert::Infallible;

/// Its question is still open.
const NOT_YET: Unexplained<'_> = Unexplained { issue: None, lifecycle: DiagnosticLifecycle::Active };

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

/// The shared rule finds the place of a request. These tests only say which words follow from it.
type Found<'a> = WaitPlace<'a, MssqlActivityPoint>;

fn node(row: &MssqlActivityPoint, position: WaitPosition) -> WaitNode<'_, MssqlActivityPoint> {
    WaitNode { party: blocked_by(row), rows: vec![row], position, waiters: 1, identity: None }
}

/// Somebody whom others named and the poll didn't show.
fn unseen<'a>(party: ActivityWaitOwner) -> WaitNode<'a, MssqlActivityPoint> {
    WaitNode { party, rows: vec![], position: WaitPosition::LastKnown, waiters: 1, identity: None }
}

/// The request waits for this one, and this one for nobody.
fn behind<'a>(blocker: WaitNode<'a, MssqlActivityPoint>) -> Found<'a> {
    Found { root: Some(blocker.clone()), blocker: Some(blocker), waiters: 1, ..Found::default() }
}

const BLOCKED: Trouble = Trouble::Condition(Some(ActivityCondition::Blocked));
const LONG_RUNNING: Trouble = Trouble::Condition(Some(ActivityCondition::LongRunning));
const IDLE_BLOCKER: Trouble = Trouble::Condition(Some(ActivityCondition::IdleBlocker));

/// The words of a signal that only SQL Server has, around the row of the poll.
fn words_of(signal: &MssqlDiagnosticSignal, request: &MssqlActivityPoint) -> Words {
    let rows = std::slice::from_ref(request);
    let context = context();
    let source = ActivitySource::read(&context, &context.observed_from, rows.len());
    let receipts = receipts(&source, rows);
    let frame = frame(&source, rows, &receipts, true);
    let own = signal.unanswered(NOT_YET, Some(SeenInPoll { frame: &frame, request })).unwrap();
    words_alone(Trouble::Own(own), request)
}

struct Words {
    victim: String,
    /// What is known, and after it what isn't.
    mechanism: Option<String>,
    unknown: String,
    action: Option<String>,
}

fn words(trouble: Trouble, request: &MssqlActivityPoint, place: &Found<'_>) -> Words {
    explained(trouble, request, (DiagnosticLifecycle::Active, None), place, true)
}

/// Of a request that nobody blocked.
fn words_alone(trouble: Trouble, request: &MssqlActivityPoint) -> Words {
    words(trouble, request, &Found::default())
}

fn explained(
    trouble: Trouble,
    request: &MssqlActivityPoint,
    (lifecycle, issue): (DiagnosticLifecycle, Option<&DiagnosticAnalysisIssue>),
    place: &Found<'_>,
    complete: bool,
) -> Words {
    explained_with(trouble, request, (lifecycle, issue), place, complete, None)
}

fn explained_with(
    trouble: Trouble,
    request: &MssqlActivityPoint,
    (lifecycle, issue): (DiagnosticLifecycle, Option<&DiagnosticAnalysisIssue>),
    place: &Found<'_>,
    complete: bool,
    result: Option<&ActivityBlockingFocusResult<MssqlActivityPoint>>,
) -> Words {
    let rows = std::slice::from_ref(request);
    let context = context();
    let source = ActivitySource::read(&context, &context.observed_from, rows.len());
    let receipts = receipts(&source, rows);
    let frame = frame(&source, rows, &receipts, complete);
    let capture = receipts[0].capture_ref();
    let reads = result.map(|result| result.read(Vec::new(), "2026-11-13T10:00:00Z", &capture));
    let reads = reads.into_iter().collect::<Vec<_>>();
    let answers = ChainReads::from(reads.as_slice());
    let explanation: IncidentExplanation =
        explain(trouble, Unexplained { issue, lifecycle }, &frame, place, request, answers).unwrap();
    let text = |message: Option<Message>| message.map(|message| message.render());
    let mechanism = Some(told(&explanation)).filter(|said| !said.is_empty());
    let unknown = explanation.limitations.iter().map(Message::render).collect::<Vec<_>>().join(" ");
    let victim = text(explanation.victim_summary).unwrap_or_default();
    Words { victim, mechanism, unknown, action: text(explanation.action) }
}

#[test]
fn a_lock_wait_names_both_sessions_and_what_the_blocker_left_open() {
    let mut blocker = idle("52", "7001");
    blocker.client = Some(ActivityClient { application: Some("Reports".into()), user: None, host: None });
    let waiter = waits("61", "LCK_M_X", Some(12_000), vec![blocked_by(&blocker)]);
    let said = words(BLOCKED, &waiter, &behind(node(&blocker, WaitPosition::End)));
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
        let said = words(BLOCKED, &waiter, &behind(node(&blocker, WaitPosition::End)));
        let mechanism = said.mechanism.unwrap();
        assert!(mechanism.contains(state) && !mechanism.contains("open transaction"), "{mechanism}");
        assert!(said.action.unwrap().contains("what session 52 does in its transaction"));
    }
    let mut busy = request("52");
    busy.open_transactions = Some(1);
    let said = words(BLOCKED, &waiter, &behind(node(&busy, WaitPosition::End)));
    assert!(said.mechanism.unwrap().contains("Session 52 was running a request at that moment."));
    assert!(said.action.unwrap().contains("what session 52 does in its transaction"));
}

#[test]
fn a_blocker_that_the_poll_did_not_see_is_only_named() {
    let owner = blocked_by(&request("52"));
    let waiter = waits("61", "LCK_M_S", Some(3_000), vec![owner.clone()]);
    let mechanism = words(BLOCKED, &waiter, &behind(unseen(owner))).mechanism.unwrap();
    assert!(mechanism.starts_with(
        "SQL Server named session 52 as the one that blocked it. The poll didn't show session 52, so it isn't known \
         whether it was itself waiting. It isn't known yet"
    ));
}

/// The login time is missing then, and nothing says which of the two reasons it is.
#[test]
fn a_blocker_that_the_login_can_not_see_names_both_reasons_and_the_right_that_shows_it() {
    let hidden = ActivityWaitOwner::Session { id: "52".into(), generation: None };
    let waiter = waits("61", "PAGELATCH_EX", Some(27), vec![hidden.clone()]);
    let mechanism = words(BLOCKED, &waiter, &behind(unseen(hidden))).mechanism.unwrap();
    assert!(mechanism.contains("The collector's login found no session 52"), "{mechanism}");
    assert!(mechanism.contains("may belong to another database, or it may have ended"), "{mechanism}");
    assert!(mechanism.contains("##MS_ServerStateReader##"), "{mechanism}");
    assert!(!mechanism.contains("The poll didn't show session"), "{mechanism}");
}

#[test]
fn a_wait_without_a_blocking_session_says_what_sql_server_reported() {
    let unknown = ActivityWaitOwner::Unknown { native_id: "-5".into(), reason: UnknownWaitOwner::UntrackedLatch };
    let own = blocked_by(&request("61"));
    for owners in [vec![], vec![unknown], vec![own]] {
        let said = words_alone(BLOCKED, &waits("61", "LCK_M_S", Some(3_000), owners));
        assert!(said.mechanism.unwrap().starts_with("SQL Server didn't name the session that blocked it."));
        assert!(said.action.unwrap().contains("sys.dm_tran_locks"));
    }
    for (owner, reported) in [
        (TransactionWaitOwner::Orphaned, "An orphaned distributed transaction blocked it."),
        (TransactionWaitOwner::Recovery, "waiting for the recovery of the database blocked it."),
        (TransactionWaitOwner::Active, "A transaction without a session blocked it."),
    ] {
        let owner = ActivityWaitOwner::Transaction { native_id: "-2".into(), owner };
        let waiter = waits("61", "LCK_M_S", Some(3_000), vec![owner.clone()]);
        let said = words(BLOCKED, &waiter, &behind(unseen(owner)));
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
        let said = words_of(&signal, &waiter);
        assert!(said.victim.contains(waited) && said.victim.contains("waited 2.0 s"), "{}", said.victim);
        assert_eq!(said.mechanism.unwrap(), "The cause of this wait is not known yet.");
        assert!(said.action.unwrap().contains(action), "{native}");

        waiter.wait.as_mut().unwrap().elapsed_ms = None;
        waiter.client = None;
        let untimed = words_of(&signal, &waiter).victim;
        assert!(untimed.contains(waited) && !untimed.contains(" s ") && !untimed.contains("from"), "{untimed}");
    }
}

#[test]
fn a_request_that_another_session_blocked_without_a_lock_waited_for_no_lock() {
    let blocker = request("52");
    let waiter = waits("61", "PAGELATCH_EX", Some(2_000), vec![blocked_by(&blocker)]);
    let said = words(BLOCKED, &waiter, &behind(node(&blocker, WaitPosition::End)));
    assert!(said.victim.starts_with("Session 61 was blocked for 2.0 s (PAGELATCH_EX)."), "{}", said.victim);
    let mechanism = said.mechanism.unwrap();
    assert!(mechanism.contains("SQL Server named session 52") && !mechanism.contains("table or row"), "{mechanism}");

    let own = waits("61", "CXPACKET", Some(2_000), vec![blocked_by(&request("61"))]);
    let said = words_alone(BLOCKED, &own);
    assert_eq!(said.mechanism.unwrap(), "The cause of this wait is not known yet.");
    assert!(said.action.unwrap().contains("Query Store"));
}

#[test]
fn a_long_request_says_how_long_it_ran_and_whether_it_waited() {
    let mut running = request("61");
    running.elapsed_ms = Some(Counter::new(120_000));
    let said = words_alone(LONG_RUNNING, &running);
    assert_eq!(said.victim, "Session 61 had been running the same request for 2 min.");
    let mechanism = said.mechanism.unwrap();
    assert_eq!(mechanism, "At that moment it wasn't waiting for anything. It isn't known yet what takes the time.");
    assert!(said.action.unwrap().contains("Query Store"));

    let mut waiting = waits("61", "CXPACKET", Some(4_000), vec![]);
    waiting.elapsed_ms = None;
    let said = words_alone(LONG_RUNNING, &waiting);
    assert!(said.victim.starts_with("Session 61 had been running the same request. "), "{}", said.victim);
    assert!(said.mechanism.unwrap().starts_with("At that moment it was waiting (CXPACKET, 4.0 s so far)."));

    let blocker = request("52");
    let blocked = waits("61", "LCK_M_S", Some(4_000), vec![blocked_by(&blocker)]);
    let said = words(LONG_RUNNING, &blocked, &behind(node(&blocker, WaitPosition::End)));
    assert!(said.mechanism.unwrap().contains("SQL Server named session 52"));
    assert!(said.action.unwrap().contains("session 52"));
}

#[test]
fn a_long_request_that_is_still_compiling_gets_advice_about_compiling() {
    let mut waiting = waits("61", "RESOURCE_SEMAPHORE_QUERY_COMPILE", Some(4_000), vec![]);
    for (phase, words) in [(CodePhase::Compiling, "compiled again and again"), (CodePhase::Ended, "Query Store")] {
        let identity = CodeIdentity::new(NativeIdentity::new("02AB"));
        waiting.code = Some(RequestCode { identity, content: CodeContent::Unknown, phase });
        let action = words_alone(LONG_RUNNING, &waiting).action.unwrap();
        assert!(action.contains(words), "{phase:?}: {action}");
    }
}

#[test]
fn the_end_of_the_incident_decides_what_can_still_become_known() {
    let (gone, late) = (DiagnosticAnalysisIssue::NativeContextGone, DiagnosticAnalysisIssue::not_in_time());
    let mut long = request("61");
    long.elapsed_ms = Some(Counter::new(120_000));
    let lock = waits("61", "LCK_M_S", Some(3_000), vec![]);
    for (trouble, row) in [(LONG_RUNNING, long), (BLOCKED, lock)] {
        let cause =
            |lifecycle, issue| explained(trouble, &row, (lifecycle, issue), &Found::default(), true).mechanism.unwrap();
        assert!(cause(DiagnosticLifecycle::Resolved, Some(&gone)).contains("had ended before a follow-up"));
        let resolved = cause(DiagnosticLifecycle::Resolved, None);
        assert!(resolved.contains("has ended. It isn't known w"), "{resolved}");
        assert!(cause(DiagnosticLifecycle::Active, None).contains("It isn't known yet w"));
        for lifecycle in [DiagnosticLifecycle::Active, DiagnosticLifecycle::Resolved] {
            let late = cause(lifecycle, Some(&late));
            assert!(late.contains("Culprit's question about it ran out of time, so it isn't known w"), "{late}");
        }
    }
}

/// Nobody may see an incident without a word about what happened, also if the poll that showed the wait is gone.
#[test]
fn every_signal_says_that_its_cause_is_unknown_and_what_helps() {
    let mut waiter: MssqlActivityPoint = waiting("61", WaitResourceKind::MemoryPage).request;
    let page = MssqlDiagnosticSignal::pages(&waiter).next().unwrap();
    let mut signals = vec![page, MssqlDiagnosticSignal::from_task(&holder().0).unwrap()];
    let mut waits_for = |native: &str| {
        waiter.wait = waits("61", native, Some(2_000), vec![]).wait;
        MssqlDiagnosticSignal::request(&waiter).unwrap()
    };
    signals.extend(
        ["RESOURCE_SEMAPHORE", "RESOURCE_SEMAPHORE_QUERY_COMPILE", "THREADPOOL", "LOG_RATE_GOVERNOR"]
            .map(&mut waits_for),
    );
    let mut seen = [false; 6];
    for signal in &signals {
        // A new signal gets the next number, one more place above, and a request in this list.
        let number = match signal {
            MssqlDiagnosticSignal::PageWait { .. } => 0,
            MssqlDiagnosticSignal::PageTaskWait { .. } => 1,
            MssqlDiagnosticSignal::RequestMemory { .. } => 2,
            MssqlDiagnosticSignal::CompilationAdmission { .. } => 3,
            MssqlDiagnosticSignal::WorkerStarvation { .. } => 4,
            MssqlDiagnosticSignal::LogRateGovernance { .. } => 5,
        };
        seen[number] = true;
        let of_row = words_of(signal, &waiter);
        assert!(!of_row.victim.is_empty() && !of_row.unknown.is_empty() && of_row.action.is_some(), "{signal:?}");
        let gone = None::<SeenInPoll<'_, Infallible, Infallible, ()>>;
        let alone: IncidentExplanation = signal.unanswered(NOT_YET, gone).unwrap().alone(NOT_YET);
        assert_eq!(alone.limitations, [NOT_YET.cause()], "{signal:?}");
        assert_eq!(alone.action.map(|action| action.render()), of_row.action, "{signal:?}");
    }
    assert_eq!(seen, [true; 6]);
}

#[test]
fn the_wait_for_a_page_keeps_the_words_that_name_the_page() {
    let waiter: MssqlActivityPoint = waiting("61", WaitResourceKind::MemoryPage).request;
    let signal = MssqlDiagnosticSignal::pages(&waiter).next().unwrap();
    assert!(words_of(&signal, &waiter).victim.contains("page 7:1:4144"));
}

#[test]
fn a_poll_that_was_cut_off_says_how_many_sessions_it_shows() {
    let blocker = idle("52", "7001");
    let rows = [waits("61", "LCK_M_S", Some(3_000), vec![blocked_by(&blocker)]), blocker.clone()];
    let context = context();
    let mut source = ActivitySource::read(&context, &context.observed_from, rows.len());
    let said = |source: &ActivitySource, trouble, row: usize| {
        let receipts = receipts(source, &rows);
        let frame = frame(source, &rows, &receipts, true);
        let place = behind(node(&blocker, WaitPosition::LastKnown));
        let explanation: IncidentExplanation =
            explain(trouble, NOT_YET, &frame, &place, &rows[row], ChainReads::default()).unwrap();
        told(&explanation)
    };
    assert!(!said(&source, BLOCKED, 0).contains("sessions"));
    source.snapshot.native_rows = 681;
    source.snapshot.coverage.complete_scope = false;
    source.snapshot.coverage.state = culprit_model::coverage::SourceState::Partial;
    source.snapshot.coverage.stopped = Some(culprit_protocol::CollectionStop::RowLimit);
    let missing = "The poll shows 2 of 681 sessions. Blocked sessions and their blockers come first.";
    assert!(said(&source, BLOCKED, 0).ends_with(missing));
    assert!(said(&source, IDLE_BLOCKER, 1).ends_with(missing));
}

#[test]
fn an_idle_blocker_says_how_long_it_was_idle_and_who_waited_for_it() {
    let mut blocker = idle("52", "7001");
    blocker.client = Some(ActivityClient { application: Some("Reports".into()), user: None, host: None });
    let first = waits("61", "LCK_M_X", Some(4_000), vec![blocked_by(&blocker)]);
    let mut second = waits("62", "LCK_M_S", Some(12_000), vec![blocked_by(&first)]);
    second.client = None;
    let ahead = |waiters, longest| Found {
        root: Some(node(&blocker, WaitPosition::End)),
        waiters,
        longest: Some(longest),
        ..Found::default()
    };
    let said = words(IDLE_BLOCKER, &blocker, &ahead(3, &second));
    assert_eq!(
        said.victim,
        "3 sessions waited for session 52, directly or behind others. The longest measured wait was 12.0 s, by \
         session 62."
    );
    assert_eq!(
        said.mechanism.unwrap(),
        "Session 52 ran nothing at that moment, but it still had an open transaction. Session 52 came from \
         application Reports, an unknown login and an unknown host. It isn't known which of its statements made the \
         others wait."
    );
    assert!(said.action.unwrap().contains("why it left its transaction open"));
    let state = (DiagnosticLifecycle::Active, None);
    let partly = explained(IDLE_BLOCKER, &blocker, state, &ahead(3, &second), false).victim;
    assert!(partly.starts_with("At least 3 sessions waited for session 52"), "{partly}");
    let alone = words_alone(IDLE_BLOCKER, &blocker);
    assert!(alone.victim.is_empty() && alone.mechanism.unwrap().contains("Session 52 ran nothing at that moment"));

    let place = ahead(1, &first);
    let mut timed = blocker.clone();
    timed.transaction_age_ms = Some(Counter::new(300_000));
    timed.session_context = Some(Box::new(ActivitySessionContext {
        lifecycle: SessionLifecycle::Unknown,
        login_age_ms: None,
        last_request_end_age_ms: Some(Counter::new(240_000)),
        client_library: None,
        client_process_id: None,
        native: None,
    }));
    let said = words(IDLE_BLOCKER, &timed, &place);
    assert_eq!(
        said.victim,
        "One session waited for session 52. The longest measured wait was 4.0 s, by session 61. Session 61 came from \
         application Orders, login shop_app and host web-1."
    );
    assert!(said.mechanism.unwrap().starts_with(
        "Session 52 had run nothing for 4 min, but it still had an open transaction, which had begun 5 min earlier."
    ));

    // The shared rule compares the two times. These are only its words.
    let place = Found { lock_start: Some(DerivedTransactionStart::BeforeRequest), ..place };
    let said = words(IDLE_BLOCKER, &timed, &place).mechanism.unwrap();
    assert!(
        said.ends_with(
            "Its transaction is older than what it ran last, so an earlier statement may have taken the lock."
        )
    );
}

#[test]
fn a_lock_wait_says_whether_the_last_request_of_an_idle_blocker_took_the_lock() {
    let mut blocker = idle("52", "7001");
    blocker.previous = Some(PreviousRequest::Code {
        code: RequestCode {
            identity: CodeIdentity::new(NativeIdentity::new("02AB")),
            content: CodeContent::module(NativeIdentity::new("7"), Some("dbo.close_day".into()), None),
            phase: CodePhase::Ended,
        },
    });
    let waiter = waits("61", "LCK_M_X", Some(12_000), vec![blocked_by(&blocker)]);
    let said = |trouble, head: &MssqlActivityPoint, lock_start| {
        let place = Found { lock_start, ..behind(node(head, WaitPosition::End)) };
        words(trouble, &waiter, &place).mechanism.unwrap()
    };
    let start = Some(DerivedTransactionStart::DuringRequest);
    let sentence = "It last ran dbo.close_day. Its transaction began during what it ran last. Going by the two start \
                    times, that most likely took the lock. ";
    let unknown = "It isn't known yet which table or row is locked and which statement locked it.";
    assert!(said(BLOCKED, &blocker, start).ends_with(&format!("{sentence}{unknown}")));
    assert!(!said(BLOCKED, &blocker, None).contains("It last ran"));
    assert!(!said(LONG_RUNNING, &blocker, start).contains("took the lock"), "nobody says that it waits for a lock");
    let mut busy = request("52");
    busy.open_transactions = Some(1);
    assert!(!said(BLOCKED, &busy, start).contains("ran last"), "its request is still running");
}

/// Session 61 waits for session 60, and session 60 waits for session 71, which has left its transaction open.
fn queue() -> [MssqlActivityPoint; 3] {
    let head = idle("71", "7001");
    let mut middle = waits("60", "LCK_M_X", Some(20_000), vec![blocked_by(&head)]);
    middle.client = Some(ActivityClient { application: Some("Reports".into()), user: None, host: None });
    [waits("61", "LCK_M_S", Some(5_000), vec![blocked_by(&middle)]), middle, head]
}

/// Session 60 of `queue` blocks the request and waits itself.
fn in_line<'a>(
    middle: &'a MssqlActivityPoint,
    behind: Option<ActivityWaitOwner>,
    root: Option<WaitNode<'a, MssqlActivityPoint>>,
) -> Found<'a> {
    let waiters = if root.is_some() { 2 } else { 0 };
    let longest = root.is_some().then_some(middle);
    Found { blocker: Some(node(middle, WaitPosition::Waits)), behind, root, waiters, longest, lock_start: None }
}

#[test]
fn a_blocker_that_waits_itself_leads_to_the_head_of_the_chain() {
    let [victim, middle, head] = queue();
    let place = in_line(&middle, Some(blocked_by(&head)), Some(node(&head, WaitPosition::End)));
    let said = words(BLOCKED, &victim, &place);
    assert_eq!(
        said.mechanism.unwrap(),
        "SQL Server named session 60 as the one that blocked it. Session 60 was itself waiting for session 71. Session \
         60 came from application Reports, an unknown login and an unknown host. The chain begins with session 71. \
         Session 71 ran nothing at that moment, but it still had an open transaction. It isn't known yet which table \
         or row is locked and which statement locked it."
    );
    let action = said.action.unwrap();
    assert!(action.contains("session 71") && action.contains("why it left its transaction open"), "{action}");
    assert!(
        said.victim.ends_with(
            "host web-1. 2 sessions waited for session 71, directly or behind others. The longest measured wait was \
             20.0 s, by session 60. Session 60 came from application Reports, an unknown login and an unknown host."
        ),
        "{}",
        said.victim
    );

    let mut first = request("71");
    first.client.clone_from(&victim.client);
    let between = blocked_by(&request("65"));
    let place = in_line(&middle, Some(between), Some(node(&first, WaitPosition::End)));
    let said = words(BLOCKED, &victim, &place);
    let mechanism = said.mechanism.unwrap();
    assert!(mechanism.contains("Session 60 was itself waiting for session 65."), "{mechanism}");
    assert!(
        mechanism.contains(
            "The chain begins with session 71. Session 71 was running a request at that moment. Session 71 came from \
             application Orders"
        ),
        "{mechanism}"
    );
    assert!(said.action.unwrap().contains("what session 71 does in its transaction"));
}

#[test]
fn a_chain_without_a_proven_head_says_what_is_missing() {
    let [victim, middle, head] = queue();
    let owner = || Some(blocked_by(&head));
    let told = |root| {
        let said = words(BLOCKED, &victim, &in_line(&middle, owner(), root));
        let mechanism = said.mechanism.unwrap();
        assert!(mechanism.contains("Session 60 was itself waiting for session 71."), "{mechanism}");
        assert!(!mechanism.contains("The chain begins"), "{mechanism}");
        (mechanism, said.action.unwrap())
    };
    let (mechanism, action) = told(Some(unseen(blocked_by(&head))));
    let missing = "The poll didn't show session 71, so it isn't known whether it was itself waiting.";
    assert!(mechanism.contains(missing) && action.contains("what session 71 does"), "{mechanism} {action}");
    let (mechanism, action) = told(Some(node(&head, WaitPosition::LastKnown)));
    assert!(mechanism.contains("Session 71 ran nothing at that moment, but it still had an open transaction."));
    assert!(action.contains("session 71") && action.contains("why it left its transaction open"), "{action}");
    let (mechanism, action) = told(None);
    assert!(!mechanism.contains("Session 71") && action.contains("sys.dm_tran_locks"), "{mechanism} {action}");
}

#[test]
fn a_blocker_that_waits_for_no_single_session_says_only_that_it_waited() {
    let orphaned = ActivityWaitOwner::Transaction { native_id: "-2".into(), owner: TransactionWaitOwner::Orphaned };
    let [victim, middle, _] = queue();
    let mut root = unseen(orphaned.clone());
    root.position = WaitPosition::End;
    let said = words(BLOCKED, &victim, &in_line(&middle, Some(orphaned), Some(root)));
    let mechanism = said.mechanism.unwrap();
    let named = "Session 60 was itself waiting. An orphaned distributed transaction blocked it.";
    assert!(mechanism.contains(named) && said.action.unwrap().contains("sys.dm_tran_locks"), "{mechanism}");
    let mechanism = words(BLOCKED, &victim, &in_line(&middle, None, None)).mechanism.unwrap();
    assert!(mechanism.contains("Session 60 was itself waiting. Session 60 came from"), "{mechanism}");
}

#[test]
fn an_incident_without_a_condition_says_nothing() {
    let said = words_alone(Trouble::Condition(None), &idle("52", "7001"));
    assert!(said.victim.is_empty() && said.mechanism.is_none() && said.action.is_none());
}

/// The wait was over before anybody could ask. SQL Server still knew what the lock was on, and who had taken it.
#[test]
fn a_lock_wait_that_is_over_says_what_the_follow_up_still_found() {
    let blocker = idle("52", "7001");
    let mut waiter = waits("61", "LCK_M_S", Some(3_000), vec![blocked_by(&blocker)]);
    let resource =
        |native: &str| ObservedWaitResource { kind: WaitResourceKind::DataLock, native: NativeIdentity::new(native) };
    waiter.wait.as_mut().unwrap().identified_resources = vec![resource("KEY: 5:42 (8194443284a0)")];
    let said_of = |of: &str, on: Option<(&str, Option<&str>)>, lock: LockTaker| {
        let mut waited = ChainAnswer::about(&ChainMember::of(&waiter));
        waited.waited_for = on.map(|(native, index)| LockedObject {
            resource: resource(native),
            name: "dbo.orders".into(),
            index: index.map(str::to_owned),
            kind: None,
            seen_at: "2026-11-13T10:00:00Z".into(),
        });
        let mut held = ChainAnswer::about(&ChainMember::of(&blocker));
        held.lock = Some(lock);
        held.held = Some(HeldLock {
            seen_at: "2026-11-13T10:00:00Z".into(),
            transaction: "900".into(),
            resource: resource(of),
            mode: None,
        });
        let answers = ActivityBlockingFocusResult {
            focus: identified_request(),
            chain: ChainAnswers { answers: vec![waited, held], ..Default::default() },
            binding: FocusedRequestBinding::ParticipantMissing,
            membership: FocusedRequestMembership::NotObserved,
            request_end: BlockingRequestState::Missing,
            closure: BlockingClosureDescription {
                status: BlockingClosureStatus::Observed,
                max_lookups: 1,
                max_depth: 1,
                max_participants: 2,
            },
        };
        let state = (DiagnosticLifecycle::Resolved, None);
        let lock_start = Some(DerivedTransactionStart::DuringRequest);
        let place = Found { lock_start, ..behind(node(&blocker, WaitPosition::End)) };
        let said = explained_with(BLOCKED, &waiter, state, &place, true, Some(&answers));
        (said.mechanism.unwrap().strip_suffix(&said.unknown).unwrap().trim_end().to_owned(), said.unknown)
    };
    let said = |on, lock| said_of("KEY: 5:42 (8194443284a0)", on, lock);
    let taken = || LockTaker::LastRequest { basis: DerivedLockBasis::ServerListed };
    let unclear = || LockTaker::Unknown { reason: DerivedUnproven::StatementChanged };
    let key = Some(("KEY: 5:42 (8194443284a0)", Some("PK_orders")));
    let whole = "Session 61 waited for a lock on dbo.orders (index PK_orders).";
    let (known, unknown) = said(key, taken());
    assert!(known.ends_with(whole) && unknown.is_empty(), "{known} / {unknown}");
    // The object is known, and only the rest is called unknown.
    let open = said(key, unclear());
    assert!(open.0.contains(whole) && open.1 == "It isn't known which statement took that lock.", "{open:?}");
    assert_eq!(said_of("OBJECT: 5:42:0", key, taken()), open, "the session at the end took another lock");
    // The two start times are only a hint, so nobody needs them once SQL Server has named the statement.
    let hint = "Going by the two start times";
    assert!(open.0.contains(hint) && !known.contains(hint), "{open:?}");
    let (known, unknown) = said(None, taken());
    assert!(!known.contains("waited for a lock on") && unknown == "It isn't known which table or row was locked.");
    let nothing = "It isn't known which table or row was locked and which statement had locked it.";
    // The name of something else that a session in the chain waited for says nothing about this lock.
    for on in [None, Some(("OBJECT: 5:42:0", None))] {
        let (known, unknown) = said(on, unclear());
        assert!(!known.contains("waited for a lock on") && unknown.ends_with(nothing), "{known} / {unknown}");
    }
}
