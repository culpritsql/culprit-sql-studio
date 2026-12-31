use super::*;
use crate::tests::writing::WRITES_INDEXES;
use crate::views::activity_fixture::{self, Point, Source, focus, frame, in_transaction, owner, quiet, running};
use culprit_model::{
    Counter, NativeIdentity,
    derived_diagnosis::{DerivedLockBasis, DerivedTransactionStart},
    plan::{DefinitionPayload, PayloadUnavailable},
    wait_resources::WaitResourceKind,
};
use culprit_protocol::{
    DiagnosticLifecycle, UnknownWaitOwner,
    activity::{
        ActivityCounters, ActivityWait, ChainAnswer, ChainAnswers, ChainMember, ChainRead, CodeContent, CodeIdentity,
        HeldLock, LockTaker, LockedObject, RequestCode,
    },
    collector_fleet::DiagnosticAnalysisIssue,
    derived_diagnosis::participants::DerivedUnproven,
};

/// Its question is still open.
const NOT_YET: Unexplained<'_> = Unexplained { issue: None, lifecycle: DiagnosticLifecycle::Active };

/// What only the engine knows. The sentences only have to be told apart.
const WORDS: RequestPolicy = RequestPolicy {
    waits_between_statements: false,
    long_request: |request| {
        if request.is_compiling {
            message!("view.request_code.compiling")
        } else if request.closer_look_found_it_gone && request.ran_for_ms.is_some_and(|ran| ran.get() < 10_000) {
            message!("view.incident_history.issue", reason = MessageValue::keyword("gone"))
        } else {
            message!("view.maintenance_progress.limit.cause")
        }
    },
    names_every_wait: true,
    locks: Some(LockWords {
        holders: |_| message!("view.blocking.investigation"),
        all_sessions: || message!("view.blocking.limit.session"),
        end_session: || message!("view.case.role.holder"),
    }),
};

static WAIT_RULES: WaitRules = WaitRules {
    client_output: &["CLIENT"],
    class_for: |native| (native == "ON_CPU").then_some(WaitClass::Cpu),
    ..WaitRules::NONE
};

fn unanswered(case: Unexplained<'_>) -> Unanswered<'_> {
    Unanswered { case, profile: &WRITES_INDEXES, wait_rules: &WAIT_RULES, requests: Some(WORDS) }
}

fn holders() -> String {
    message!("view.blocking.investigation").render()
}

fn long_request() -> String {
    message!("view.maintenance_progress.limit.cause").render()
}

fn waits(session: &str, native: &str, elapsed: Option<u64>, owners: Vec<ActivityWaitOwner>) -> Point {
    let mut point = running(session);
    point.waiting_on_lock = native.starts_with("LOCK_").then_some(true);
    point.wait = Some(ActivityWait {
        class: None,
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

/// A session that runs nothing and has left its transaction open.
fn idle(session: &str) -> Point {
    let mut point = in_transaction(quiet(session), "7001");
    point.open_transactions = Some(1);
    point
}

fn blocked_by(blocker: &Point) -> ActivityWaitOwner {
    owner(&blocker.key.session.id)
}

/// The shared rule finds the place of a request. These tests only say which words follow from it.
type Found<'a> = WaitPlace<'a, Point>;

fn node(row: &Point, position: WaitPosition) -> WaitNode<'_, Point> {
    WaitNode { party: blocked_by(row), rows: vec![row], unseen: None, position, waiters: 1, identity: None }
}

/// Somebody whom others named and the poll didn't show.
fn unseen<'a>(party: ActivityWaitOwner) -> WaitNode<'a, Point> {
    let is_visible = party.has_causal_identity();
    let unseen = Some(if is_visible { DerivedUnseen::NotListed } else { DerivedUnseen::NotVisible });
    WaitNode { party, rows: vec![], unseen, position: WaitPosition::LastKnown, waiters: 1, identity: None }
}

/// The request waits for this one, and this one for nobody.
fn behind<'a>(blocker: WaitNode<'a, Point>) -> Found<'a> {
    Found { root: Some(blocker.clone()), blocker: Some(blocker), waiters: 1, ..Found::default() }
}

const BLOCKED: Trouble = Trouble::Condition(ActivityCondition::Blocked);
const LONG_RUNNING: Trouble = Trouble::Condition(ActivityCondition::LongRunning);
const IDLE_BLOCKER: Trouble = Trouble::Condition(ActivityCondition::IdleBlocker);

/// Everything that is said about the cause: what is known, and after it what isn't.
fn told(explanation: &IncidentExplanation) -> String {
    let known = explanation.claims.iter().map(|(_, said)| said);
    known.chain(&explanation.limitations).map(Message::render).collect::<Vec<_>>().join(" ")
}

struct Words {
    victim: String,
    /// What is known, and after it what isn't.
    mechanism: Option<String>,
    unknown: String,
    action: Option<String>,
}

fn words(trouble: Trouble, request: &Point, place: &Found<'_>) -> Words {
    explained(trouble, request, (DiagnosticLifecycle::Active, None), place, true)
}

/// Of a request that nobody blocked.
fn words_alone(trouble: Trouble, request: &Point) -> Words {
    words(trouble, request, &Found::default())
}

fn explained(
    trouble: Trouble,
    request: &Point,
    (lifecycle, issue): (DiagnosticLifecycle, Option<&DiagnosticAnalysisIssue>),
    place: &Found<'_>,
    complete: bool,
) -> Words {
    explained_with(trouble, request, (lifecycle, issue), place, complete, &ChainAnswers::default())
}

fn explained_with(
    trouble: Trouble,
    request: &Point,
    (lifecycle, issue): (DiagnosticLifecycle, Option<&DiagnosticAnalysisIssue>),
    place: &Found<'_>,
    complete: bool,
    answered: &ChainAnswers,
) -> Words {
    let rows = std::slice::from_ref(request);
    let source: Source = activity_fixture::source(rows.len());
    let frame = frame(&source, rows, complete);
    let (focus, capture) = (focus(&source, rows), activity_fixture::receipts(&source, rows)[0].capture_ref());
    let read = ChainRead {
        said: answered,
        focus: &focus,
        saw_the_chain: false,
        rows: Vec::new(),
        read_at: "2026-11-13T10:00:00Z",
        capture: &capture,
    };
    let reads = [read];
    let case = Unexplained { issue, lifecycle };
    let seen = SeenInPoll { frame: &frame, request };
    let explanation = unanswered(case).explain_at(place, trouble, &seen, ChainReads::from(&reads[..]));
    let text = |message: Option<Message>| message.map(|message| message.render());
    let mechanism = Some(told(&explanation)).filter(|said| !said.is_empty());
    let unknown = explanation.limitations.iter().map(Message::render).collect::<Vec<_>>().join(" ");
    let victim = text(explanation.victim_summary).unwrap_or_default();
    Words { victim, mechanism, unknown, action: text(explanation.action) }
}

#[test]
fn a_lock_wait_names_both_sessions_and_what_the_blocker_left_open() {
    let mut blocker = idle("52");
    blocker.client = Some(ActivityClient { application: Some("Reports".into()), user: None, host: None });
    let waiter = waits("61", "LOCK_X", Some(12_000), vec![blocked_by(&blocker)]);
    let said = words(BLOCKED, &waiter, &behind(node(&blocker, WaitPosition::End)));
    assert_eq!(
        said.victim,
        "Session 61 waited 12.0 s for a lock (LOCK_X). Session 61 came from application Orders, login shop_app and \
         host web-1."
    );
    let mechanism = said.mechanism.unwrap();
    assert!(mechanism.starts_with(
        "The server named session 52 as the one that blocked it. Session 52 ran nothing at that moment, but it still \
         had an open transaction. Its locks stay until that transaction ends. Session 52 came from application \
         Reports, an unknown login and an unknown host."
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
    let mut busy = running("52");
    busy.open_transactions = Some(1);
    let said = words(BLOCKED, &waiter, &behind(node(&busy, WaitPosition::End)));
    assert!(said.mechanism.unwrap().contains("Session 52 was running a request at that moment."));
    assert!(said.action.unwrap().contains("what session 52 does in its transaction"));
}

#[test]
fn a_blocker_that_the_poll_did_not_see_is_only_named() {
    let owner = blocked_by(&running("52"));
    let waiter = waits("61", "LOCK_S", Some(3_000), vec![owner.clone()]);
    let mechanism = words(BLOCKED, &waiter, &behind(unseen(owner))).mechanism.unwrap();
    assert!(mechanism.starts_with(
        "The server named session 52 as the one that blocked it. The poll didn't show session 52, so it isn't known \
         whether it was itself waiting. It isn't known yet"
    ));
}

/// The login time is missing then, and nothing says which of the two reasons it is.
#[test]
fn a_blocker_that_the_login_can_not_see_names_both_reasons_and_the_right_that_shows_it() {
    let hidden = ActivityWaitOwner::Session { id: "52".into(), generation: None };
    let waiter = waits("61", "PAGE", Some(27), vec![hidden.clone()]);
    let mechanism = words(BLOCKED, &waiter, &behind(unseen(hidden))).mechanism.unwrap();
    assert!(mechanism.contains("The collector's login found no session 52"), "{mechanism}");
    assert!(mechanism.contains("may have ended before the poll read it, or this login isn't allowed"), "{mechanism}");
    let right = message!("view.blocking.limit.session").render();
    assert!(mechanism.contains(&right), "{mechanism}");
    assert!(!mechanism.contains("The poll didn't show session"), "{mechanism}");
}

/// The server gives everybody the login and the application, so there is somebody to ask.
#[test]
fn a_blocker_that_the_server_withholds_is_told_with_its_client_and_the_right_that_shows_it() {
    let hidden = ActivityWaitOwner::Session { id: "52".into(), generation: None };
    let waiter = waits("61", "PAGE", Some(27), vec![hidden.clone()]);
    let mut blocker = unseen(hidden);
    blocker.unseen =
        Some(DerivedUnseen::Withheld { user: Some("payroll".into()), application: Some("nightly".into()) });
    let mechanism = words(BLOCKED, &waiter, &behind(blocker)).mechanism.unwrap();
    let told = "The session came from application nightly and login payroll, but the collector's login may not see what \
                it does.";
    assert!(mechanism.contains(told), "{mechanism}");
    assert!(mechanism.contains(&message!("view.blocking.limit.session").render()), "{mechanism}");
    assert!(!mechanism.contains("found no session"), "{mechanism}");
}

#[test]
fn a_wait_without_a_blocking_session_says_what_sql_server_reported() {
    let unknown = ActivityWaitOwner::Unknown { native_id: "-5".into(), reason: UnknownWaitOwner::UntrackedLatch };
    let own = blocked_by(&running("61"));
    for owners in [vec![], vec![unknown], vec![own]] {
        let said = words_alone(BLOCKED, &waits("61", "LOCK_S", Some(3_000), owners));
        assert!(said.mechanism.unwrap().starts_with("The server didn't name the session that blocked it."));
        assert!(said.action.unwrap().contains(&holders()));
    }
    for (owner, reported) in [
        (TransactionWaitOwner::Orphaned, "An orphaned distributed transaction blocked it."),
        (TransactionWaitOwner::Recovery, "waiting for the recovery of the database blocked it."),
        (TransactionWaitOwner::Prepared, "A transaction without a session blocked it."),
    ] {
        let owner = ActivityWaitOwner::Transaction { native_id: "-2".into(), owner };
        let waiter = waits("61", "LOCK_S", Some(3_000), vec![owner.clone()]);
        let said = words(BLOCKED, &waiter, &behind(unseen(owner)));
        assert!(said.mechanism.unwrap().contains(reported), "{reported}");
        assert!(said.action.unwrap().contains(&holders()));
    }
}

#[test]
fn a_running_transaction_that_the_server_named_alone_says_why_its_session_isnt() {
    let holding = ActivityWaitOwner::Transaction { native_id: "a1b2".into(), owner: TransactionWaitOwner::Active };
    let [victim, middle, _] = queue();
    let right = message!("view.blocking.limit.session").render();
    for (why, reason, may_lack_a_right) in [
        (
            DerivedUnseen::SessionNotKnown,
            "Culprit knows the transaction, but not the session that it belongs to.",
            true,
        ),
        (DerivedUnseen::OnNode { node: "node-2".into() }, "It belongs to a session on node node-2.", false),
    ] {
        let holder = || WaitNode { unseen: Some(why.clone()), ..unseen(holding.clone()) };
        for found in [behind(holder()), in_line(&middle, Some(holding.clone()), Some(holder()))] {
            let mechanism = words(BLOCKED, &victim, &found).mechanism.unwrap();
            assert!(mechanism.contains(&format!("Transaction a1b2 blocked it. {reason}")), "{mechanism}");
            assert_eq!(mechanism.contains(&right), may_lack_a_right, "{mechanism}");
            assert!(!mechanism.contains("without a session"), "{mechanism}");
        }
    }
}

#[test]
fn a_request_that_another_session_blocked_without_a_lock_waited_for_no_lock() {
    let blocker = running("52");
    let waiter = waits("61", "PAGE", Some(2_000), vec![blocked_by(&blocker)]);
    let said = words(BLOCKED, &waiter, &behind(node(&blocker, WaitPosition::End)));
    assert!(said.victim.starts_with("Session 61 was blocked for 2.0 s (PAGE)."), "{}", said.victim);
    let mechanism = said.mechanism.unwrap();
    assert!(mechanism.contains("The server named session 52") && !mechanism.contains("table or row"), "{mechanism}");

    let own = waits("61", "THREADS", Some(2_000), vec![blocked_by(&running("61"))]);
    let said = words_alone(BLOCKED, &own);
    assert_eq!(said.mechanism.unwrap(), "The cause of this wait is not known yet.");
    assert!(said.action.unwrap().contains(&long_request()));
}

#[test]
fn a_long_request_says_how_long_it_ran_and_whether_it_waited() {
    let mut long = running("61");
    long.elapsed_ms = Some(Counter::new(120_000));
    let said = words_alone(LONG_RUNNING, &long);
    assert_eq!(said.victim, "Session 61 had been running the same request for 2 min.");
    let mechanism = said.mechanism.unwrap();
    assert_eq!(mechanism, "At that moment it wasn't waiting for anything. It isn't known yet what takes the time.");
    assert!(said.action.unwrap().contains(&long_request()));

    let mut waiting = waits("61", "THREADS", Some(4_000), vec![]);
    waiting.elapsed_ms = None;
    let said = words_alone(LONG_RUNNING, &waiting);
    assert!(said.victim.starts_with("Session 61 had been running the same request. "), "{}", said.victim);
    assert!(said.mechanism.unwrap().starts_with("At that moment it was waiting (THREADS, 4.0 s so far)."));

    let blocker = running("52");
    let blocked = waits("61", "LOCK_S", Some(4_000), vec![blocked_by(&blocker)]);
    let said = words(LONG_RUNNING, &blocked, &behind(node(&blocker, WaitPosition::End)));
    assert!(said.mechanism.unwrap().contains("The server named session 52"));
    assert!(said.action.unwrap().contains("session 52"));
}

#[test]
fn a_long_request_that_is_still_compiling_gets_advice_about_compiling() {
    let mut waiting = waits("61", "COMPILE", Some(4_000), vec![]);
    // The server names no statement before it has compiled one.
    waiting.statement_identity = None;
    waiting.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    let compiling = message!("view.request_code.compiling").render();
    for (phase, words) in [(CodePhase::Compiling, compiling), (CodePhase::Ended, long_request())] {
        let identity = CodeIdentity::new(NativeIdentity::new("02AB"));
        waiting.code = Some(RequestCode { identity, content: CodeContent::Unknown, phase });
        let action = words_alone(LONG_RUNNING, &waiting).action.unwrap();
        assert_eq!(action, words, "{phase:?}");
    }
}

/// An engine can have a reason why it knows less about a request that ended soon.
#[test]
fn an_engine_learns_how_long_a_request_that_is_over_had_run() {
    let (gone, late) = (DiagnosticAnalysisIssue::NativeContextGone, DiagnosticAnalysisIssue::not_in_time());
    let ended_soon = message!("view.incident_history.issue", reason = MessageValue::keyword("gone")).render();
    for (condition, ran, issue, words) in [
        (ActivityCondition::LongRunning, 6_000, Some(&gone), ended_soon),
        (ActivityCondition::LongRunning, 12_000, Some(&gone), long_request()),
        (ActivityCondition::LongRunning, 6_000, Some(&late), long_request()),
        (ActivityCondition::LongRunning, 6_000, None, long_request()),
        (ActivityCondition::Blocked, 6_000, Some(&gone), long_request()),
    ] {
        let mut row = running("61");
        row.elapsed_ms = Some(Counter::new(ran));
        let trouble = Trouble::Condition(condition);
        let said = explained(trouble, &row, (DiagnosticLifecycle::Active, issue), &Found::default(), true);
        assert_eq!(said.action.unwrap(), words, "{condition:?} {ran} {issue:?}");
    }
}

#[test]
fn the_end_of_the_incident_decides_what_can_still_become_known() {
    let (gone, late) = (DiagnosticAnalysisIssue::NativeContextGone, DiagnosticAnalysisIssue::not_in_time());
    let mut long = running("61");
    long.elapsed_ms = Some(Counter::new(120_000));
    let lock = waits("61", "LOCK_S", Some(3_000), vec![]);
    for (condition, row) in [(ActivityCondition::LongRunning, long), (ActivityCondition::Blocked, lock)] {
        let cause = |lifecycle, issue| {
            let trouble = Trouble::Condition(condition);
            explained(trouble, &row, (lifecycle, issue), &Found::default(), true).mechanism.unwrap()
        };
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

#[test]
fn a_poll_that_was_cut_off_says_how_many_sessions_it_shows() {
    let blocker = idle("52");
    let rows = [waits("61", "LOCK_S", Some(3_000), vec![blocked_by(&blocker)]), blocker.clone()];
    let mut source = activity_fixture::source(rows.len());
    let said = |source: &Source, trouble, row: usize| {
        let frame = frame(source, &rows, true);
        let place = behind(node(&blocker, WaitPosition::LastKnown));
        let seen = SeenInPoll { frame: &frame, request: &rows[row] };
        let explanation = unanswered(NOT_YET).explain_at(&place, trouble, &seen, ChainReads::default());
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
    let mut blocker = idle("52");
    blocker.client = Some(ActivityClient { application: Some("Reports".into()), user: None, host: None });
    let first = waits("61", "LOCK_X", Some(4_000), vec![blocked_by(&blocker)]);
    let mut second = waits("62", "LOCK_S", Some(12_000), vec![blocked_by(&first)]);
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
        "Session 52 ran nothing at that moment, but it still had an open transaction. Its locks stay until \
         that transaction ends. Session 52 came from application Reports, an unknown login and an unknown host. It isn't known which of its statements made the \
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
    timed.session_context.as_mut().unwrap().last_request_end_age_ms = Some(Counter::new(240_000));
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
    let mut blocker = idle("52");
    blocker.previous = Some(PreviousRequest::Code {
        code: RequestCode {
            identity: CodeIdentity::new(NativeIdentity::new("02AB")),
            content: CodeContent::module(NativeIdentity::new("7"), Some("dbo.close_day".into()), None),
            phase: CodePhase::Ended,
        },
    });
    let waiter = waits("61", "LOCK_X", Some(12_000), vec![blocked_by(&blocker)]);
    let said = |trouble, head: &Point, lock_start| {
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
    let mut busy = running("52");
    busy.open_transactions = Some(1);
    assert!(!said(BLOCKED, &busy, start).contains("ran last"), "its request is still running");
}

/// Session 61 waits for session 60, and session 60 waits for session 71, which has left its transaction open.
fn queue() -> [Point; 3] {
    let head = idle("71");
    let mut middle = waits("60", "LOCK_X", Some(20_000), vec![blocked_by(&head)]);
    middle.client = Some(ActivityClient { application: Some("Reports".into()), user: None, host: None });
    [waits("61", "LOCK_S", Some(5_000), vec![blocked_by(&middle)]), middle, head]
}

/// Session 60 of `queue` blocks the request and waits itself.
fn in_line<'a>(middle: &'a Point, behind: Option<ActivityWaitOwner>, root: Option<WaitNode<'a, Point>>) -> Found<'a> {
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
        "The server named session 60 as the one that blocked it. Session 60 was itself waiting for session 71. Session \
         60 came from application Reports, an unknown login and an unknown host. The chain begins with session 71. \
         Session 71 ran nothing at that moment, but it still had an open transaction. Its locks stay until that \
         transaction ends. It isn't known yet which table or row is locked and which statement locked it."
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

    let mut first = running("71");
    first.client.clone_from(&victim.client);
    let between = blocked_by(&running("65"));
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
    assert!(!mechanism.contains("Session 71") && action.contains(&holders()), "{mechanism} {action}");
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
    assert!(mechanism.contains(named) && said.action.unwrap().contains(&holders()), "{mechanism}");
    let mechanism = words(BLOCKED, &victim, &in_line(&middle, None, None)).mechanism.unwrap();
    assert!(mechanism.contains("Session 60 was itself waiting. Session 60 came from"), "{mechanism}");
}

/// The wait was over before anybody could ask. The server still knew what the lock was on, and who had taken it.
#[test]
fn a_lock_wait_that_is_over_says_what_the_follow_up_still_found() {
    let blocker = idle("52");
    let mut waiter = waits("61", "LOCK_S", Some(3_000), vec![blocked_by(&blocker)]);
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
        let answers = ChainAnswers { answers: vec![waited, held], ..Default::default() };
        let state = (DiagnosticLifecycle::Resolved, None);
        let lock_start = Some(DerivedTransactionStart::DuringRequest);
        let place = Found { lock_start, ..behind(node(&blocker, WaitPosition::End)) };
        let said = explained_with(BLOCKED, &waiter, state, &place, true, &answers);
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
    // The two start times are only a hint, so nobody needs them once the server has named the statement.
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

/// The engine says what the request waited for and what helps. The rest is said as for every other request.
#[test]
fn the_signal_of_an_engine_gets_the_same_words_around_it() {
    let blocker = running("52");
    let waiter = waits("61", "MEMORY", Some(2_000), vec![blocked_by(&blocker)]);
    let own =
        |waited| Trouble::Own(OwnWords::AroundTheWait { waited, action: message!("view.request_code.compiling") });
    let sentence = Some(message!("view.unanswered.chain_head", session = "61"));
    let said = words_alone(own(sentence.clone()), &waiter);
    assert_eq!(
        said.victim,
        "The chain begins with session 61. Session 61 came from application Orders, login shop_app and host web-1."
    );
    assert_eq!(said.mechanism.unwrap(), "The cause of this wait is not known yet.");
    assert_eq!(said.action.unwrap(), message!("view.request_code.compiling").render());
    let said = words(own(sentence), &waiter, &behind(node(&blocker, WaitPosition::End)));
    assert!(said.action.unwrap().contains("what session 52 does in its transaction"), "the blocker counts more");

    let whole = IncidentExplanation { verify: Some(message!("view.unanswered.no_wait")), ..Default::default() };
    let said =
        words(Trouble::Own(OwnWords::Whole(Box::new(whole))), &waiter, &behind(node(&blocker, WaitPosition::End)));
    assert!(said.victim.is_empty() && said.mechanism.is_none() && said.action.is_none(), "nobody adds to it");
}

const END_IT: &str = "If the others can't wait until that transaction ends, END SESSION 52 ends session 52. That rolls back \
                      everything its transaction has changed. Check first that it is still the same session.";
const CLOSE_IT: &str = "ind out in the application of session 52 why it left its transaction open. Every code path has to end \
                        the transaction with COMMIT or ROLLBACK, also after an error.";

/// What helps now comes first, as long as somebody may still wait.
#[test]
fn an_open_transaction_is_ended_only_while_others_may_still_wait_for_it() {
    let blocker = idle("52");
    let waiter = waits("61", "LOCK_X", Some(12_000), vec![blocked_by(&blocker)]);
    let [right, prevent] = [message!("view.case.role.holder"), message!("common.impact.setting")];
    let [right, prevent] = [right.render(), prevent.render()];
    let now = format!("{END_IT} {right} So that it doesn't happen again: f{CLOSE_IT} {prevent}");
    let later = format!("F{CLOSE_IT} {prevent}");
    for (lifecycle, expected) in [
        (DiagnosticLifecycle::Active, &now),
        (DiagnosticLifecycle::Uncertain, &now),
        (DiagnosticLifecycle::NoLongerObserved, &now),
        (DiagnosticLifecycle::NotFollowed, &now),
        (DiagnosticLifecycle::Resolved, &later),
        (DiagnosticLifecycle::Happened, &later),
    ] {
        let place = behind(node(&blocker, WaitPosition::End));
        for (trouble, row, place) in [(BLOCKED, &waiter, place), (IDLE_BLOCKER, &blocker, Found::default())] {
            let said = explained(trouble, row, (lifecycle, None), &place, true).action.unwrap();
            assert_eq!(said, *expected, "{lifecycle:?}");
        }
    }
}

/// A server that only counts who waits shows the session that they wait for, and none of them.
#[test]
fn a_session_that_others_wait_for_is_never_worded_as_the_one_that_waited() {
    let place = |blocker| Found { root: Some(node(blocker, WaitPosition::End)), waiters: 4, ..Found::default() };
    let busy = running("52");
    let said = words(BLOCKED, &busy, &place(&busy));
    assert_eq!(said.victim, "4 sessions waited for session 52, directly or behind others.");
    let mechanism = said.mechanism.unwrap();
    assert!(mechanism.starts_with("Session 52 was running a request at that moment. It isn't known yet which table"));
    assert!(!mechanism.contains("didn't name the session"), "{mechanism}");
    assert!(said.action.unwrap().contains("what session 52 does in its transaction"));

    let left = idle("52");
    let said = words(BLOCKED, &left, &place(&left));
    assert_eq!(said.victim, "4 sessions waited for session 52, directly or behind others.");
    assert!(said.mechanism.unwrap().contains("Its locks stay until that transaction ends."));
    assert!(said.action.unwrap().starts_with(END_IT));
}

#[test]
fn a_client_that_takes_its_rows_slowly_is_the_cause_and_not_the_server() {
    let mut waiter = waits("61", "CLIENT", Some(9_000), vec![]);
    let sent = ActivityCounters { rows_sent: Some(Counter::new(800)), ..ActivityCounters::default() };
    waiter.request_counters = Some(sent);
    let said = words_alone(Trouble::Client, &waiter);
    assert_eq!(
        said.victim,
        "Session 61 waited 9.0 s until its client took the next rows (CLIENT). Session 61 came from application \
         Orders, login shop_app and host web-1."
    );
    let mechanism = said.mechanism.unwrap();
    assert!(mechanism.contains("the cause isn't in the server"), "{mechanism}");
    assert!(said.unknown.is_empty(), "nothing is left to find out: {}", said.unknown);
    assert!(said.action.unwrap().starts_with("Let the application fetch the whole result"));

    waiter.request_counters = Some(ActivityCounters::default());
    let said = words_alone(Trouble::Client, &waiter);
    assert_eq!(
        said.unknown,
        "The server doesn't say whether the client took any rows between two polls. A client that reads slowly looks the \
         same as one that has stopped."
    );
}

/// It takes its rows, so nothing has stopped. The time is what matters, and the client is where it went.
#[test]
fn a_long_request_that_was_waiting_for_its_client_says_so() {
    let mut long = waits("61", "CLIENT", None, vec![]);
    long.elapsed_ms = Some(Counter::new(1_200_000));
    let said = words_alone(LONG_RUNNING, &long).mechanism.unwrap();
    assert!(said.starts_with("At that moment it was waiting for its client to take the next rows (CLIENT)."), "{said}");
}

/// The poll can't tell more than its server does.
#[test]
fn only_a_server_that_names_every_wait_says_that_a_long_request_waited_for_nothing() {
    let mut running = running("61");
    let said = |request: &Point, requests| {
        let source = activity_fixture::source(1);
        let frame = frame(&source, std::slice::from_ref(request), true);
        let seen = SeenInPoll { frame: &frame, request };
        let words = Unanswered { requests, ..unanswered(NOT_YET) }.explain(LONG_RUNNING, &seen, ChainReads::default());
        (words.claims.first().map(|(_, said)| said.render()), words.action.is_some())
    };
    let some = Some(RequestPolicy { names_every_wait: false, ..WORDS });
    let nothing = Some("At that moment it wasn't waiting for anything.".into());
    assert_eq!(said(&running, Some(WORDS)), (nothing, true));
    let no_lock = Some("At that moment it wasn't waiting for a lock.".to_owned());
    assert_eq!(said(&running, some), (no_lock.clone(), true));
    assert_eq!(said(&running, None), (no_lock, false), "an engine without words of its own");
    running.waiting_on_lock = None;
    assert_eq!(said(&running, some), (None, true));
    let computing = waits("61", "ON_CPU", Some(5), vec![]);
    let on_cpu = Some("At that moment it was using a CPU or waiting for one (ON_CPU).".into());
    assert_eq!(said(&computing, some), (on_cpu, true));
}

#[test]
fn the_rows_of_the_poll_say_who_stands_where() {
    let head = idle("52");
    let middle = waits("60", "LOCK_X", Some(20_000), vec![blocked_by(&head)]);
    let victim = waits("61", "LOCK_S", Some(5_000), vec![blocked_by(&middle)]);
    let rows = [victim, middle, head];
    let source = activity_fixture::source(rows.len());
    let frame = frame(&source, &rows, true);
    let of = |trouble, row: usize| {
        let seen = SeenInPoll { frame: &frame, request: &rows[row] };
        unanswered(NOT_YET).explain(trouble, &seen, ChainReads::default())
    };
    let said = told(&of(BLOCKED, 0));
    assert!(said.contains("Session 60 was itself waiting for session 52."), "{said}");
    assert!(said.contains("The chain begins with session 52."), "{said}");
    let waited = of(IDLE_BLOCKER, 2).victim_summary.unwrap().render();
    assert!(waited.starts_with("2 sessions waited for session 52, directly or behind others."), "{waited}");
}

/// Otherwise a later answer replaces the cause that the poll already had, or an incident without a cause claims to have one.
#[test]
fn only_for_a_slow_client_does_the_poll_already_have_the_cause() {
    let known = |trigger: &SharedTrigger| poll_has_the_cause(Trigger::Shared(*trigger));
    let with_cause: Vec<_> = SharedTrigger::ALL.iter().filter(|trigger| known(trigger)).collect();
    assert_eq!(with_cause, [&SharedTrigger::ClientWait]);
}
