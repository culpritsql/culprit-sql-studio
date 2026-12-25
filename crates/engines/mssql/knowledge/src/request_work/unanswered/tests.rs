use super::*;
use crate::{
    activity::MssqlActivityPoint,
    test_support::{
        activity::{ActivitySource, frame, idle, receipts},
        page_waits::{request, waiting},
        request_memory::context,
    },
};
use culprit_model::{
    Counter, identity::SessionLifecycle, reports::dashboard::TileStatus, wait_resources::WaitResourceKind,
};
use culprit_protocol::{
    UnknownWaitOwner,
    activity::{ActivitySessionContext, ActivityWait},
    blocking::{BlockNode, HeadKind},
};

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

/// A session of a blocking chain with those who wait behind it.
fn node(owner: &MssqlActivityPoint, children: Vec<BlockNode<()>>) -> BlockNode<()> {
    BlockNode {
        key: owner.key.session.id.clone(),
        session: owner.key.session.id.clone(),
        owner: Some(blocked_by(owner)),
        transaction: None,
        context: None,
        lock: None,
        waits_for: None,
        children,
    }
}

fn chains(heads: Vec<BlockNode<()>>) -> Blocking<()> {
    let chain = |tree: BlockNode<()>| BlockingChain {
        head: tree.session.clone(),
        head_kind: HeadKind::Unknown,
        head_ms: None,
        transaction_ms: None,
        waiters: tree.descendants().len() as u32,
        longest_wait_ms: None,
        status: TileStatus::Watch,
        wait_type: None,
        lock: None,
        headline: String::new().into(),
        advice: String::new().into(),
        tree,
    };
    let chains: Vec<_> = heads.into_iter().map(chain).collect();
    Blocking { waiting: chains.iter().map(|chain| chain.waiters).sum(), chains }
}

const BLOCKED: Trouble = Trouble::Condition(Some(ActivityCondition::Blocked));
const LONG_RUNNING: Trouble = Trouble::Condition(Some(ActivityCondition::LongRunning));
const IDLE_BLOCKER: Trouble = Trouble::Condition(Some(ActivityCondition::IdleBlocker));

struct Words {
    victim: String,
    mechanism: Option<String>,
    action: Option<String>,
}

fn words(trouble: Trouble<'_>, rows: &[MssqlActivityPoint]) -> Words {
    words_when(trouble, rows, DiagnosticLifecycle::Active, None)
}

fn words_of_chain(trouble: Trouble<'_>, rows: &[MssqlActivityPoint], chains: &Blocking<()>, complete: bool) -> Words {
    explained(trouble, rows, (DiagnosticLifecycle::Active, None), Some(chains), complete)
}

fn words_when(
    trouble: Trouble<'_>,
    rows: &[MssqlActivityPoint],
    lifecycle: DiagnosticLifecycle,
    issue: Option<&DiagnosticAnalysisIssue>,
) -> Words {
    explained(trouble, rows, (lifecycle, issue), None, true)
}

fn explained(
    trouble: Trouble<'_>,
    rows: &[MssqlActivityPoint],
    (lifecycle, issue): (DiagnosticLifecycle, Option<&DiagnosticAnalysisIssue>),
    chains: Option<&Blocking<()>>,
    complete: bool,
) -> Words {
    let context = context();
    let source = ActivitySource::read(&context, &context.observed_from, rows.len());
    let receipts = receipts(&source, rows);
    let frame = frame(&source, rows, &receipts, complete);
    let explanation: IncidentExplanation<()> = explain(trouble, lifecycle, issue, &frame, chains, &rows[0]).unwrap();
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
fn an_idle_blocker_says_how_long_it_was_idle_and_who_waited_for_it() {
    let mut blocker = idle("52", "7001");
    blocker.client = Some(ActivityClient { application: Some("Reports".into()), user: None, host: None });
    let first = waits("61", "LCK_M_X", Some(4_000), vec![blocked_by(&blocker)]);
    let mut second = waits("62", "LCK_M_S", Some(12_000), vec![blocked_by(&first)]);
    second.client = None;
    let third = waits("63", "LCK_M_S", None, vec![blocked_by(&blocker)]);
    // The chain also knows session 62, and this wait of it is not for another session.
    let mut parallel = waits("62", "CXPACKET", Some(90_000), vec![blocked_by(&second)]);
    parallel.key.request.as_mut().unwrap().id = "1".into();
    let waiting = chains(vec![node(&blocker, vec![node(&first, vec![node(&second, vec![])]), node(&third, vec![])])]);

    let rows = [blocker.clone(), first.clone(), second, third, parallel];
    let said = words_of_chain(IDLE_BLOCKER, &rows, &waiting, true);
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
    let partly = words_of_chain(IDLE_BLOCKER, &rows, &waiting, false).victim;
    assert!(partly.starts_with("At least 3 sessions waited for session 52"), "{partly}");

    blocker.transaction_age_ms = Some(Counter::new(300_000));
    blocker.session_context = Some(Box::new(ActivitySessionContext {
        lifecycle: SessionLifecycle::Unknown,
        login_age_ms: None,
        last_request_end_age_ms: Some(Counter::new(240_000)),
        client_library: None,
        client_process_id: None,
        native: None,
    }));
    let one = chains(vec![node(&blocker, vec![node(&first, vec![])])]);
    let said = words_of_chain(IDLE_BLOCKER, &[blocker, first], &one, true);
    assert_eq!(
        said.victim,
        "One session waited for session 52. The longest measured wait was 4.0 s, by session 61. Session 61 came from \
         application Orders, login shop_app and host web-1."
    );
    assert!(said.mechanism.unwrap().starts_with(
        "Session 52 had run nothing for 4 min, but it still had an open transaction, which had begun 5 min earlier."
    ));
}

#[test]
fn an_idle_blocker_without_its_own_chain_names_nobody_else() {
    let blocker = idle("52", "7001");
    let other = idle("53", "7002");
    let waiter = waits("61", "LCK_M_X", Some(4_000), vec![blocked_by(&other)]);
    let foreign = chains(vec![node(&other, vec![node(&waiter, vec![])])]);
    for chains in [None, Some(&foreign)] {
        let rows = [blocker.clone(), other.clone(), waiter.clone()];
        let said = explained(IDLE_BLOCKER, &rows, (DiagnosticLifecycle::Active, None), chains, true);
        assert!(said.victim.is_empty(), "{}", said.victim);
        assert!(said.mechanism.unwrap().contains("Session 52 ran nothing at that moment"));
    }
}

/// Session 61 waits for session 60, and session 60 waits for session 71, which has left its transaction open.
fn queue() -> [MssqlActivityPoint; 3] {
    let head = idle("71", "7001");
    let mut middle = waits("60", "LCK_M_X", Some(20_000), vec![blocked_by(&head)]);
    middle.client = Some(ActivityClient { application: Some("Reports".into()), user: None, host: None });
    [waits("61", "LCK_M_S", Some(5_000), vec![blocked_by(&middle)]), middle, head]
}

#[test]
fn a_blocker_that_waits_itself_leads_to_the_head_of_the_chain() {
    let rows = queue();
    let [victim, middle, head] = &rows;
    let direct = chains(vec![node(head, vec![node(middle, vec![node(victim, vec![])])])]);
    let said = words_of_chain(BLOCKED, &rows, &direct, true);
    assert_eq!(
        said.mechanism.unwrap(),
        "SQL Server named session 60 as the one that blocked it. Session 60 was itself waiting for session 71. Session \
         60 came from application Reports, an unknown login and an unknown host. The chain begins with session 71. \
         Session 71 ran nothing at that moment, but it still had an open transaction. It isn't known yet which table \
         or row is locked and which statement locked it."
    );
    let action = said.action.unwrap();
    assert!(action.contains("session 71") && action.contains("why it left its transaction open"), "{action}");

    let mut first = request("71");
    first.client.clone_from(&victim.client);
    let between = waits("65", "LCK_M_X", None, vec![blocked_by(&first)]);
    let middle = waits("60", "LCK_M_X", None, vec![blocked_by(&between)]);
    let line = node(&first, vec![node(&between, vec![node(&middle, vec![node(victim, vec![])])])]);
    let said = words_of_chain(BLOCKED, &[victim.clone(), middle, between, first], &chains(vec![line]), true);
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
fn a_chain_without_a_proven_head_names_only_what_sql_server_named() {
    let rows = queue();
    let line = |rows: &[MssqlActivityPoint; 3]| {
        let [victim, middle, head] = rows;
        node(head, vec![node(middle, vec![node(victim, vec![])])])
    };
    let one = |rows: &[MssqlActivityPoint; 3]| chains(vec![line(rows)]);
    let (mut circle, mut unsure, mut reused) = (rows.clone(), rows.clone(), rows.clone());
    circle[2] = waits("71", "LCK_M_X", Some(1_000), vec![blocked_by(&rows[0])]);
    unsure[2].blocking_status = ActivityBlockingStatus::Unknown;
    reused[2].session_context = Some(Box::new(ActivitySessionContext {
        lifecycle: SessionLifecycle::PoolResetPrelogin,
        login_age_ms: None,
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: None,
    }));
    let second = node(&idle("72", "7002"), vec![node(&rows[1], vec![])]);
    let unseen = rows[..2].to_vec();
    for (case, polled, chains) in [
        ("not recorded", unseen, one(&rows)),
        ("a circle", circle.to_vec(), one(&circle)),
        ("an unknown wait", unsure.to_vec(), one(&unsure)),
        ("a reused session", reused.to_vec(), one(&reused)),
        ("two chains", rows.to_vec(), chains(vec![line(&rows), second])),
        ("no chain", rows.to_vec(), chains(vec![])),
    ] {
        let said = words_of_chain(BLOCKED, &polled, &chains, true);
        let mechanism = said.mechanism.unwrap();
        assert!(mechanism.contains("Session 60 was itself waiting for session 71."), "{case}: {mechanism}");
        assert!(!mechanism.contains("chain") && !mechanism.contains("Session 71"), "{case}: {mechanism}");
        assert!(said.action.unwrap().contains("sys.dm_tran_locks"), "{case}");
    }
}

#[test]
fn a_blocker_that_waits_for_no_single_session_says_only_that_it_waited() {
    let orphaned = ActivityWaitOwner::Transaction { native_id: "-2".into(), owner: TransactionWaitOwner::Orphaned };
    let [victim, middle, head] = queue();
    let waited = |owners: Vec<ActivityWaitOwner>| {
        let mut middle = middle.clone();
        middle.wait.as_mut().unwrap().owners = owners;
        let said = words_of_chain(BLOCKED, &[victim.clone(), middle, head.clone()], &chains(vec![]), true);
        (said.mechanism.unwrap(), said.action.unwrap())
    };
    let (mechanism, action) = waited(vec![orphaned.clone()]);
    let named = "Session 60 was itself waiting. An orphaned distributed transaction blocked it.";
    assert!(mechanism.contains(named) && action.contains("sys.dm_tran_locks"), "{mechanism}");
    let (mechanism, _) = waited(vec![blocked_by(&head), orphaned]);
    assert!(mechanism.contains("Session 60 was itself waiting. Session 60 came from"), "{mechanism}");
    // The workers of its parallel request wait for each other.
    let (mechanism, action) = waited(vec![blocked_by(&middle)]);
    assert!(mechanism.contains("Session 60 was running a request at that moment."), "{mechanism}");
    assert!(action.contains("what session 60 does in its transaction"), "{action}");
}

#[test]
fn an_incident_without_a_condition_says_nothing() {
    let said = words(Trouble::Condition(None), &[idle("52", "7001")]);
    assert!(said.victim.is_empty() && said.mechanism.is_none() && said.action.is_none());
}

/// Without a statement the wait and the command say what the request was doing. Nothing else is guessed.
#[test]
fn a_request_without_a_statement_is_described_only_by_its_wait_its_command_and_its_text() {
    use culprit_model::{
        NativeIdentity,
        plan::{DefinitionPayload, PayloadUnavailable},
    };
    let of = |wait: &str, command: &str, handle: &str, content| {
        let mut point = waits("42", wait, None, vec![]);
        let identity = crate::request_work::mssql_request_code_identity(handle, 7).unwrap();
        (point.command, point.code) = (Some(command.into()), Some(RequestCode { identity, content }));
        without_statement(&point).unwrap().render()
    };
    let batch = |text| CodeContent::Batch { text };
    let text = || batch(DefinitionPayload::from_redacted_text("SELECT ?".into()));
    let unread = || batch(DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized });
    let module = |name: Option<&str>| {
        CodeContent::module(NativeIdentity::new("10000").qualified("database_id", "7"), name.map(str::to_owned))
    };
    let compiling = "SQL Server was still compiling the code of this request, so it named no statement of it.";
    let ended = "The last statement of this request had ended, but the request itself hadn't.";
    let unknown = "SQL Server named no current statement of this request, so it isn't known which one this is about.";
    let whole = "Any SQL shown for the request is its whole batch.";
    let queue = "RESOURCE_SEMAPHORE_QUERY_COMPILE";
    let close_day = "The request was in app.close_day.";
    for (wait, command, handle, content, expected) in [
        (queue, "SELECT", "02AB", text(), format!("{compiling} {whole}")),
        (queue, "SELECT", "02AB", unread(), compiling.into()),
        (queue, "SELECT", "04AB", CodeContent::Unknown, compiling.into()),
        (queue, "SELECT", "03AB", module(Some("app.close_day")), format!("{compiling} {close_day}")),
        ("PAGELATCH_EX", "AWAITING COMMAND", "03AB", module(Some("app.close_day")), format!("{ended} {close_day}")),
        ("PAGELATCH_EX", "AWAITING COMMAND", "02AB", unread(), unknown.into()),
        ("PAGELATCH_EX", "EXECUTE", "04AB", CodeContent::Unknown, ended.into()),
        ("PAGELATCH_EX", "EXECUTE", "02AB", unread(), unknown.into()),
        ("LCK_M_X", "EXECUTE", "04AB", CodeContent::Unknown, unknown.into()),
        ("PAGELATCH_EX", "SELECT", "04AB", CodeContent::Unknown, unknown.into()),
        ("LCK_M_SCH_S", "SELECT", "02AB", text(), format!("{unknown} {whole}")),
    ] {
        assert_eq!(of(wait, command, handle, content), expected, "{wait} {command} {handle}");
    }
    let unnamed = of("PAGELATCH_EX", "AWAITING COMMAND", "03AB", module(None));
    assert!(unnamed.contains("SELECT OBJECT_NAME(10000, 7)") && unnamed.contains("VIEW DEFINITION"), "{unnamed}");
    assert!(without_statement(&waits("42", "LCK_M_S", None, vec![])).is_none(), "it had a statement or no text at all");
}
