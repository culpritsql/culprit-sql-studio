use super::{LiveRead, answer};
use crate::{
    blocking::{
        SeenAt, analyze_graph_in,
        made_up_engine::{
            ENGINE, Point, idle_session, in_transaction, index, receipt, request, session_owner, waits_on,
        },
        taking_part,
    },
    case::{Case, JudgedCase, Role, Status, who},
    test_grammar::STATEMENT_GRAMMAR,
};
use culprit_model::{
    ActivityScopeBasis, ClientName, Counter, EngineId, NativeIdentity,
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityWaitOwner, EvidenceOrigin, Session,
    activity::{CodeContent, CodeIdentity, CodePhase, RequestCode},
    blocking::{Blocking, BlockingChain},
    derived_diagnosis::{
        DerivedCase,
        participants::{DerivedActor, DerivedParticipants},
    },
};
use std::collections::BTreeMap;

const AT: &str = "2026-11-13T11:00:00.1Z";

fn client(name: &str) -> Option<ActivityClient> {
    Some(ActivityClient { application: None, user: Some(ClientName::from(name)), host: None })
}

fn text(sql: &DefinitionPayload) -> Result<String, PayloadUnavailable> {
    match sql {
        DefinitionPayload::Available { text, .. } => Ok(text.to_string()),
        DefinitionPayload::Unavailable { reason } => Err(*reason),
    }
}

/// What the live view shows of the same row.
fn on_screen(row: &Point) -> Session {
    let blocker = row.wait.as_ref().and_then(|wait| wait.owners.first()).map(|owner| match owner {
        ActivityWaitOwner::Session { id, .. } => id.clone(),
        other => panic!("not a session: {other:?}"),
    });
    let ms = |counter: Option<culprit_model::Counter>| counter.map(|ms| ms.get() as f64);
    let (sql, sql_unavailable) = Session::sql_or_reason(text(&row.statement), None);
    Session {
        resource_usage: None,
        progress_eligible: None,
        blocking_status: row.blocking_status.is_concluded().then_some(row.blocking_status),
        sql_context: None,
        code: None,
        activity_key: Some(row.key.clone()),
        action_target: None,
        id: row.key.session.id.clone(),
        user: row.client.as_ref().and_then(|client| client.user.clone()),
        application: None,
        host: None,
        database: row.database.clone(),
        state: row.state.clone(),
        command: None,
        wait: row.wait.as_ref().and_then(|wait| wait.native_type.clone()),
        waiting_on_lock: row.waiting_on_lock,
        wait_resources: None,
        wait_ms: row.wait.as_ref().and_then(|wait| ms(wait.elapsed_ms)),
        blocked_by: blocker,
        elapsed_ms: ms(row.elapsed_ms),
        transaction_ms: row.open_transactions.map(|_| 15_000.0),
        cpu_ms: None,
        reads: None,
        sql,
        sql_unavailable,
        maintenance: None,
    }
}

/// 75 waits for 62, whose SQL this login may not see, and that for 61, which has a transaction open and runs nothing.
fn rows() -> Vec<Point> {
    let mut head = in_transaction(idle_session("61"), "7001");
    head.client = client("billing");
    let mut middle = request("62");
    middle.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
    waits_on(&mut middle, vec![session_owner(&head)]);
    let mut waiter = request("75");
    waiter.client = client("shop");
    // The collector gets it without its values. The screen takes them out itself.
    waiter.statement = DefinitionPayload::from_redacted_text("SELECT ?".into());
    waits_on(&mut waiter, vec![session_owner(&middle)]);
    vec![head, middle, waiter]
}

fn chains(sessions: &[Session]) -> Blocking<()> {
    analyze_graph_in(&ENGINE, sessions, &[], &[]).unwrap()
}

fn judged(sessions: &[Session], is_complete: bool) -> DerivedCase {
    *answered(sessions, is_complete).case.unwrap()
}

fn answered(sessions: &[Session], is_complete: bool) -> BlockingChain<()> {
    let mut blocking = chains(sessions);
    let read = LiveRead {
        engine: &EngineId::from_static("made-up"),
        grammar: &STATEMENT_GRAMMAR,
        taken_at: AT,
        sessions,
        is_complete,
    };
    assert_eq!(answer(&mut blocking, &ENGINE, &read), None);
    blocking.chains.remove(0)
}

type Part = (String, Vec<Role>, Vec<Result<String, PayloadUnavailable>>);

/// Who took part, in which roles, and what is known of the statement or why nothing is.
fn parts(case: &DerivedParticipants) -> Vec<Part> {
    let mut parts: Vec<_> = case
        .entries
        .iter()
        .map(|entry| {
            let session = match entry.actor.as_ref().unwrap() {
                DerivedActor::Activity(key) => key.session.id.clone(),
                other => panic!("not a session: {other:?}"),
            };
            let roles = [Role::Affected, Role::IntermediateBlocker, Role::HeadBlocker, Role::LastKnownBlocker];
            let roles = roles.into_iter().filter(|role| entry.is(*role)).collect();
            (session, roles, entry.statements.iter().map(|known| text(&known.statement().sql)).collect())
        })
        .collect();
    parts.sort_by(|one, other| one.0.cmp(&other.0));
    parts
}

#[test]
fn the_screen_names_the_only_candidate_as_likely() {
    let said = |status: Option<ActivityBlockingStatus>| {
        let mut sessions: Vec<_> = rows().iter().map(on_screen).collect();
        sessions[1].blocking_status = status;
        let headline = chains(&sessions).chains.remove(0).headline.to_string();
        let case = judged(&sessions, true);
        let in_case = case.headline.as_ref().map(|said| said.message().render()).unwrap();
        [headline, in_case].map(|said| said.contains("That the others wait for it is likely, not certain."))
    };
    assert_eq!(said(Some(ActivityBlockingStatus::OnlyCandidate)), [true, true]);
    assert_eq!(said(None), [false, false]);
}

#[test]
fn the_screen_and_the_collector_give_the_same_answer_for_the_same_rows() {
    let rows = rows();
    let captured: BTreeMap<_, _> = rows.iter().map(|row| (row.key.clone(), receipt(row))).collect();
    let receipts = captured.iter().map(|(key, receipt)| (key.clone(), receipt)).collect();
    let index = index(&rows);
    let mut case = Case::default();
    case.merge(taking_part(&SeenAt::new(&index, &receipts, AT, true), &rows[1].key, None, &ENGINE).unwrap()).unwrap();
    let JudgedCase { verdict, participants, .. } = case.judge(who::LOCK_HOLDER);

    let live = judged(&rows.iter().map(on_screen).collect::<Vec<_>>(), true);
    assert!(live.is_valid());
    assert_eq!(live.status, verdict.status);
    assert_eq!(live.headline.as_ref().unwrap().text(), verdict.headline.unwrap().render());
    assert_eq!(parts(&live.participants), parts(&participants));
    assert_eq!(live.participants.edges.len(), participants.edges.len());
    let hidden = &parts(&live.participants)[1].2;
    assert_eq!(*hidden, [Err(PayloadUnavailable::Restricted)], "the answer says why it has no SQL");
    let roles: Vec<_> = parts(&live.participants).into_iter().map(|(session, roles, _)| (session, roles)).collect();
    assert_eq!(roles[0], ("61".into(), vec![Role::HeadBlocker]));
    assert!(roles[1].1.contains(&Role::IntermediateBlocker) && roles[2].1.contains(&Role::Affected), "{roles:?}");
}

#[test]
fn an_answer_from_the_screen_says_that_it_is_one_look_that_nobody_keeps() {
    let sessions: Vec<_> = rows().iter().map(on_screen).collect();
    let case = judged(&sessions, true);
    let evidence: Vec<_> = case.participants.evidence().collect();
    assert!(!evidence.is_empty());
    for receipt in evidence {
        assert_eq!(receipt.origin, EvidenceOrigin::LiveView);
        assert_eq!(sessions[receipt.row_ordinal as usize].id, session_of(receipt));
    }
    let reasons: Vec<_> = case.confidence.reasons.iter().map(|reason| reason.text()).collect();
    assert_eq!(
        reasons[reasons.len() - 2..],
        [
            "This is one look at the server. It can't say how often this happens.",
            "The evidence for this exists only in this view until somebody saves it.",
        ]
    );
}

fn session_of(receipt: &culprit_protocol::DiagnosticEvidenceRef) -> String {
    match &receipt.native_key {
        culprit_protocol::NativeRecordIdentity::Activity(key) => key.session.id.clone(),
        culprit_protocol::NativeRecordIdentity::Operational { key, .. } => key.clone(),
        other => panic!("not a session: {other:?}"),
    }
}

#[test]
fn who_leads_a_chain_is_known_only_if_the_view_is_complete() {
    let mut sessions: Vec<_> = rows().iter().map(on_screen).collect();
    let head = |case: &DerivedCase, role| case.participants.entries.iter().any(|entry| entry.is(role));
    assert!(head(&judged(&sessions, true), Role::HeadBlocker));
    // Whoever is missing may stand before the one that is on the screen.
    let shortened = judged(&sessions, false);
    assert!(!head(&shortened, Role::HeadBlocker) && head(&shortened, Role::LastKnownBlocker));
    // Only its number is known: it may wait for somebody as well.
    sessions.remove(0);
    let unseen = judged(&sessions, false);
    assert!(!head(&unseen, Role::HeadBlocker) && head(&unseen, Role::LastKnownBlocker));
    assert_eq!(unseen.status, Status::Unestablished);
}

/// The words above the chain say the same as the answer below it.
#[test]
fn the_words_about_a_chain_leave_its_head_open_only_if_the_view_can_lack_a_wait() {
    let sessions: Vec<_> = rows().iter().map(on_screen).collect();
    assert!(sessions.iter().all(|session| session.blocking_status.is_none()), "no row says anything about it");
    for (is_complete, is_open) in [(true, false), (false, true)] {
        let chain = answered(&sessions, is_complete);
        assert_eq!(
            chain.headline.ends_with("Whether it was waiting itself isn't known."),
            is_open,
            "{}",
            chain.headline
        );
        assert_eq!(chain.advice.ends_with("waits for another one before you end it."), is_open, "{}", chain.advice);
    }
}

#[test]
fn a_session_without_an_identity_of_its_own_is_named_by_its_number() {
    let mut sessions: Vec<_> = rows().iter().map(on_screen).collect();
    sessions.iter_mut().for_each(|session| session.activity_key = None);
    let case = judged(&sessions, true);
    assert!(case.is_valid());
    let said = serde_json::to_string(&case).unwrap();
    assert!(!said.contains(super::ONLY_IN_THIS_LOOK), "{said}");
    let named: Vec<_> = case.participants.entries.iter().map(|entry| entry.actor.clone().unwrap()).collect();
    assert_eq!(named.len(), 3);
    for actor in named {
        assert!(matches!(
            actor,
            DerivedActor::WaitOwner(culprit_protocol::ActivityWaitOwner::Session { generation: None, .. })
        ));
    }
    // The waits still lead from one to the next.
    assert_eq!(case.participants.edges.len(), 2);
    // Within one look a number means one session, so the one at the head is known.
    assert_eq!(case.status, Status::ActorOnly);
}

#[test]
fn a_statement_from_before_is_never_shown_as_the_one_that_runs() {
    let mut rows = rows();
    rows[0].statement = DefinitionPayload::from_redacted_text("UPDATE stock SET n = ?".into());
    let mut sessions: Vec<_> = rows.iter().map(on_screen).collect();
    sessions[0].sql = Some("UPDATE stock SET n = 41".into());
    sessions[0].sql_context = Some(culprit_protocol::SessionStatementContext::PriorSessionBatch);
    let case = judged(&sessions, true);
    let head = case.participants.entries.iter().find(|entry| entry.is(Role::HeadBlocker)).unwrap();
    let [culprit_protocol::derived_diagnosis::participants::DerivedParticipantStatement::Previous { statement }] =
        head.statements.as_slice()
    else {
        panic!("{:?}", head.statements)
    };
    let shown = text(&statement.sql).unwrap();
    assert!(shown.starts_with("UPDATE stock") && !shown.contains("41"), "{shown}");
    assert_eq!(case.status, Status::ActorOnly);
}

#[test]
fn a_session_of_the_database_that_runs_nothing_is_no_request() {
    let sessions: Vec<_> = rows().iter().map(on_screen).collect();
    let blocking = chains(&sessions);
    let nodes = super::nodes(&blocking.chains[0].tree);
    let row = |id: &str| nodes[id].row(&nodes, &ENGINE, &STATEMENT_GRAMMAR).unwrap().0;
    assert_eq!((row("61").idle, row("61").scope), (true, ActivityScopeBasis::SessionDatabase));
    assert_eq!((row("62").idle, row("62").scope), (false, ActivityScopeBasis::RequestDatabase));
    let session = row("61").key.session;
    let owner = ActivityWaitOwner::Session { id: session.id, generation: Some(session.generation) };
    assert_eq!(row("62").wait.unwrap().owners, [owner]);
}

/// The server gave no statement for the request, so the procedure around it is all that the screen can name.
#[test]
fn the_code_stands_in_for_a_statement_that_the_server_did_not_give() {
    let code = RequestCode {
        identity: CodeIdentity::new(NativeIdentity::new("A1")),
        content: CodeContent::module(NativeIdentity::new("42"), Some("billing.close_month".into()), None),
        phase: CodePhase::Running,
    };
    let mut sessions: Vec<_> = rows().iter().map(on_screen).collect();
    sessions.iter_mut().for_each(|session| session.code = Some(code.clone()));
    let blocking = chains(&sessions);
    let nodes = super::nodes(&blocking.chains[0].tree);
    let shown = |id: &str| nodes[id].row(&nodes, &ENGINE, &STATEMENT_GRAMMAR).unwrap().0.code;
    assert_eq!(shown("62"), Some(code));
    assert_eq!(shown("75"), None, "its statement is known");
    assert_eq!(shown("61"), None, "it runs nothing");
}

/// A driver can give a number that no clock had. The view would say 0 ms, or 584 million years.
#[test]
fn only_a_time_that_can_have_passed_is_shown() {
    assert_eq!(super::count(Some(1_500.9)), Some(Counter::new(1_500)));
    assert_eq!(super::count(Some(0.0)), Some(Counter::new(0)));
    for never in [-1.0, f64::INFINITY, f64::NAN] {
        assert_eq!(super::count(Some(never)), None, "{never}");
    }
}
