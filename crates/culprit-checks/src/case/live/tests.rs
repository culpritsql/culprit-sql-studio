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
    ActivityScopeBasis, ClientName, EngineId, NativeIdentity,
    derived_diagnosis::DerivedSessionState,
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
    profile::UNKNOWN_SESSION_STATE,
};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityWaitOwner, EvidenceOrigin, Session,
    activity::{CodeContent, CodeIdentity, CodePhase, RequestCode},
    blocking::{Blocking, BlockingChain},
    derived_diagnosis::{
        DerivedCase,
        participants::{DerivedActor, DerivedParticipant, DerivedParticipants},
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

fn code(phase: CodePhase) -> RequestCode {
    RequestCode {
        identity: CodeIdentity::new(NativeIdentity::new("A1")),
        content: CodeContent::module(NativeIdentity::new("42"), Some("billing.close_month".into()), None),
        phase,
    }
}

fn the_one_with(role: Role, case: &DerivedCase) -> &DerivedParticipant {
    let mut entries = case.participants.entries.iter().filter(|entry| entry.is(role));
    entries.next().filter(|_| entries.next().is_none()).unwrap()
}

/// SQL Server names the statement of an encrypted procedure and keeps its text. Such a session was left out without a word:
/// the chain then ended at it, and nobody learned who stood behind it, or whose session it was.
#[test]
fn a_chain_goes_on_through_a_session_whose_procedure_hides_its_statement() {
    let said = |case: &DerivedCase, role: Role| {
        let one = the_one_with(role, case);
        let [known] = one.statements.as_slice() else { panic!("{:?}", one.statements) };
        let statement = known.statement();
        (statement.code.clone().unwrap().content, text(&statement.sql))
    };
    let hidden = || (code(CodePhase::Running).content, Err(PayloadUnavailable::Encrypted));

    let mut in_the_middle: Vec<_> = rows().iter().map(on_screen).collect();
    (in_the_middle[1].code, in_the_middle[1].sql_unavailable) =
        (Some(code(CodePhase::Running)), Some(PayloadUnavailable::Encrypted));
    let case = judged(&in_the_middle, true);
    assert_eq!(said(&case, Role::IntermediateBlocker), hidden());
    assert_eq!(the_one_with(Role::HeadBlocker, &case).client, client("billing"));
    assert_eq!((case.status, case.participants.edges.len()), (Status::ActorOnly, 2));

    let mut rows = rows();
    rows[0] = Point { client: client("billing"), ..request("61") };
    rows[0].statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Encrypted };
    let mut at_the_head: Vec<_> = rows.iter().map(on_screen).collect();
    at_the_head[0].code = Some(code(CodePhase::Running));
    let case = judged(&at_the_head, true);
    assert_eq!(said(&case, Role::HeadBlocker), hidden());
    assert_eq!(the_one_with(Role::HeadBlocker, &case).client, client("billing"));
}

/// Nobody notices a session that is missing in a chain. So nothing that the server says of its code ever takes it out.
#[test]
fn a_session_stays_in_its_chain_whatever_its_code_says() {
    // A phase that is new needs its place here.
    let next = |phase: &CodePhase| match phase {
        CodePhase::Compiling => Some(CodePhase::Running),
        CodePhase::Running => Some(CodePhase::Ended),
        CodePhase::Ended => Some(CodePhase::Unknown),
        CodePhase::Unknown => None,
    };
    let phases = std::iter::successors(Some(CodePhase::Compiling), next).map(Some).chain([None]);
    for phase in phases {
        for sql in [None, Some("UPDATE stock SET n = 41")] {
            for head in [request("61"), idle_session("61"), in_transaction(idle_session("61"), "7001")] {
                let mut sessions: Vec<_> = rows().iter().map(on_screen).collect();
                sessions[0] = Session {
                    sql: sql.map(Into::into),
                    sql_unavailable: sql.is_none().then_some(PayloadUnavailable::Restricted),
                    code: phase.map(code),
                    ..on_screen(&head)
                };
                let blocking = chains(&sessions);
                let nodes = super::nodes(&blocking.chains[0].tree);
                let case = format!("{phase:?}, {sql:?}, {:?}", head.state);
                let (row, _) = nodes["61"].row(&nodes, &ENGINE, &STATEMENT_GRAMMAR).expect(&case);
                let is_all_there_is = !head.idle && sql.is_none();
                assert_eq!(row.code.is_some(), is_all_there_is && phase.is_some(), "{case}");
                assert_eq!(
                    row.code.map(|code| code.content),
                    phase.map(|phase| code(phase).content).filter(|_| is_all_there_is)
                );
            }
        }
    }
}

/// PostgreSQL doesn't show a login without the right for it what the sessions of others do. Their names are there, and what
/// the server does show of the others stays.
#[test]
fn the_answer_names_a_session_whose_state_is_hidden_and_does_not_say_that_it_runs() {
    let did = |sessions: &[Session]| {
        let case = judged(sessions, true);
        [Role::HeadBlocker, Role::IntermediateBlocker].map(|role| {
            let one = the_one_with(role, &case);
            (one.client.clone(), one.sightings[0].state, one.sightings[0].native_state.clone())
        })
    };
    let sessions: Vec<_> =
        rows().iter().map(|row| Session { activity_key: None, state: "busy".into(), ..on_screen(row) }).collect();
    let (runs, waits, busy) = (DerivedSessionState::Running, DerivedSessionState::Waiting, Some("busy".to_owned()));
    let all_shown = [(client("billing"), Some(runs), busy.clone()), (None, Some(waits), busy)];
    assert_eq!(did(&sessions), all_shown);
    for (hidden, known) in [(0, None), (1, Some(waits))] {
        let mut sessions = sessions.clone();
        sessions[hidden].state = UNKNOWN_SESSION_STATE.into();
        let mut expected = all_shown.clone();
        (expected[hidden].1, expected[hidden].2) = (known, None);
        assert_eq!(did(&sessions), expected, "session {hidden}");
    }
}
