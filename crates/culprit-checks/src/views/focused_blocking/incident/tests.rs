//! Which explanation a waiting request gets when several fit, and what is said of an idle transaction.
use super::{super::tests::Look, *};
use crate::blocking::{
    SeenAt, from_activity,
    made_up_engine::{ANYBODY, ENGINE, Point, idle_session, index, request, session_owner, waits_on},
    taking_part,
};
use crate::case::{CaseExplanation, JudgedExplanation};
use crate::views::{
    activity_fixture::{self, in_transaction, owner, quiet, receipts, recorded, running, waiting},
    focused_blocking::output_retention,
};
use culprit_check_kit::{request_policy::LockWords, test_support::profile::PROFILE};
use culprit_model::{
    Counter, NativeIdentity,
    blocking::{MetadataQueueAffected, MetadataQueueStatus, OutputBlockingStatus},
    derived_diagnosis::{DerivedAttributionStatus as Status, DerivedLockBasis},
    format,
    i18n::ReportText,
    plan::DefinitionPayload,
    redact::redact_message_values,
    reports::dashboard::TileStatus,
    t,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::{
    activity::{
        ChainAnswer, ChainMember, CodeContent, CodeIdentity, CodePhase, HeldLock, LockTaker,
        NativeBlockingOwnerContext, RequestCode,
    },
    blocking::{
        BlockNode, HeadKind,
        output::{OutputBlockingCase, OutputBlockingDependency, OutputBlockingEvidence},
        queue::{MetadataQueueCascade, MetadataQueueEvidence},
    },
};

const AT: &str = "2026-10-11T12:00:00Z";

/// Requests that wait for a session whose client hasn't read its result yet.
fn unread(waiters: &[&str], status: OutputBlockingStatus, waited: Option<u64>) -> OutputBlockingReport<()> {
    let case = |waiter: &&str| OutputBlockingCase {
        key: format!("output-{waiter}"),
        observed_at: AT.into(),
        waiter: running(waiter).key,
        owner: NativeBlockingOwnerContext {
            owner: owner("8"),
            actor: None,
            statement: None,
            native_wait: None,
            wait_ms: waited.map(culprit_model::Counter::new),
            current_requests: None,
            complete_request_population: false,
        },
        dependency: OutputBlockingDependency::NativeSession,
        object_label: None,
    };
    let cases = waiters.iter().map(case).collect();
    output_retention::report(OutputBlockingEvidence { status, cases, issues: Vec::new() })
}

/// Requests behind one that waits to change the table itself.
fn queued(waiters: &[&str]) -> MetadataQueueReport<()> {
    let cascade = |waiter: &&str| MetadataQueueCascade {
        key: format!("queue-{waiter}"),
        observed_at: AT.into(),
        resource: (),
        object_label: None,
        gatekeeper: running("9").key,
        requested_mode: "exclusive".into(),
        holders: Vec::new(),
        affected: vec![MetadataQueueAffected { actor: running(waiter).key, requested_mode: "shared".into() }],
    };
    let words = |waiter: &&str| {
        let words = unread(&["1"], OutputBlockingStatus::Observed, None).explanations.remove(0);
        BlockingExplanation { key: format!("queue-{waiter}"), ..words }
    };
    MetadataQueueReport {
        evidence: MetadataQueueEvidence {
            status: MetadataQueueStatus::Observed,
            candidates: Vec::new(),
            cascades: waiters.iter().map(cascade).collect(),
            issues: Vec::new(),
        },
        summary: ReportText::display_only(""),
        explanations: waiters.iter().map(words).collect(),
        limitations: Vec::new(),
    }
}

#[test]
fn a_request_gets_the_words_about_itself() {
    let words = |waiter: &str, output: &[&str], queue: &[&str]| {
        let (output, queue) = (unread(output, OutputBlockingStatus::Observed, None), queued(queue));
        specialized(&running(waiter).key, &output, &queue).map(|words| words.key.clone())
    };
    assert_eq!(words("2", &["1", "2"], &[]).as_deref(), Some("output-2"));
    assert_eq!(words("2", &[], &["1", "2"]).as_deref(), Some("queue-2"));
    assert_eq!(words("2", &["1", "2"], &["2"]).as_deref(), Some("output-2"), "the lock it waits for is known");
    assert_eq!(words("2", &["1"], &["2"]).as_deref(), Some("queue-2"));
    assert_eq!(words("2", &["1"], &["3"]), None);
}

/// A wait for unread output is told with its limits.
#[test]
fn a_report_on_unread_output_says_what_wasnt_seen() {
    let limits = |waiters: &[&str], status, waited| {
        let said = unread(waiters, status, waited).limitations;
        let has = |text: String| said.iter().any(|limit| *limit == text);
        (has(t!("view.output_blocking.limit.absence")), has(t!("view.output_blocking.limit.duration")))
    };
    assert_eq!(limits(&["1"], OutputBlockingStatus::Observed, Some(5)), (false, false));
    assert_eq!(limits(&["1"], OutputBlockingStatus::Observed, None), (false, true));
    assert_eq!(limits(&[], OutputBlockingStatus::NotEstablished, None), (true, false));
    assert_eq!(limits(&[], OutputBlockingStatus::Unavailable, None), (true, false));
}

/// The age of an open transaction is said only when it was read.
#[test]
fn an_idle_transaction_is_told_with_its_age() {
    let told = |transaction_ms| {
        let chain = BlockingChain::<()> {
            head: "8".into(),
            head_kind: HeadKind::IdleInTransaction,
            head_ms: None,
            transaction_ms,
            waiters: 2,
            longest_wait_ms: None,
            status: TileStatus::Bad,
            wait_type: None,
            lock: None,
            headline: ReportText::display_only(""),
            advice: ReportText::display_only(""),
            case: None,
            tree: BlockNode {
                key: quiet("8").key.session.id,
                session: "8".into(),
                owner: None,
                transaction: None,
                context: None,
                lock: None,
                waits_for: None,
                children: Vec::new(),
            },
        };
        let mut explanation = IncidentExplanation::default();
        explain_idle_transaction(&chain, &PROFILE, &mut explanation);
        let mut kept = vec![explanation.victim_summary.clone().unwrap(), explanation.claims[0].1.clone()];
        kept.push(explanation.action.clone().unwrap());
        for sentence in &mut kept {
            let said = sentence.render();
            redact_message_values(sentence, &|_| "?".into());
            assert_eq!(sentence.render(), said, "the archive keeps which session it was");
        }
        explanation.victim_summary.unwrap().render()
    };
    let without = told(None);
    assert!(without.contains("session 8") && !without.contains(" old)"), "{without}");
    assert!(told(Some(90_000.0)).contains(&format::duration(90_000.0)), "{}", told(Some(90_000.0)));
    assert!(told(Some(0.0)).contains(" old)"));
    for unknown in [-1.0, f64::NAN, f64::INFINITY] {
        assert_eq!(told(Some(unknown)), without, "{unknown}");
    }
}

/// Two times from the head's own row say where in its transaction the lock can come from. They prove nothing.
#[test]
fn an_idle_head_says_what_it_ran_last() {
    let said = |transaction, wait: &str| {
        let mut head = idle_session("8");
        head.transaction_age_ms = Some(Counter::new(transaction));
        head.last_request_age_ms = Some(Counter::new(5_000));
        let content = CodeContent::module(NativeIdentity::new("7"), Some("shop.close_day".into()), None);
        let identity = CodeIdentity::new(NativeIdentity::new("last"));
        head.previous =
            Some(PreviousRequest::Code { code: RequestCode { identity, content, phase: CodePhase::Ended } });
        let mut waiter: Point = request("9");
        waits_on(&mut waiter, vec![session_owner(&head)]);
        waiter.wait.as_mut().unwrap().native_type = Some(wait.into());
        let rows = [head, waiter];
        let mut explanation = IncidentExplanation::default();
        add_last_request(&index(&rows), Some(&rows[0]), &ENGINE, &mut explanation);
        assert!(explanation.participants.entries.is_empty(), "it blames nobody");
        let limits: Vec<_> = explanation.limitations.iter().map(Message::render).collect();
        let claims: Vec<_> = explanation.claims.iter().map(|(kind, words)| (*kind, words.render())).collect();
        (claims, limits)
    };
    let guess = |words: &str| (vec![(DerivedClaimKind::Hypothesis, words.to_owned())], vec![]);
    assert_eq!(
        said(9_000, "ROW_LOCK"),
        guess(
            "It last ran shop.close_day. Its transaction is older than what it ran last, so an earlier statement may \
             have taken the lock."
        )
    );
    assert_eq!(
        said(4_000, "ROW_LOCK"),
        guess(
            "It last ran shop.close_day. Its transaction began during what it ran last. Going by the two start times, \
             that most likely took the lock."
        )
    );
    let unknown = "It last ran shop.close_day. It isn't known which of its statements made the others wait.";
    assert_eq!(said(4_000, "NAMED_LOCK"), (vec![], vec![unknown.to_owned()]));
}

/// The incident of request 7, which waits only for this one.
fn waits_for(blocker: ActivityWaitOwner, requests: Option<RequestPolicy>) -> IncidentExplanation {
    let rows = [waiting(running("7"), vec![blocker])];
    let source = activity_fixture::source(rows.len());
    let receipts = receipts(&source, &rows);
    let frame = recorded(&source, &rows, &receipts, true);
    let result = Look::default().read(&source, &rows);
    let graph = from_activity(frame.index(), frame.context(), &ENGINE).unwrap().map(Box::new);
    let maintenance = crate::views::maintenance::explain(&frame, &rows).unwrap();
    let read = || FocusedClosure { frame: &frame, result: &result };
    let output = unread(&[], OutputBlockingStatus::NotEstablished, None);
    let report = read().report(vec![], graph, maintenance, None, queued(&[]), output).unwrap();
    read().incident::<(), (), _, _>(report, &PROFILE, requests, |_, _, _| None).unwrap()
}

/// Its client can be gone. Whoever reads the incident looks for a session to end otherwise, and there is none.
#[test]
fn an_incident_behind_a_prepared_transaction_says_which_one_it_is_and_how_to_end_it() {
    let owner = culprit_protocol::TransactionWaitOwner::Prepared;
    let said = waits_for(ActivityWaitOwner::Transaction { native_id: "trx 1943".into(), owner }, None);
    let claims: Vec<_> = said.claims.iter().map(|(_, claim)| claim.render()).collect();
    let headline = "The prepared transaction trx 1943 blocks 1 session, and no session works in it.";
    assert!(claims.iter().any(|claim| claim == headline), "{claims:?}");
    let action = said.action.unwrap().render();
    assert!(action.ends_with("End it with CUSTOM ROLLBACK."), "{action}");
}

/// A server gives no login time of a session that this login may not see. Whoever only reads that nothing is known of the
/// blocker doesn't learn what would show it.
#[test]
fn an_incident_names_the_right_that_would_show_its_blocker_only_if_the_server_withholds_it() {
    // No report says this by itself.
    let the_right = || message!("view.request_code.compiling");
    let other = |_: &str| message!("view.case.role.holder");
    let policy = RequestPolicy {
        waits_between_statements: false,
        long_request: |_| message!("view.request_code.compiling"),
        names_every_wait: true,
        locks: Some(LockWords { holders: other, all_sessions: the_right, end_session: the_right }),
    };
    let names_it = |generation: Option<&str>| {
        let blocker = ActivityWaitOwner::Session { id: "8".into(), generation: generation.map(Into::into) };
        let said = waits_for(blocker, Some(policy));
        said.limitations.iter().any(|text| *text == the_right())
    };
    assert!(names_it(None));
    assert!(!names_it(Some("first")), "this login may see that session, so no right is missing");
}

/// Request 7 waited for a row that session 8 had locked, and the server was asked which statement took it.
fn asked_about_the_lock(taker: LockTaker, reads_slowly: bool) -> JudgedExplanation {
    let row = ObservedWaitResource { kind: WaitResourceKind::DataLock, native: NativeIdentity::new("row 7") };
    let mut waiter = waiting(running("7"), vec![owner("8")]);
    waiter.wait.as_mut().unwrap().identified_resources = vec![row.clone()];
    let rows = [waiter, in_transaction(running("8"), "9001")];
    let source = activity_fixture::source(rows.len());
    let mut result = Look::default().read(&source, &rows);
    let held = HeldLock { seen_at: source.snapshot.at.clone(), transaction: "9001".into(), resource: row, mode: None };
    let held = (!matches!(taker, LockTaker::Unknown { .. })).then_some(held);
    result.chain.answers = vec![ChainAnswer {
        statement: DefinitionPayload::from_redacted_text("UPDATE orders".into()),
        lock: Some(taker),
        held,
        ..ChainAnswer::about(&ChainMember::of(&rows[1]))
    }];
    // Only somebody whom a stored row shows takes part in an incident.
    let receipts = receipts(&source, &rows);
    let frame = recorded(&source, &rows, &receipts, true);
    let read = || FocusedClosure { frame: &frame, result: &result };
    let maintenance = crate::views::maintenance::explain(&frame, &rows).unwrap();
    let queue = MetadataQueueReport { limitations: vec![metadata_queue::holder_sql().into()], ..queued(&[]) };
    let output = match reads_slowly {
        true => unread(&["7"], OutputBlockingStatus::Observed, Some(5)),
        false => unread(&[], OutputBlockingStatus::NotEstablished, None),
    };
    let report = read().report(vec![], None, maintenance, None, queue, output).unwrap();
    let said = read().incident::<(), (), _, _>(report, &PROFILE, None, |_, _, _| None).unwrap();
    // The poll comes first, with what the server said later about those whom it saw.
    let capture = receipts[0].capture_ref();
    let answers = [result.read(rows.iter().collect(), &source.snapshot.at, &capture)];
    let seen = SeenAt::from(&frame).with_answers(&answers);
    let participants = taking_part(&seen, &rows[0].key, None, &PROFILE).unwrap();
    let mut case = CaseExplanation::default();
    case.add(IncidentExplanation { participants, ..Default::default() }).unwrap();
    case.add(said).unwrap();
    case.judge(ANYBODY)
}

fn everything_said(answer: &JudgedExplanation) -> Vec<String> {
    let said = &answer.explanation;
    let words = [&said.victim_summary, &said.action, &said.verify].into_iter().flatten();
    words.chain(said.claims.iter().map(|(_, claim)| claim)).chain(&said.limitations).map(Message::render).collect()
}

/// The poll and the report know only what each session runs. If the server shows that the statement took the lock, no other
/// sentence may doubt it, and the advice is about that statement.
#[test]
fn nothing_in_an_incident_doubts_a_statement_that_is_proven() {
    let doubts = ["acquir", "is context", "remain unknown", "does not identify", "does not establish an exact"];
    let doubted = |answer: &JudgedExplanation| {
        let said = everything_said(answer);
        said.into_iter().filter(|text| doubts.iter().any(|doubt| text.contains(doubt))).collect::<Vec<_>>()
    };
    let proven = || LockTaker::Statement { basis: DerivedLockBasis::ServerListed };
    for reads_slowly in [false, true] {
        let only_likely = asked_about_the_lock(LockTaker::ProbablyStatement, reads_slowly);
        assert_eq!(only_likely.verdict.status, Status::CandidatesOnly);
        assert!(doubted(&only_likely).len() > 2, "nothing is proven, so the warnings stay: {only_likely:?}");
        let answer = asked_about_the_lock(proven(), reads_slowly);
        assert_eq!(answer.verdict.status, Status::StatementConfirmed);
        assert_eq!(doubted(&answer), Vec::<String>::new());
    }
    let action = asked_about_the_lock(proven(), false).explanation.action.unwrap().render();
    assert!(
        action.starts_with("The statement took the lock, and its transaction kept it. Commit right after"),
        "{action}"
    );
    let sends = everything_said(&asked_about_the_lock(proven(), true));
    let same_moment =
        "The server named the session that blocked the others. At that same moment, it was waiting to send";
    assert!(sends.iter().any(|text| text.starts_with(same_moment)), "{sends:?}");
}
