//! Which explanation a waiting request gets when several fit, and what is said of an idle transaction.
use super::*;
use crate::blocking::made_up_engine::{ENGINE, Point, idle_session, index, request, session_owner, waits_on};
use crate::views::{
    activity_fixture::{owner, quiet, running},
    focused_blocking::output_retention,
};
use culprit_check_kit::test_support::profile::PROFILE;
use culprit_model::{
    Counter, NativeIdentity,
    blocking::{MetadataQueueAffected, MetadataQueueStatus, OutputBlockingStatus},
    format,
    i18n::ReportText,
    reports::dashboard::TileStatus,
    t,
};
use culprit_protocol::{
    activity::{CodeContent, CodeIdentity, CodePhase, NativeBlockingOwnerContext, RequestCode},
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
fn queued(waiters: &[&str]) -> MetadataQueueReport<(), ()> {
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
