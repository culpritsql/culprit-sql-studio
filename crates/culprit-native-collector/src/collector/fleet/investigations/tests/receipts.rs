//! What a read brought or why it failed goes into its incident. If the incident can't take that, only this is lost.

use super::{
    runtime::Runtime,
    support::Harness,
    three_servers::{MINUTE, is_in_time, polls_of, ten_minutes},
};
use crate::collector::{
    diagnostics::{Planted, analyze_pending},
    fleet::{scheduler::Outcome, settle_outbox, work::Doubt},
    outbox::{Outbox, pass},
};
use culprit_core::telemetry::*;
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::{
    CollectionStatus, DiagnosisRefusal, collector_fleet::DiagnosticAnalysisIssue, lost_read::ReadEnd,
};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const REASONS: [Planted; 2] = [Planted::BrokenRule, Planted::TooLarge];

fn refuses_receipts(reason: Planted) -> impl Fn(&DiagnosticRevision) -> Option<Planted> + Clone + Send + Sync {
    move |change| change.investigation.as_ref()?.attempt.as_ref().map(|_| reason)
}

fn is_counted(outbox: &Outbox) -> bool {
    let refusals = outbox.delivery().newest_refusals();
    let planted = |refusal: &DiagnosisRefusal| {
        matches!(refusal, DiagnosisRefusal::Incident { .. }) && refusal.rule() == Some("diagnostic.commit.planted")
    };
    refusals.keys().any(|(connection, refusal)| connection == "saved-source" && planted(refusal))
}

#[tokio::test]
async fn a_failed_read_without_a_receipt_is_unconfirmed_until_its_source_is_settled() {
    for reason in REASONS {
        for (stop, is_refused, unconfirmed) in [
            (Some(CollectionStop::SourceUnavailable), true, 1),
            (Some(CollectionStop::SourceUnavailable), false, 0),
            (Some(CollectionStop::CancellationUnconfirmed), true, 1),
            (Some(CollectionStop::CancellationUnconfirmed), false, 1),
            // Its sealed capture shows that it has ended.
            (None, true, 0),
        ] {
            let case = format!("{reason:?} {stop:?} {is_refused}");
            let mut runtime = Runtime::new().await;
            assert!(runtime.enroll().await);
            let job = runtime.take_focus().await;
            runtime.fixture.backend.focus_failure = stop;
            if is_refused {
                runtime.fixture.plant(refuses_receipts(reason)).await;
            }
            let result = runtime.execute(&job).await;
            assert_eq!(result.event.status, stop.map_or(CollectionStatus::Complete, CollectionStatus::Incomplete));
            let doubt = (is_refused && unconfirmed == 1).then_some(Doubt::NoReceipt);
            assert_eq!(result.doubt, doubt, "{case}");
            let outbox = &mut runtime.fixture.outbox;
            assert_eq!(is_counted(outbox), is_refused, "{case}");
            assert_eq!(outbox.status(1, None).await.unwrap().unconfirmed_sources, unconfirmed, "{case}");
            // No record names this read any more.
            assert!(settle_outbox(&runtime.fixture.backend, outbox).await.unwrap().reads.is_empty());
            assert_eq!(outbox.status(1, None).await.unwrap().unconfirmed_sources, 0, "{case}");
        }
    }
}

/// The answer is a sample of its own. It ends without findings, and only its question ends with it.
#[tokio::test]
async fn an_answer_that_its_incident_refuses_is_lost_alone() {
    let gone = || Some(DiagnosticAnalysisIssue::EvidenceUnavailable);
    for reason in REASONS {
        for even_its_end in [false, true] {
            let case = format!("{reason:?} {even_its_end}");
            let mut runtime = Runtime::new().await;
            assert!(runtime.enroll().await);
            let job = runtime.take_focus().await;
            let answered = runtime.execute(&job).await;
            assert!(matches!(answered.outcome, Outcome::FocusedComplete { .. }));
            runtime.finish(answered.outcome).await;
            let before = runtime.issues().await;
            let ends = move |change: &DiagnosticRevision| change.episode.issue == gone();
            runtime.fixture.plant(move |change| (even_its_end || !ends(change)).then_some(reason)).await;

            let (policies, cancellation) = (runtime.policies(), CancellationToken::new());
            for analyzed in [1, 0] {
                let outbox = &mut runtime.fixture.outbox;
                assert_eq!(
                    analyze_pending(outbox, &policies, &cancellation, 9, None).await.unwrap(),
                    analyzed,
                    "{case}"
                );
            }
            let after = runtime.issues().await;
            let expected = if even_its_end { before[0].1.clone() } else { gone() };
            assert_eq!(after, [(before[0].0.clone(), expected)], "{case}");
            let rule = Some("diagnostic.commit.planted".to_owned());
            let mut lost = vec![DiagnosisRefusal::Content { rule: rule.clone() }];
            if even_its_end {
                lost.push(DiagnosisRefusal::Incident { incident: before[0].0.clone(), rule });
            }
            let counted = runtime.fixture.outbox.delivery().newest_refusals();
            assert_eq!(counted.into_keys().map(|(_, refusal)| refusal).collect::<Vec<_>>(), lost, "{case}");

            let read = runtime.native_calls();
            runtime.reconcile().await;
            runtime.follow_read().await;
            assert_eq!(runtime.native_calls(), read, "{case}");
        }
    }
}

#[tokio::test]
async fn an_answer_about_another_record_rests_its_question_and_its_incident_says_why() {
    let mut runtime = Runtime::new().await;
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let answered = runtime.execute(&job).await;
    runtime.finish(answered.outcome).await;
    runtime.fixture.refuse_answers().await;
    let (policies, cancellation) = (runtime.policies(), CancellationToken::new());
    for analyzed in [1, 0] {
        let outbox = &mut runtime.fixture.outbox;
        assert_eq!(analyze_pending(outbox, &policies, &cancellation, 9, None).await.unwrap(), analyzed);
    }
    let rule = Some("diagnostic.answer.planted".to_owned());
    let not_planned = Some(DiagnosticAnalysisIssue::NotPlanned { rule: rule.clone() });
    assert_eq!(runtime.only_issue().await, not_planned);
    let lost = DiagnosisRefusal::Answer { rule };
    let counted = runtime.fixture.outbox.delivery().newest_refusals();
    assert_eq!(counted.into_keys().map(|(_, refusal)| refusal).collect::<Vec<_>>(), [lost]);
    let read = runtime.native_calls();
    runtime.reconcile().await;
    runtime.follow_read().await;
    assert_eq!(runtime.native_calls(), read, "it rests first");
    assert_eq!(runtime.only_issue().await, not_planned);
    pass(MINUTE).await;
    assert!(runtime.enroll().await);
}

/// A mistake in a provider's answer, and the rule that it breaks.
type MixedUp = (fn(&mut CollectionManifest), &'static str);

/// A provider that mixes up what it returns can't be believed about the end of its read either.
#[tokio::test]
async fn an_answer_to_something_else_is_put_aside_and_rests_only_its_question() {
    let mixed_up: [MixedUp; 3] = [
        (|answer| answer.request.budget.max_queries += 1, "investigation.answer.other_request"),
        (|answer| answer.capture.observation_id = "f".repeat(32), "investigation.answer.other_attempt"),
        (|answer| answer.investigation = None, "investigation.answer.other_question"),
    ];
    for (mixes_up, rule) in mixed_up {
        let mut runtime = Runtime::new().await;
        assert!(runtime.enroll().await);
        let job = runtime.take_focus().await;
        runtime.fixture.backend.mixes_up = Some(mixes_up);
        let answered = runtime.execute(&job).await;
        assert_eq!(answered.doubt, Some(Doubt::OtherAnswer), "{rule}");
        assert_eq!(answered.event.status, CollectionStatus::Incomplete(CollectionStop::InvalidPage), "{rule}");
        runtime.finish(answered.outcome).await;
        let not_planned = Some(DiagnosticAnalysisIssue::NotPlanned { rule: Some(rule.into()) });
        assert_eq!(runtime.only_issue().await, not_planned, "{rule}");

        let (policies, cancellation) = (runtime.policies(), CancellationToken::new());
        let outbox = &mut runtime.fixture.outbox;
        let refusals = outbox.delivery().newest_refusals();
        let [((_, DiagnosisRefusal::Incident { rule: broken, .. }), 1)] = &Vec::from_iter(refusals)[..] else {
            panic!("{rule}")
        };
        assert_eq!(broken.as_deref(), Some(rule));
        let held = outbox.status(1, None).await.unwrap().held();
        assert_eq!((held.unconfirmed, held.quarantined), (1, 1), "{rule}");
        // Nobody analyzes it, and the diagnosis of other samples doesn't stop at it.
        assert_eq!(analyze_pending(outbox, &policies, &cancellation, 9, None).await.unwrap(), 0, "{rule}");
        assert!(settle_outbox(&runtime.fixture.backend, outbox).await.unwrap().reads.is_empty());
        let held = outbox.status(1, None).await.unwrap().held();
        assert_eq!((held.unconfirmed, held.quarantined), (0, 1), "{rule}");

        runtime.reconcile().await;
        assert!(!runtime.enroll().await, "{rule}: the same follow-up rests");
        assert_eq!(runtime.only_issue().await, not_planned, "{rule}");
        pass(MINUTE).await;
        assert!(runtime.enroll().await, "{rule}");
    }
}

#[tokio::test]
async fn a_lost_read_without_a_receipt_holds_its_own_server_until_it_has_ended() {
    for reason in REASONS {
        let mut harness = Harness::new(1).await;
        harness.backend.focus_failure = Some(CollectionStop::CancellationUnconfirmed);
        harness.plant(refuses_receipts(reason)).await;
        // The third question comes about seven minutes after the read was lost.
        let answers = [ReadEnd::Running, ReadEnd::Running, ReadEnd::Ended];
        let (reads, holds) = ten_minutes(&mut harness, &answers).await;

        assert!(is_in_time(&polls_of(&reads, "second")) && is_in_time(&polls_of(&reads, "third")), "{reads:?}");
        assert!(is_counted(&harness.outbox));
        assert!(holds.iter().all(|(connection, ..)| connection == "saved-source"), "{holds:?}");
        let own = reads.iter().filter(|read| read.connection == "saved-source").collect::<Vec<_>>();
        let lost = own.iter().position(|read| read.is_question).unwrap();
        assert!(own[lost + 1].at - own[lost].at >= 6 * MINUTE, "it asks nothing in between: {own:?}");
        assert!(holds.iter().any(|(_, _, is_over)| *is_over), "{holds:?}");
    }
}

#[tokio::test]
async fn a_read_that_has_ended_without_a_receipt_holds_nothing_and_is_not_asked_again_at_once() {
    for reason in REASONS {
        for stop in [Some(CollectionStop::SourceUnavailable), None] {
            let mut harness = Harness::new(1).await;
            harness.backend.focus_failure = stop;
            harness.plant(refuses_receipts(reason)).await;
            let (reads, holds) = ten_minutes(&mut harness, &[]).await;

            for connection in ["saved-source", "second", "third"] {
                assert!(is_in_time(&polls_of(&reads, connection)), "{stop:?} {connection}: {reads:?}");
            }
            assert!(is_counted(&harness.outbox));
            assert_eq!(holds, []);
            assert_eq!(harness.outbox.status(1, None).await.unwrap().unconfirmed_sources, 0);
            let questions = reads.iter().filter(|read| read.is_question).map(|read| read.at).collect::<Vec<_>>();
            let rest = Duration::from_secs(u64::from(super::super::FOCUSED_COOLDOWN_SECONDS));
            assert!(questions.windows(2).all(|pair| pair[1] - pair[0] >= rest), "{stop:?}: {questions:?}");
            assert!(!questions.is_empty());
            if stop.is_none() {
                // The answers are there, although their incident doesn't name the reads. They came too late for a page
                // that many wait for, so the 2nd, 4th, 8th and 16th poll and so on ask again.
                let polls = polls_of(&reads, "saved-source").len();
                assert!(questions.len() <= 1 + polls.ilog2() as usize, "{polls} polls: {questions:?}");
            }
        }
    }
}
