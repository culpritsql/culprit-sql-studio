//! What a read brought or why it failed goes into its incident. If the incident can't take that, only this is lost.

use super::{
    runtime::Runtime,
    support::Harness,
    three_servers::{MINUTE, is_in_time, polls_of, ten_minutes},
};
use crate::collector::{
    diagnostics::{Planted, analyze_pending},
    fleet::{scheduler::Outcome, settle_outbox},
    outbox::Outbox,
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
            runtime.fixture.backend.focus_failure = stop.clone();
            if is_refused {
                runtime.fixture.plant(refuses_receipts(reason)).await;
            }
            let result = runtime.execute(&job).await;
            assert_eq!(result.event.status, stop.map_or(CollectionStatus::Complete, CollectionStatus::Incomplete));
            assert_eq!(result.is_doubted, is_refused && unconfirmed == 1, "{case}");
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
            harness.backend.focus_failure = stop.clone();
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
            // An answer is there, although its incident doesn't name the read.
            assert!(!questions.is_empty() && (stop.is_some() || questions.len() == 1), "{stop:?}: {questions:?}");
        }
    }
}
