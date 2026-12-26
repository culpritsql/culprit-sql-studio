//! An answer that nobody can use is a failed try of its question. Nothing was wrong with the server, and the incident goes
//! on, so the question is asked again a few times.

use super::{
    runtime::Runtime,
    support::{Harness, SPOILED, Spoiled},
};
use crate::collector::{diagnostics::drain_pending, fleet::settle_outbox, outbox::pass};
use culprit_collector::failing::Stage;
use culprit_protocol::collector_fleet::DiagnosticAnalysisIssue;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unusable {
    Damaged,
    AboutAnotherRecord,
    ToSomethingElse,
}
use Unusable::*;

const KINDS: [(Unusable, &str); 3] = [
    (Damaged, SPOILED),
    (AboutAnotherRecord, "diagnostic.answer.planted"),
    (ToSomethingElse, "investigation.answer.other_request"),
];

impl Harness {
    async fn makes_answers_unusable(&mut self, kind: Option<Unusable>) {
        self.backend.spoils = (kind == Some(Damaged)).then_some(Spoiled::Answer);
        self.backend.mixes_up = None;
        if kind == Some(ToSomethingElse) {
            self.backend.mixes_up = Some(|answer| answer.request.budget.max_queries += 1);
        }
        let refuses = kind == Some(AboutAnotherRecord);
        let plant = || {
            move |files: &mut crate::collector::outbox::Files| {
                files.refuses_answers = refuses;
                Ok(())
            }
        };
        self.outbox.files.run(plant).await.unwrap();
    }
}

impl Runtime {
    /// The queued question is read, diagnosed and settled.
    async fn ask(&mut self) {
        let job = self.take_focus().await;
        let result = self.execute(&job).await;
        self.finish(result.outcome).await;
        settle_outbox(&self.fixture.backend, &mut self.fixture.outbox).await.unwrap();
        let policies = self.policies();
        drain_pending(&mut self.fixture.outbox, &policies, &CancellationToken::new(), None).await.unwrap();
        self.reconcile().await;
    }

    async fn quarantined(&self) -> usize {
        self.fixture.outbox.status(1, None).await.unwrap().held().quarantined as usize
    }
}

#[tokio::test]
async fn an_answer_that_nobody_can_use_is_a_failed_try_and_the_question_is_given_up_after_six() {
    use DiagnosticAnalysisIssue::{GivenUp, NotPlanned, Queued};
    for (kind, rule) in KINDS {
        let mut runtime = Runtime::new().await;
        let rows = runtime.fixture.backend.activity.records.clone();
        runtime.fixture.makes_answers_unusable(Some(kind)).await;
        let mut tries = 0;
        for minute in 0..30 {
            if minute > 0 {
                pass(Duration::from_secs(60)).await;
            }
            // The polls go on, and the incident with them.
            runtime.next_baseline(rows.clone()).await;
            let is_asked = runtime.enroll().await;
            // After 1, 2, 4, 8 and 8 minutes.
            assert_eq!(is_asked, [0, 1, 3, 7, 15, 23].contains(&minute), "{kind:?}, minute {minute}");
            if is_asked {
                runtime.ask().await;
                tries += 1;
            }
            let expected = match (tries, is_asked) {
                (6, _) => GivenUp { rule: rule.into(), tries: 6 },
                (_, true) => NotPlanned { rule: Some(rule.into()) },
                (_, false) => Queued,
            };
            assert_eq!(runtime.only_issue().await, Some(expected), "{kind:?}, minute {minute}");
            let refusals = runtime.fixture.outbox.delivery().newest_refusals();
            let counted = refusals.iter().map(|((_, refusal), samples)| (refusal.rule(), *samples));
            assert!(counted.eq([(Some(rule), tries)]), "{kind:?}, minute {minute}: each try once, {refusals:?}");
        }
        let failing = runtime.fixture.outbox.records().failing();
        assert_eq!((tries, failing.given_up_in_all(Stage::Questions)), (6, 1), "{kind:?}");
        // A damaged file stays aside, and nobody reads it again.
        assert_eq!(runtime.quarantined().await, if kind == AboutAnotherRecord { 0 } else { 6 }, "{kind:?}");
    }
}

#[tokio::test]
async fn an_answer_that_can_be_used_ends_the_count_of_the_failed_tries() {
    for (kind, _) in KINDS {
        let mut runtime = Runtime::new().await;
        runtime.fixture.makes_answers_unusable(Some(kind)).await;
        for minutes in [0, 1] {
            pass(Duration::from_secs(60 * minutes)).await;
            assert!(runtime.enroll().await, "{kind:?}");
            runtime.ask().await;
        }
        let resting = |runtime: &Runtime| {
            let now = culprit_collector::clock::now().timestamp_millis();
            runtime.fixture.outbox.records().failing().resting(Stage::Questions, now).count()
        };
        assert_eq!(resting(&runtime), 1, "{kind:?}");

        runtime.fixture.makes_answers_unusable(None).await;
        pass(Duration::from_secs(120)).await;
        assert!(runtime.enroll().await, "{kind:?}");
        runtime.ask().await;
        assert_eq!(resting(&runtime), 0, "{kind:?}");
        // The answer says that the request is gone.
        assert_eq!(runtime.only_issue().await, Some(DiagnosticAnalysisIssue::NativeContextGone), "{kind:?}");
    }
}

/// The collector ends between the last diagnosis and the count of its try.
#[tokio::test]
async fn a_try_is_counted_also_after_a_restart() {
    for (kind, rule) in [KINDS[0], KINDS[1]] {
        let mut runtime = Runtime::new().await;
        runtime.fixture.makes_answers_unusable(Some(kind)).await;
        assert!(runtime.enroll().await);
        let job = runtime.take_focus().await;
        let result = runtime.execute(&job).await;
        runtime.finish(result.outcome).await;
        let policies = runtime.policies();
        drain_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), None).await.unwrap();
        let backend = &runtime.fixture.backend;
        let (source, revision) = (backend.activity.source.clone(), backend.revision.clone());
        let mut runtime = super::source_reads::recovery::restart(runtime, 0).await;
        runtime.investigations.bindings.observe("target", &source, &revision).unwrap();

        runtime.reconcile().await;
        assert!(!runtime.enroll().await, "{kind:?}: it rests");
        let not_planned = DiagnosticAnalysisIssue::NotPlanned { rule: Some(rule.into()) };
        assert_eq!(runtime.only_issue().await, Some(not_planned), "{kind:?}");
        pass(Duration::from_secs(60)).await;
        assert!(runtime.enroll().await, "{kind:?}");
    }
}
