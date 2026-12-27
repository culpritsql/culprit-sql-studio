//! Most waits for a busy page are over before anybody can look. The incident goes on, so a later wait can still answer the
//! question that came too late for an earlier one.
use super::{
    super::{source_reads::recovery::restart, support::Harness},
    Runtime,
};
use crate::collector::diagnostics::analyze_pending;
use culprit_core::telemetry::*;
use culprit_mssql::request_work::page_waits::{PageWaitRequestState, PageWaitResolution};
use culprit_protocol::collector_fleet::DiagnosticAnalysisIssue as Issue;
use tokio_util::sync::CancellationToken;

impl Runtime {
    /// Another session waits for the page of the fixture.
    fn waiting(&self, session: u32) -> TelemetryRecord {
        let mut record = self.fixture.backend.activity.records[0].clone();
        let TelemetryRecord::Activity(row) = &mut record else { panic!("the fixture's poll") };
        row.key.session.id = session.to_string();
        record
    }

    async fn polls_that_saw_it(&self) -> u32 {
        let page = self.fixture.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap();
        let episodes = page.checkpoints.into_iter().flat_map(|checkpoint| checkpoint.episodes).collect::<Vec<_>>();
        let [episode] = &episodes[..] else { panic!("one page, one incident") };
        episode.seen_waits().unwrap().samples
    }

    /// Asks the only question in the queue and analyzes the answer.
    async fn ask_and_analyze(&mut self) -> DiagnosticInvestigationIntent {
        let intents = self.fixture.journal.focused_intents().await.unwrap();
        let [intent] = intents.try_into().expect("one question");
        let job = self.take_focus().await;
        let result = self.execute(&job).await;
        self.finish(result.outcome).await;
        let policies = self.policies();
        analyze_pending(&mut self.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap();
        intent
    }

    /// The same as before, or what a new process knows from the disk.
    async fn restarted_if(self, restarts: bool) -> Self {
        if !restarts {
            return self;
        }
        let source = self.fixture.backend.activity.source.clone();
        let mut next = restart(self, 0).await;
        next.investigations.bindings.observe("target", &source, &next.fixture.backend.revision).unwrap();
        next
    }
}

#[tokio::test]
async fn a_page_is_asked_about_again_after_two_four_and_eight_polls_until_a_question_comes_in_time() {
    // The late answer found nothing, or only what the page belonged to by then.
    let (nothing, read_later) = (None, Some(PageWaitResolution::ReadOnce));
    for (late, in_time_at, restarts, expected) in [
        (nothing, None, false, &[1, 2, 4, 8][..]),
        (nothing, None, true, &[1, 2, 4, 8]),
        (read_later, None, true, &[1, 2, 4, 8]),
        (nothing, Some(4), true, &[1, 2, 4]),
        (read_later, Some(2), false, &[1, 2]),
        (nothing, Some(1), true, &[1]),
    ] {
        let case = format!("{late:?}, in time at {in_time_at:?}, restarts: {restarts}");
        let mut runtime = Runtime::from_captured_fixture(Harness::new(1).await).await;
        runtime.fixture.backend.focus_resolution = late;
        let mut asked = Vec::new();
        for poll in 1..=8 {
            if poll == 1 {
                assert!(runtime.enroll().await, "{case}");
            } else {
                let waiting = vec![runtime.waiting(200 + poll)];
                runtime.next_baseline(waiting).await;
                runtime.follow_read().await;
            }
            assert_eq!(runtime.polls_that_saw_it().await, poll, "{case}");
            if let Ok([key]) = <[_; 1]>::try_from(runtime.scheduler.focused_keys()) {
                asked.push(poll);
                if in_time_at == Some(poll) {
                    runtime.fixture.backend.focus_request = PageWaitRequestState::SameStatement;
                    runtime.fixture.backend.focus_resolution = Some(PageWaitResolution::Unavailable);
                }
                let job = &runtime.scheduler.focused_state(&key).unwrap().job;
                let first_seen_at = job.live.as_ref().expect("the wait can end at any moment").first_seen_at;
                let question = runtime.ask_and_analyze().await;
                let request = question.focus.activity_participant().unwrap();
                let TelemetryRecord::Activity(waits) = &runtime.fixture.backend.activity.records[0] else { panic!() };
                assert_eq!(request.original.key, waits.key, "{case}: it's about the wait that this poll saw");
                let seen_at = request.original_observed_at.parse::<chrono::DateTime<chrono::Utc>>().unwrap();
                assert_eq!(first_seen_at, seen_at, "{case}: its delay counts from the same poll");
                // The process can end before the journal knows that the question came too late.
                runtime = runtime.restarted_if(restarts).await;
                runtime.reconcile().await;
                assert!(runtime.scheduler.focused_keys().is_empty(), "{case}");
            }
            let is_answered = in_time_at.is_some_and(|in_time| in_time <= poll);
            let issue = if is_answered { Issue::EvidenceUnavailable } else { Issue::NativeContextGone };
            // Only a poll that asks again sets the analysis back, and by now its answer is in.
            assert_eq!(runtime.only_issue().await, Some(issue), "{case}: poll {poll}");
            runtime = runtime.restarted_if(restarts).await;
        }
        assert_eq!(asked, expected, "{case}");
        // The fixture comes with its first poll.
        assert_eq!(runtime.native_calls(), [7 + asked.len(); 5], "{case}: seven more polls, and each question once");
    }
}
