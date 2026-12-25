//! What a read brought or why it failed goes into its incident. If the incident can't take that, only this is lost.

use super::{
    runtime::Runtime,
    support::{Backend, Harness},
};
use crate::collector::{
    diagnostics::{Planted, analyze_pending},
    fleet::{
        FleetBackend, FleetCaptureOutcome, FleetJournal, FleetMetadataResult, FleetRunner, FleetSourceAdmission,
        PlannedWait, UnsettledRead, UnsettledReads, scheduler::Outcome, settle_outbox, test_support,
    },
    outbox::{Outbox, UnsettledCapture},
};
use culprit_collector::service::{SourceNotice, WaitReason};
use culprit_core::telemetry::*;
use culprit_model::{ComponentVersion, Result, error_detail::CollectionStop};
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, DiagnosisRefusal, FleetCollectionEvent, SourceWorkState,
    collector_fleet::{DiagnosticAnalysisIssue, IntervalDiscoveryPage, IntervalDiscoveryRequest},
    lost_read::ReadEnd,
};
use std::{collections::VecDeque, sync::Mutex, time::Duration};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

const REASONS: [Planted; 2] = [Planted::BrokenRule, Planted::TooLarge];

fn refuses_receipts(reason: Planted) -> impl Fn(&DiagnosticRevision) -> Option<Planted> + Clone + Send + Sync {
    move |change| change.investigation.as_ref()?.attempt.as_ref().map(|_| reason)
}

fn is_counted(outbox: &Outbox) -> bool {
    let refusals = outbox.delivery().newest_refusals();
    let planted = |refusal: &DiagnosisRefusal| matches!(refusal, DiagnosisRefusal::Incident { rule: Some(rule), .. } if rule == "diagnostic.commit.planted");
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
    let gone = Some(DiagnosticAnalysisIssue::EvidenceUnavailable);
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
            let ends = move |change: &DiagnosticRevision| change.episode.issue == gone;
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
            let expected = if even_its_end { before[0].1.clone() } else { gone };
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

/// Three servers. The first one has an incident, and the others only have their polls.
struct Servers<'a> {
    source: &'a Backend,
    others: test_support::Backend,
    /// What the first server says about its lost read, one answer for each question.
    answers: Mutex<VecDeque<ReadEnd>>,
    lost: Mutex<Vec<UnsettledRead>>,
    started: Instant,
    reads: Mutex<Vec<Read>>,
}

#[derive(Clone, Debug, PartialEq)]
struct Read {
    connection: String,
    is_question: bool,
    at: Duration,
}

#[async_trait::async_trait]
impl FleetBackend<BuiltinCaptureFiles> for Servers<'_> {
    fn validate_target(&self, _: &str) -> Result<()> {
        Ok(())
    }
    fn telemetry_recipes(&self, connection: &str) -> Result<Vec<RecipeDescriptor>> {
        self.source.telemetry_recipes(connection)
    }
    fn route_revision(&self, connection: &str) -> Result<Option<String>> {
        self.source.route_revision(connection)
    }
    fn investigation_budget(
        &self,
        connection: &str,
        subject: &CollectionSubject,
        baseline: TelemetryCollection,
    ) -> Result<Option<CollectionBudget>> {
        self.source.investigation_budget(connection, subject, baseline)
    }
    fn qualification_component(&self, connection: &str) -> Result<Option<ComponentVersion>> {
        self.source.qualification_component(connection)
    }
    fn verify_builtin_safety(&self, connection: &str, policy: &BuiltinRecipeSafety) -> Result<bool> {
        self.source.verify_builtin_safety(connection, policy)
    }
    fn verify_cost(
        &self,
        connection: &str,
        receipt: &RecipeCostReceipt,
        source: &CollectionDescription,
        row: &ExportedRecord,
    ) -> Result<bool> {
        self.source.verify_cost(connection, receipt, source, row)
    }
    async fn unsettled_reads(&self, _: &[UnsettledCapture]) -> Result<UnsettledReads> {
        Ok(UnsettledReads { reads: self.lost.lock().unwrap().clone(), unreadable: vec![] })
    }
    async fn check_lost_read(&self, observation_id: &str) -> ReadEnd {
        let answer = self.answers.lock().unwrap().pop_front().expect("no question after the last answer");
        if answer == ReadEnd::Ended {
            self.lost.lock().unwrap().retain(|read| read.observation_id != observation_id);
        }
        answer
    }
    async fn discover(
        &self,
        _: &str,
        _: &IntervalDiscoveryRequest,
        _: FleetSourceAdmission<'_>,
    ) -> FleetMetadataResult<IntervalDiscoveryPage> {
        panic!("nobody reads a history here")
    }
    async fn capture(
        &self,
        connection: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        admission: FleetSourceAdmission<'_>,
    ) -> FleetCaptureOutcome<BuiltinCaptureFiles> {
        let is_question = admission.investigation.is_some();
        let read = Read { connection: connection.into(), is_question, at: self.started.elapsed() };
        self.reads.lock().unwrap().push(read);
        if connection != "saved-source" {
            return self.others.capture(connection, request, outbox, cancellation, admission).await;
        }
        let outcome = self.source.capture(connection, request, outbox, cancellation, admission).await;
        if outcome.source_work == SourceWorkState::Unconfirmed {
            self.lost.lock().unwrap().push(UnsettledRead {
                connection: connection.into(),
                observation_id: outcome.attempt.as_ref().unwrap().capture.observation_id.clone(),
                started_unix_seconds: None,
                owned: false,
                unreadable: None,
            });
        }
        outcome
    }
}

const MINUTE: Duration = Duration::from_secs(60);

/// Ten minutes of the three servers. The run itself must not end before.
async fn ten_minutes(harness: &mut Harness, answers: &[ReadEnd]) -> (Vec<Read>, Vec<(String, Option<ReadEnd>, bool)>) {
    let first = &mut harness.inventory.targets[0];
    first.schedules[0].every_seconds = 60;
    let mut other = first.clone();
    other.schedules.truncate(1);
    other.schedules[0].collection = ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings };
    for name in ["second", "third"] {
        (other.id, other.connection, other.admission_group) = (name.into(), name.into(), name.into());
        harness.inventory.targets.push(other.clone());
    }
    let state = harness._directory.path().join("three-servers");
    let journal = FleetJournal::open(&state, &harness.inventory, "one").await.unwrap();
    tokio::time::pause();
    // The queue works on a thread of its own, so the clock only moves while the fleet waits.
    let (_release, held) = std::sync::mpsc::channel::<()>();
    tokio::task::spawn_blocking(move || held.recv_timeout(Duration::from_secs(60)));
    let (waits, mut waiting) = tokio::sync::mpsc::unbounded_channel();
    let clock = async {
        while let Some(rest) = waiting.recv().await {
            tokio::time::advance(rest + Duration::from_millis(1)).await;
        }
    };
    let (stop, started) = (CancellationToken::new(), Instant::now());
    let servers = Servers {
        source: &harness.backend,
        others: test_support::Backend::new(),
        answers: Mutex::new(answers.iter().copied().collect()),
        lost: Mutex::default(),
        started,
        reads: Mutex::default(),
    };
    let mut holds = Vec::new();
    let planned = |wait: PlannedWait<'_>| {
        if let PlannedWait::Turn(rest) = wait {
            waits.send(rest).unwrap();
        }
        Ok(())
    };
    let notice = |notice: &SourceNotice| {
        let SourceNotice::Wait(wait) = notice else { panic!("every record can be read") };
        let WaitReason::MayStillRun { answer, .. } = wait.reason;
        holds.push((wait.connection.clone(), answer, wait.next.is_none()));
        Ok(())
    };
    let report = |_: &FleetCollectionEvent| {
        if started.elapsed() >= 10 * MINUTE {
            stop.cancel();
        }
        Ok(())
    };
    let mut runner = FleetRunner::new(&servers, &harness.inventory, "one", &journal, &mut harness.outbox).unwrap();
    let run = runner.run_reporting(&stop, None, planned, notice, report);
    tokio::select! { biased;
        summary = run => _ = summary.unwrap(),
        () = clock => panic!("the fleet still waits"),
    }
    drop(runner);
    tokio::time::resume();
    (servers.reads.into_inner().unwrap(), holds)
}

fn polls_of(reads: &[Read], connection: &str) -> Vec<Duration> {
    reads.iter().filter(|read| read.connection == connection && !read.is_question).map(|read| read.at).collect()
}

/// A poll each minute, whatever happens elsewhere.
fn is_in_time(polls: &[Duration]) -> bool {
    polls.len() >= 10 && polls.windows(2).all(|pair| pair[1] - pair[0] <= MINUTE + Duration::from_secs(10))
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
