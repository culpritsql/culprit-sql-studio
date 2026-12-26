//! A fleet of three servers. The first one has an incident and its questions, and the others only have their polls.

use super::support::{Backend, Harness};
use crate::collector::{
    fleet::{
        FleetBackend, FleetCaptureOutcome, FleetJournal, FleetMetadataResult, FleetRunner, FleetSourceAdmission,
        PlannedWait, UnsettledRead, UnsettledReads, test_support,
    },
    outbox::{Outbox, UnsettledCapture},
};
use culprit_collector::service::{SourceNotice, WaitReason};
use culprit_core::telemetry::*;
use culprit_model::{ComponentVersion, Result};
use culprit_protocol::recipes::Trigger;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, FleetCollectionEvent, SourceWorkState,
    collector_fleet::{IntervalDiscoveryPage, IntervalDiscoveryRequest},
    lost_read::{ReadEnd, RecordedSessions},
};
use std::{collections::VecDeque, sync::Mutex, time::Duration};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

struct Servers<'a> {
    source: &'a Backend,
    others: test_support::Backend,
    /// What the first server says about its lost read, one answer for each question. Afterwards, a read still runs.
    answers: Mutex<VecDeque<ReadEnd>>,
    lost: Mutex<Vec<UnsettledRead>>,
    started: Instant,
    reads: Mutex<Vec<Read>>,
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Read {
    pub connection: String,
    pub is_question: bool,
    pub at: Duration,
}

#[async_trait::async_trait]
impl FleetBackend<BuiltinCaptureFiles> for Servers<'_> {
    fn saved_connection(&self, connection: &str) -> Result<Option<String>> {
        self.source.saved_connection(connection)
    }
    fn validate_target(&self, _: &str) -> Result<()> {
        Ok(())
    }
    fn telemetry_recipes(&self, connection: &str) -> Result<Vec<RecipeDescriptor>> {
        self.source.telemetry_recipes(connection)
    }
    fn asks(&self, connection: &str, trigger: Trigger, recipe: &str) -> Result<bool> {
        self.source.asks(connection, trigger, recipe)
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
        let answer = self.answers.lock().unwrap().pop_front().unwrap_or(ReadEnd::Running);
        if answer == ReadEnd::Ended {
            self.lost.lock().unwrap().retain(|read| read.observation_id != observation_id);
        }
        answer
    }
    async fn end_lost_read(&self, _: &str, _: &RecordedSessions) -> bool {
        panic!("no server has confirmed a time limit")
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
                sessions: RecordedSessions::default(),
            });
        }
        outcome
    }
}

pub(super) const MINUTE: Duration = Duration::from_secs(60);

/// Ten minutes of the three servers. The run itself must not end before.
pub(super) async fn ten_minutes(
    harness: &mut Harness,
    answers: &[ReadEnd],
) -> (Vec<Read>, Vec<(String, Option<ReadEnd>, bool)>) {
    let journal = open(harness).await;
    run(harness, &journal, answers).await
}

/// The first server is polled every minute, and so are two others without an incident.
pub(super) async fn open(harness: &mut Harness) -> FleetJournal {
    let first = &mut harness.inventory.targets[0];
    first.schedules[0].every_seconds = 60;
    first.schedules[0].budget = CollectionBudget {
        statement_timeout_ms: 1_000,
        total_timeout_ms: 15_000,
        max_queries: 12,
        ..CollectionBudget::default()
    };
    let mut other = first.clone();
    other.schedules.truncate(1);
    other.schedules[0].collection = ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings };
    for name in ["second", "third"] {
        (other.id, other.connection, other.admission_group) = (name.into(), name.into(), name.into());
        harness.inventory.targets.push(other.clone());
    }
    let state = harness._directory.path().join("three-servers");
    FleetJournal::open(&state, &harness.inventory, "one").await.unwrap()
}

pub(super) async fn run(
    harness: &mut Harness,
    journal: &FleetJournal,
    answers: &[ReadEnd],
) -> (Vec<Read>, Vec<(String, Option<ReadEnd>, bool)>) {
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
        let WaitReason::MayStillRun { answer, .. } = wait.reason else { panic!("no hold ends by time here") };
        holds.push((wait.connection.clone(), answer, wait.next.is_none()));
        Ok(())
    };
    let report = |_: &FleetCollectionEvent| {
        if started.elapsed() >= 10 * MINUTE {
            stop.cancel();
        }
        Ok(())
    };
    let mut runner = FleetRunner::new(&servers, &harness.inventory, "one", journal, &mut harness.outbox).unwrap();
    let run = runner.run_reporting(&stop, None, planned, notice, report);
    tokio::select! { biased;
        summary = run => drop(summary.unwrap()),
        () = clock => panic!("the fleet still waits"),
    }
    drop(runner);
    tokio::time::resume();
    (servers.reads.into_inner().unwrap(), holds)
}

pub(super) fn polls_of(reads: &[Read], connection: &str) -> Vec<Duration> {
    reads.iter().filter(|read| read.connection == connection && !read.is_question).map(|read| read.at).collect()
}

/// A poll each minute, whatever happens elsewhere.
pub(super) fn is_in_time(polls: &[Duration]) -> bool {
    polls.len() >= 8 && polls.windows(2).all(|pair| pair[1] - pair[0] <= MINUTE + Duration::from_secs(10))
}
