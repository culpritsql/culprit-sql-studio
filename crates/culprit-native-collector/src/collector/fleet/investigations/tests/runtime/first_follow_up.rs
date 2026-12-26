//! A wait or a statement can be over in seconds. The follow-up has to start while it may still be there.
use super::super::{
    current_request_work,
    support::{Backend, Harness},
};
use crate::collector::fleet::{
    FleetBackend, FleetCaptureOutcome, FleetJournal, FleetMetadataResult, FleetRunner, FleetSourceAdmission,
    PlannedWait, UnsettledReads,
};
use crate::collector::outbox::{Outbox, UnsettledCapture};
use culprit_core::telemetry::*;
use culprit_model::{ComponentVersion, Error, ErrorCode, Result};
use culprit_protocol::recipes::Trigger;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, FleetCollectionEvent, SourceWorkState,
    collector_fleet::{IntervalDiscoveryPage, IntervalDiscoveryRequest},
    lost_read::ReadEnd,
};
use std::{sync::Mutex, time::Duration};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Read {
    Poll,
    FollowUp,
    Other,
}

/// The fixture's source beside other reads. Those that it refuses take three seconds.
struct Busy<'a> {
    source: &'a Backend,
    refuses_others: bool,
    started: Instant,
    reads: Mutex<Vec<(Read, Duration)>>,
    stop: CancellationToken,
}

#[async_trait::async_trait]
impl FleetBackend<BuiltinCaptureFiles> for Busy<'_> {
    fn saved_connection(&self, connection: &str) -> Result<Option<String>> {
        self.source.saved_connection(connection)
    }
    fn validate_target(&self, connection: &str) -> Result<()> {
        self.source.validate_target(connection)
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
    async fn unsettled_reads(&self, captures: &[UnsettledCapture]) -> Result<UnsettledReads> {
        self.source.unsettled_reads(captures).await
    }
    async fn check_lost_read(&self, observation_id: &str) -> ReadEnd {
        self.source.check_lost_read(observation_id).await
    }
    async fn end_lost_read(
        &self,
        observation_id: &str,
        sessions: &culprit_protocol::lost_read::RecordedSessions,
    ) -> bool {
        self.source.end_lost_read(observation_id, sessions).await
    }
    async fn discover(
        &self,
        connection: &str,
        request: &IntervalDiscoveryRequest,
        admission: FleetSourceAdmission<'_>,
    ) -> FleetMetadataResult<IntervalDiscoveryPage> {
        self.source.discover(connection, request, admission).await
    }
    async fn capture(
        &self,
        connection: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        admission: FleetSourceAdmission<'_>,
    ) -> FleetCaptureOutcome<BuiltinCaptureFiles> {
        let read = match (&request.selection, &admission.investigation) {
            (CollectionSelection::Activity { .. }, _) => Read::Poll,
            (_, Some(_)) => Read::FollowUp,
            _ => Read::Other,
        };
        {
            let mut reads = self.reads.lock().unwrap();
            reads.push((read, self.started.elapsed()));
            if reads.iter().filter(|(read, _)| *read == Read::Poll).count() == 2 {
                self.stop.cancel();
            }
        }
        if read != Read::Other || !self.refuses_others {
            return self.source.capture(connection, request, outbox, cancellation, admission).await;
        }
        tokio::time::advance(Duration::from_secs(3)).await;
        FleetCaptureOutcome {
            result: Err(Error::new(ErrorCode::Unsupported, "refused by the fixture")),
            diagnostic: None,
            source_work: SourceWorkState::Quiescent,
            attempt: None,
        }
    }
}

/// One poll a minute, and catalogs that fill the whole minute.
fn busy_minute(inventory: &mut FleetInventory) {
    let schedules = &mut inventory.targets[0].schedules;
    schedules[0].every_seconds = 60;
    schedules[0].budget = CollectionBudget {
        statement_timeout_ms: 1_000,
        total_timeout_ms: 15_000,
        max_queries: 12,
        ..CollectionBudget::default()
    };
    let catalogs = [
        SnapshotDataset::Settings,
        SnapshotDataset::Tables,
        SnapshotDataset::Columns,
        SnapshotDataset::Indexes,
        SnapshotDataset::Statistics,
        SnapshotDataset::ForeignKeys,
        SnapshotDataset::CheckConstraints,
        SnapshotDataset::Triggers,
        SnapshotDataset::Partitions,
        SnapshotDataset::Sequences,
        SnapshotDataset::Objects,
        SnapshotDataset::Jobs,
    ];
    let poll = schedules[0].clone();
    schedules.extend(catalogs.into_iter().enumerate().map(|(index, dataset)| FleetSchedule {
        id: format!("catalog-{index}"),
        collection: ScheduledCollection::Snapshot { dataset },
        every_seconds: 3_600,
        budget: CollectionBudget { total_timeout_ms: 15_000, ..CollectionBudget::default() },
        ..poll.clone()
    }));
}

/// Every read until the second poll starts, with its time, and how late the first questions were.
async fn until_the_second_poll(harness: &mut Harness, refuses_others: bool) -> (Vec<(Read, Duration)>, Vec<u64>) {
    let schedule = harness._directory.path().join("busy-fleet");
    let journal = FleetJournal::open(&schedule, &harness.inventory, "one").await.unwrap();
    tokio::time::pause();
    // The queue works on a thread of its own. So the clock moves only while the fleet waits or reads a catalog.
    let (_release, held) = std::sync::mpsc::channel::<()>();
    tokio::task::spawn_blocking(move || held.recv_timeout(Duration::from_secs(60)));
    let (waits, mut waiting) = tokio::sync::mpsc::unbounded_channel();
    let clock = async {
        while let Some(rest) = waiting.recv().await {
            tokio::time::advance(rest + Duration::from_millis(1)).await;
        }
    };
    let stop = CancellationToken::new();
    let started = Instant::now();
    let busy = Busy { source: &harness.backend, refuses_others, started, reads: Mutex::default(), stop: stop.clone() };
    let mut delays = Vec::new();
    let planned = |wait: PlannedWait<'_>| {
        if let PlannedWait::Turn(rest) = wait {
            waits.send(rest).unwrap();
        }
        Ok(())
    };
    let report = |event: &FleetCollectionEvent| {
        delays.extend(event.followup_delay_ms);
        Ok(())
    };
    let mut runner = FleetRunner::new(&busy, &harness.inventory, "one", &journal, &mut harness.outbox).unwrap();
    let run = runner.run_reporting(&stop, None, planned, |_| panic!("no read is lost"), report);
    tokio::select! { biased;
        summary = run => assert!(summary.unwrap().attempts > 0),
        () = clock => panic!("the fleet still waits"),
    }
    drop(runner);
    tokio::time::resume();
    (busy.reads.into_inner().unwrap(), delays)
}

fn times(reads: &[(Read, Duration)], wanted: Read) -> Vec<Duration> {
    reads.iter().filter(|(read, _)| *read == wanted).map(|(_, at)| *at).collect()
}

#[tokio::test]
async fn a_new_incident_is_followed_up_before_the_next_poll_although_other_work_is_always_ready() {
    for runs_long in [false, true] {
        let mut harness = if runs_long { current_request_work::fixture().await } else { Harness::new(1).await };
        assert_eq!(harness.runs_long(), runs_long, "a page wait, then a statement that runs for long");
        busy_minute(&mut harness.inventory);
        let (reads, delays) = until_the_second_poll(&mut harness, true).await;
        let (polls, follow_ups) = (times(&reads, Read::Poll), times(&reads, Read::FollowUp));
        assert!(times(&reads, Read::Other).len() >= 5, "other work was ready all the time: {reads:?}");
        assert!(polls[1] - polls[0] <= Duration::from_secs(62), "the next poll was on time: {reads:?}");
        assert!(follow_ups.first().is_some_and(|first| *first < polls[1]), "runs long: {runs_long}, {reads:?}");
        assert_eq!(delays.len(), 1, "only the first question says how late it was, runs long: {runs_long}");
    }
}

/// An Azure SQL Database and MySQL read their deadlocks as polls of the same target. Such a poll goes before a question.
#[tokio::test]
async fn a_question_is_asked_in_the_same_minute_although_a_deadlock_poll_comes_first() {
    let mut missed = Vec::new();
    for (engine, refused) in [("mssql", false), ("mssql", true), ("mysql", false), ("mysql", true)] {
        let mut harness = match engine {
            "mssql" => Harness::new(1).await,
            _ => current_request_work::fixture().await,
        };
        assert_eq!(harness.backend.activity.source.target.engine().as_str(), engine);
        let schedules = &mut harness.inventory.targets[0].schedules;
        schedules[0].every_seconds = 60;
        schedules[0].budget = CollectionBudget {
            statement_timeout_ms: 1_000,
            total_timeout_ms: 5_000,
            max_queries: 12,
            ..CollectionBudget::default()
        };
        let collection = ScheduledCollection::DeadlockHistory { window_seconds: 3_600, overlap_seconds: 60 };
        schedules.push(FleetSchedule { id: "deadlocks".into(), collection, ..schedules[0].clone() });
        let (reads, _) = until_the_second_poll(&mut harness, refused).await;
        let order: Vec<_> = reads.iter().map(|(read, _)| *read).collect();
        if order != [Read::Poll, Read::Other, Read::FollowUp, Read::Poll] {
            missed.push((engine, refused, reads));
        }
    }
    assert!(missed.is_empty(), "no question between the deadlock poll and the next activity poll: {missed:?}");
}
