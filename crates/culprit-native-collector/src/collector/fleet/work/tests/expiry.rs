//! A resource history that expired before it was read: what is lost, and where the next read starts.

use super::*;
use crate::collector::{
    fleet::{
        FleetBackend, FleetCaptureOutcome, FleetMetadataResult, FleetSourceAdmission, UnsettledReads,
        schedule::Scheduler, test_support::*,
    },
    outbox::{Outbox, UnsettledCapture},
};
use culprit_protocol::{
    FleetGapReason,
    collector_fleet::{IntervalDiscoveryPage, IntervalDiscoveryRequest},
};
use std::time::Duration;

/// A source with a clock and a history, which decides by itself whether a window is still there.
struct Retaining {
    backend: Backend,
    begins: Box<dyn Fn(DateTime<Utc>) -> DateTime<Utc> + Send + Sync>,
    clock: std::sync::Mutex<DateTime<Utc>>,
}

/// A full history: the oldest sample goes for every new one.
fn keeps(seconds: i64) -> Retaining {
    beginning(move |now| now - chrono::TimeDelta::seconds(seconds))
}

fn beginning(begins: impl Fn(DateTime<Utc>) -> DateTime<Utc> + Send + Sync + 'static) -> Retaining {
    Retaining { backend: Backend::new(), begins: Box::new(begins), clock: std::sync::Mutex::new(now()) }
}

#[async_trait::async_trait]
impl FleetBackend<BuiltinCaptureFiles> for Retaining {
    fn saved_connection(&self, _: &str) -> Result<Option<String>> {
        Ok(None)
    }
    async fn check_lost_read(&self, observation_id: &str) -> culprit_protocol::lost_read::ReadEnd {
        self.backend.check_lost_read(observation_id).await
    }
    async fn end_lost_read(
        &self,
        observation_id: &str,
        sessions: &culprit_protocol::lost_read::RecordedSessions,
    ) -> bool {
        self.backend.end_lost_read(observation_id, sessions).await
    }
    async fn unsettled_reads(&self, captures: &[UnsettledCapture]) -> Result<UnsettledReads> {
        self.backend.unsettled_reads(captures).await
    }

    fn validate_target(&self, connection: &str) -> Result<()> {
        self.backend.validate_target(connection)
    }

    async fn discover(
        &self,
        _: &str,
        _: &IntervalDiscoveryRequest,
        _: FleetSourceAdmission<'_>,
    ) -> FleetMetadataResult<IntervalDiscoveryPage> {
        unreachable!("resource windows do not discover query intervals")
    }

    async fn capture(
        &self,
        connection: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        admission: FleetSourceAdmission<'_>,
    ) -> FleetCaptureOutcome<BuiltinCaptureFiles> {
        let at = *self.clock.lock().unwrap();
        let begins = (self.begins)(at);
        *self.backend.observed_at.lock().unwrap() = at.to_rfc3339();
        *self.backend.resource_bounds.lock().unwrap() = Some((begins.to_rfc3339(), at.to_rfc3339()));
        *self.backend.status.lock().unwrap() = if request.bounds().unwrap().0 < begins {
            CollectionStatus::Incomplete(CollectionStop::RetentionGap)
        } else {
            CollectionStatus::Complete
        };
        self.backend.capture(connection, request, outbox, cancellation, admission).await
    }
}

struct Fixture {
    root: tempfile::TempDir,
    inventory: FleetInventory,
    job: Job,
    outbox: Outbox,
}

impl Fixture {
    /// Five minutes per window with half a minute of overlap. The last read ended at `read_until`.
    async fn new(read_until: Option<&str>) -> Self {
        Self::of(
            inventory(ScheduledCollection::ResourceHistory { window_seconds: 300, overlap_seconds: 30 }),
            read_until,
        )
        .await
    }

    async fn of(inventory: FleetInventory, read_until: Option<&str>) -> Self {
        let root = tempfile::tempdir().unwrap();
        let job = job(&inventory);
        let outbox = outbox(&root.path().join("outbox")).await;
        let fixture = Self { root, inventory, job, outbox };
        let last_until = read_until.map(|at| format!("2026-11-10T{at}Z"));
        fixture.journal().await.save(&fixture.job.key, &Checkpoint { last_until, ..Default::default() }).await.unwrap();
        fixture
    }

    /// Opened again for each step, as after a restart.
    async fn journal(&self) -> FleetJournal {
        FleetJournal::open(&self.root.path().join("state"), &self.inventory, "one").await.unwrap()
    }

    async fn read(&mut self, source: &Retaining, at: &str) -> WorkResult {
        let at = parse_time(&format!("2026-11-10T{at}Z")).unwrap();
        self.read_at(source, at).await
    }

    async fn read_at(&mut self, source: &Retaining, at: DateTime<Utc>) -> WorkResult {
        *source.clock.lock().unwrap() = at;
        let journal = self.journal().await;
        let mut storage = CaptureStorage::local(&mut self.outbox);
        execute(&admitted(source), &journal, &mut storage, &self.job, &CancellationToken::new(), at).await.unwrap()
    }

    async fn read_until(&self) -> String {
        let saved = self.journal().await.load(&self.job.key).await.unwrap();
        assert!(saved.pending.is_none() && saved.pending_gap.is_none());
        clock(saved.last_until.as_deref().unwrap())
    }

    /// Every gap in the journal. All of them are the source's doing.
    async fn lost(&self) -> Vec<(String, String)> {
        let gaps = self.journal().await.gaps(None, 10).await.unwrap().gaps;
        assert!(gaps.iter().all(|gap| gap.reason == FleetGapReason::NativeRetention));
        gaps.iter().map(|gap| bounds(&gap.range)).collect()
    }
}

fn clock(at: &str) -> String {
    parse_time(at).unwrap().format("%T").to_string()
}

fn bounds(range: &TelemetryRange) -> (String, String) {
    let TelemetryRange::TimeWindow { from, until } = range else { panic!("a time window") };
    (clock(from), clock(until))
}

fn range(from: &str, until: &str) -> (String, String) {
    (from.into(), until.into())
}

fn requested(source: &Retaining) -> (String, String) {
    let (from, until) = source.backend.requests.lock().unwrap().last().unwrap().bounds().unwrap();
    range(&from.format("%T").to_string(), &until.format("%T").to_string())
}

fn expired(result: &WorkResult) -> Option<bool> {
    assert_eq!(result.event.status, CollectionStatus::Incomplete(CollectionStop::RetentionGap));
    match result.outcome {
        Outcome::Expired { resume } => Some(resume),
        _ => None,
    }
}

#[tokio::test]
async fn a_first_read_that_expires_lost_its_window_up_to_where_the_history_begins() {
    let mut fixture = Fixture::new(None).await;
    let source = keeps(240);
    let result = fixture.read(&source, "12:00:00").await;
    assert_eq!(requested(&source), range("11:53:30", "11:59:00"));
    assert_eq!(expired(&result), Some(true));
    assert_eq!(result.event.gap.as_ref().map(bounds), Some(range("11:53:30", "11:56:00")));
    assert_eq!(fixture.lost().await, [range("11:53:30", "11:56:00")]);
    assert_eq!(fixture.read_until().await, "11:56:00");
}

#[tokio::test]
async fn an_expiry_of_nothing_but_the_overlap_loses_nothing() {
    let mut fixture = Fixture::new(Some("11:50:00")).await;
    let source = keeps(615);
    let result = fixture.read(&source, "12:00:00").await;
    assert_eq!(requested(&source), range("11:49:30", "11:55:00"));
    assert_eq!(expired(&result), Some(true));
    assert!(result.event.gap.is_none());
    assert!(fixture.lost().await.is_empty());
    assert_eq!(fixture.read_until().await, "11:50:00");
}

#[tokio::test]
async fn what_survives_an_expiry_is_read_after_a_restart() {
    let mut fixture = Fixture::new(Some("11:50:00")).await;
    let source = keeps(480);
    let result = fixture.read(&source, "12:00:00").await;
    assert_eq!(expired(&result), Some(true));
    assert_eq!(result.event.gap.as_ref().map(bounds), Some(range("11:50:00", "11:52:00")));
    assert_eq!(fixture.read_until().await, "11:52:00");

    // A minute later another minute is gone. The read starts behind it, and says what it skipped.
    let result = fixture.read(&source, "12:01:00").await;
    assert_eq!(requested(&source), range("11:53:30", "11:59:00"));
    assert!(matches!(result.outcome, Outcome::Complete));
    assert_eq!(result.event.gap.as_ref().map(bounds), Some(range("11:52:00", "11:53:30")));
    assert_eq!(fixture.lost().await, [range("11:50:00", "11:52:00"), range("11:52:00", "11:53:30")]);

    // From there on the windows follow each other again.
    let result = fixture.read(&source, "12:02:00").await;
    assert_eq!(requested(&source), range("11:58:30", "12:01:00"));
    assert!(matches!(result.outcome, Outcome::Complete) && result.event.gap.is_none());
}

#[tokio::test]
async fn a_second_expiry_in_a_row_waits_its_turn_and_reports_all_that_it_lost() {
    let mut fixture = Fixture::new(Some("11:50:00")).await;
    fixture.read(&keeps(480), "12:00:00").await;
    // The source now keeps two minutes less than it said.
    let source = keeps(360);
    let result = fixture.read(&source, "12:05:00").await;
    assert_eq!(requested(&source), range("11:57:30", "12:03:00"));
    assert_eq!(expired(&result), Some(false));
    assert_eq!(result.event.gap.as_ref().map(bounds), Some(range("11:52:00", "11:59:00")));
    let lost = [range("11:50:00", "11:52:00"), range("11:52:00", "11:57:30"), range("11:57:30", "11:59:00")];
    assert_eq!(fixture.lost().await, lost);
    assert_eq!(fixture.read_until().await, "11:59:00");
}

#[tokio::test]
async fn a_history_that_began_anew_is_read_from_its_first_sample() {
    let mut fixture = Fixture::new(None).await;
    fixture.read(&keeps(2_400), "11:50:00").await;
    let failover = parse_time("2026-11-10T11:52:00Z").unwrap();
    let source = beginning(move |_| failover);
    let result = fixture.read(&source, "12:00:00").await;
    assert_eq!(expired(&result), Some(true));
    assert_eq!(result.event.gap.as_ref().map(bounds), Some(range("11:49:00", "11:52:00")));

    let result = fixture.read(&source, "12:01:00").await;
    assert_eq!(requested(&source), range("11:52:00", "11:57:30"));
    assert!(matches!(result.outcome, Outcome::Complete) && result.event.gap.is_none());
    assert_eq!(fixture.lost().await, [range("11:49:00", "11:52:00")]);
}

/// One schedule and its real scheduler for two hours. Says when each read started, and how many expired.
async fn two_hours(fixture: &mut Fixture, source: &Retaining, timeouts: usize) -> (Vec<u64>, usize) {
    let mut scheduler = Scheduler::new(&fixture.inventory, "one").unwrap();
    let (mut time, mut attempts, mut expiries) = (Duration::ZERO, vec![], 0);
    while time < Duration::from_secs(7_200) {
        let Some(work) = scheduler.take(time).unwrap() else {
            time += scheduler.wait(time).max(Duration::from_secs(1));
            continue;
        };
        if attempts.len() < timeouts {
            *source.backend.failure.lock().unwrap() = Some(CollectionStop::TimedOut);
        }
        fixture.job = periodic_job(work);
        let result = fixture.read_at(source, now() + time).await;
        expiries += usize::from(result.event.status == CollectionStatus::Incomplete(CollectionStop::RetentionGap));
        attempts.push(time.as_secs());
        scheduler.finish(time, result.outcome).unwrap();
    }
    // Up to date: the last read ended a minute before it began, which is as far as it may go.
    let read_until = now() + chrono::TimeDelta::seconds(*attempts.last().unwrap() as i64 - 60);
    assert_eq!(fixture.read_until().await, read_until.format("%T").to_string());
    (attempts, expiries)
}

fn every_five_minutes(window_seconds: u32) -> FleetInventory {
    let mut inventory = inventory(ScheduledCollection::ResourceHistory { window_seconds, overlap_seconds: 0 });
    inventory.targets[0].schedules[0].every_seconds = 300;
    inventory
}

/// The numbers of the collector that never caught up: 918 seconds per window, and a wait that had grown to 900. When
/// an expiry counted as a failure, each round gained 18 seconds and lost another window.
#[tokio::test]
async fn a_schedule_whose_wait_had_grown_catches_up_after_one_expiry() {
    let mut fixture = Fixture::of(every_five_minutes(918), Some("11:45:00")).await;
    let (attempts, expiries) = two_hours(&mut fixture, &keeps(2_400), 3).await;
    assert_eq!(attempts[..6], [0, 300, 900, 1_800, 1_860, 2_160]);
    assert_eq!(expiries, 1);
    assert_eq!(fixture.lost().await, [range("11:45:00", "11:50:00"), range("11:50:00", "11:51:30")]);
}

/// The read after the first expiry comes too late as well, so the next one waits a whole period. By then almost all
/// of the history that the source had is gone. It still has to be the last read that is late.
#[tokio::test]
async fn a_schedule_gets_ahead_of_a_history_hardly_longer_than_its_period() {
    let mut fixture = Fixture::of(every_five_minutes(600), Some("11:45:00")).await;
    // Eight minutes at the first answer, six and a half from then on: the period, the last minute that isn't read
    // yet, and half a minute to spare.
    let source = beginning(|at| at - chrono::TimeDelta::seconds(if at == now() { 480 } else { 390 }));
    let (attempts, expiries) = two_hours(&mut fixture, &source, 0).await;
    assert_eq!(attempts[..5], [0, 60, 360, 660, 960]);
    assert_eq!(expiries, 2);
    let lost = [
        range("11:45:00", "11:52:00"),
        range("11:52:00", "11:53:30"),
        range("11:53:30", "11:54:30"),
        range("11:54:30", "12:00:00"),
    ];
    assert_eq!(fixture.lost().await, lost);
}
