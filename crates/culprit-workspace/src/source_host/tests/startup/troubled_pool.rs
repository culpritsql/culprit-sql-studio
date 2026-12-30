//! Three pools of two, two and one databases. First one read of one database always fails, then the server of a whole
//! pool is busy. Another database refuses the same read all the time. Whoever isn't concerned is read on time, and the
//! health output tells the three apart. The collector's own disk is slow all the time, so the analysis has to fit
//! between the polls.

use super::super::monitoring::when_busy;
use super::shard::{Accepted, Reads, Shard, free_address, get, metrics, schedule};
use super::*;
use culprit_admission::disk::slow::{self, Disk};
use culprit_core::telemetry::{
    BuiltinCaptureFiles, CollectionDescription, ReadWorkMetrics, SourceCompletion, TelemetryCollection, TelemetrySource,
};
use culprit_model::ErrorCode;
use culprit_mssql::resources::reads::admission::fixture::check_on_a_server_at;
use culprit_protocol::{CaptureSource, CollectionStatus, HeldCaptures, SourceShutdown, TelemetryStream};
use culprit_protocol::{read_metrics::ReadLoads, recipes::WhenBusy};
use std::{collections::BTreeMap, ops::Range, sync::Mutex};
use tokio::time::Instant;

const DATABASES: [(&str, &str); 5] =
    [("broken", "west"), ("sibling", "west"), ("alone", "north"), ("refusing", "east"), ("other", "east")];
const POLLS: [&str; 2] = ["activity", "deadlocks"];
const LONGEST_GAP: u64 = 75;

/// In seconds after the start.
const SETTLED: u64 = 120;
const BROKEN: Range<u64> = 400..1_300;
const BUSY: Range<u64> = 1_300..1_800;
const END: u64 = 2_700;

/// It runs into its time limit, or its page has an empty cursor, which nobody can go on from.
struct Broken {
    source: Box<TelemetrySource>,
    is_slow: bool,
}
#[async_trait::async_trait]
impl CaptureSource<BuiltinCaptureFiles> for Broken {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        self.source.describe().await
    }
    fn query_count(&self) -> u32 {
        self.source.query_count()
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        if self.is_slow {
            return Ok(CollectionRead::Stopped(CollectionStop::TimedOut));
        }
        Ok(match self.source.read_page(stream, cursor).await? {
            CollectionRead::Page { records, .. } => CollectionRead::Page { records, next_cursor: Some(String::new()) },
            stopped => stopped,
        })
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        self.source.finish().await
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        self.source.close().await
    }
}

/// A source that looks at the load before any read but an activity poll. What it found comes from SQL Server's own check.
struct Measured {
    source: Box<TelemetrySource>,
    found: ReadLoads,
}
#[async_trait::async_trait]
impl CaptureSource<BuiltinCaptureFiles> for Measured {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        self.source.describe().await
    }
    fn query_count(&self) -> u32 {
        self.source.query_count()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        Some(ReadWorkMetrics {
            connection_work: None,
            active_tasks: 0,
            untracked_tasks: 0,
            measured_loads: self.found.clone(),
            templates: vec![],
            native_session_work: None,
        })
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        self.source.stopped_read()
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        self.source.read_page(stream, cursor).await
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        self.source.finish().await
    }
    async fn close(&mut self) -> SourceShutdown {
        self.source.close().await
    }
}

/// When a read ended, and how.
type End = (Instant, CollectionStatus);

/// By database and schedule.
#[derive(Default)]
struct Log(Mutex<BTreeMap<(String, String), Vec<End>>>);

impl ServiceReporter for Log {
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        assert!(event.gap.is_none(), "{} of {} lost {:?}", event.schedule, event.target, event.gap);
        let read = (event.target.clone(), event.schedule.clone());
        self.0.lock().unwrap().entry(read).or_default().push((Instant::now(), event.status.clone()));
        Ok(())
    }
    fn outbox_full(&self, error: &culprit_model::Error, _: HeldCaptures) -> Result<()> {
        panic!("a read has to wait for room: {error:?}")
    }
    fn source_notice(&self, notice: &SourceNotice) -> Result<()> {
        panic!("collection has to wait: {notice:?}")
    }
    fn delivery(&self, _: Option<&DeliveryEntry>, _: Result<DeliveryEntry>) -> Result<()> {
        Ok(())
    }
}

impl Accepted for Log {
    fn accepted(&self, database: &str) -> usize {
        self.of(database, "activity").iter().filter(|(_, status)| *status == CollectionStatus::Complete).count()
    }
}

impl Log {
    fn of(&self, database: &str, schedule: &str) -> Vec<End> {
        self.0.lock().unwrap().get(&(database.to_owned(), schedule.to_owned())).cloned().unwrap_or_default()
    }

    /// The longest time in which one of these polls of this database wasn't complete.
    fn longest_gap(&self, polls: &[&str], database: &str, start: Instant, during: Range<u64>) -> u64 {
        let gap = |poll| {
            let ends = self.of(database, poll).into_iter().filter(|(_, status)| *status == CollectionStatus::Complete);
            let ends = ends.map(|(at, _)| (at - start).as_secs()).filter(|at| during.contains(at));
            let ends = [during.start].into_iter().chain(ends).chain([during.end]).collect::<Vec<_>>();
            ends.windows(2).map(|pair| pair[1] - pair[0]).max().unwrap()
        };
        polls.iter().copied().map(gap).max().unwrap()
    }
}

/// What the health output says about one schedule: its number, or the last label of its line.
fn shown(metrics: &str, name: &str, database: &str, schedule: &str) -> Option<(u64, String)> {
    let line = format!("culprit_collector_schedule_{name}{{connection=\"{database}\",target=\"{database}\"");
    let schedule = format!("schedule=\"{schedule}\"");
    let line = metrics.lines().find(|known| known.starts_with(&line) && known.contains(&schedule))?;
    let (labels, value) = line.rsplit_once(' ').unwrap();
    Some((value.parse().unwrap(), labels.rsplit('"').nth(1).unwrap().to_owned()))
}

#[tokio::test(start_paused = true)]
async fn a_broken_read_and_a_busy_server_delay_no_poll_that_they_do_not_concern() {
    let clock = std::time::Instant::now();
    let schedules = [
        schedule("activity", 60, ScheduledCollection::Activity { policy: ActivityPolicy::default() }),
        schedule("deadlocks", 60, ScheduledCollection::DeadlockHistory { window_seconds: 3_600, overlap_seconds: 0 }),
        schedule("resources", 300, ScheduledCollection::ResourceHistory { window_seconds: 3_600, overlap_seconds: 0 }),
        schedule("columns", 300, ScheduledCollection::Snapshot { dataset: SnapshotDataset::Columns }),
    ];
    let (reads, start) = (Reads::recorded().idle(), Instant::now());
    let windows = Arc::new(Mutex::new(BTreeMap::<_, Vec<(String, String)>>::new()));
    let read_windows = windows.clone();
    let tries = std::sync::atomic::AtomicUsize::new(0);
    let idle = check_on_a_server_at(10.0, WhenBusy::WaitsForRoom).await.unwrap();
    let refused = check_on_a_server_at(97.0, WhenBusy::WaitsForRoom).await.unwrap_err();
    let still_busy = check_on_a_server_at(97.0, WhenBusy::GoesAnyway).await.unwrap();
    let answer = move |database: &str, request: &CollectionRequest| {
        let now = start.elapsed().as_secs();
        let is_measured = request.collection() != TelemetryCollection::Activity;
        let is_busy = BUSY.contains(&now) && ["broken", "sibling"].contains(&database);
        let found = match (is_busy, when_busy()) {
            (false, _) => idle.clone(),
            (true, WhenBusy::GoesAnyway) => still_busy.clone(),
            (true, WhenBusy::WaitsForRoom) if is_measured => return Err(refused.clone().refusal()),
            (true, WhenBusy::WaitsForRoom) => ReadLoads::default(),
        };
        let window = match &request.selection {
            CollectionSelection::ResourceHistory { from, until } => Some(("resources", from, until)),
            CollectionSelection::DeadlockHistory { from, until, .. } => Some(("deadlocks", from, until)),
            _ => None,
        };
        if let Some((history, from, until)) = window {
            let mut windows = read_windows.lock().unwrap();
            windows.entry((database.to_owned(), history)).or_default().push((from.clone(), until.clone()));
        }
        let columns = request.selection == CollectionSelection::plain_snapshot(SnapshotDataset::Columns);
        if columns && database == "refusing" {
            return Err(culprit_model::Error::new(ErrorCode::PermissionDenied, "needs a right"));
        }
        let source = reads.answer(database, request)?;
        let is_broken = columns && database == "broken" && BROKEN.contains(&now);
        if !is_broken {
            return Ok(if is_measured { Box::new(Measured { source, found }) } else { source });
        }
        let is_slow = tries.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0;
        Ok(Box::new(Broken { source, is_slow }))
    };
    let mut shard = Shard::<Log>::new(&DATABASES, &schedules, OutboxLimits::default(), answer).await;
    shard.config.health_listen = free_address();
    let health = shard.config.health_listen;

    let script = async {
        let until = async |second| tokio::time::sleep_until(start + Duration::from_secs(second)).await;
        until(BROKEN.end - 5).await;
        let archived = shard.archive.commits();
        let failing = metrics(health).await.unwrap();
        for path in ["/live", "/ready"] {
            assert!(get(health, path).await.unwrap().starts_with("HTTP/1.1 200"), "{path}");
        }
        until(BUSY.end - 5).await;
        assert!(shard.archive.commits() > archived + 50, "the archive takes what the other pools bring");
        let busy = metrics(health).await.unwrap();
        until(END).await;
        (failing, busy, metrics(health).await.unwrap())
    };
    slow::becomes(Disk { piece: Duration::from_millis(100), ..Disk::default() });
    let (failing, busy, recovered) = shard.during(script).await;
    slow::becomes(Disk::default());
    println!("the test took {:?}", clock.elapsed());

    // One read fails, with bounded tries. Nobody else in its pool waits for it.
    let tries = shard.log.of("broken", "columns");
    let failed = tries.iter().map(|(_, status)| status).filter(|status| **status != CollectionStatus::Complete);
    let failed = failed.filter(|status| **status != CollectionStatus::Incomplete(CollectionStop::Pressure));
    let failed = failed.cloned().collect::<Vec<_>>();
    assert!((2..=4).contains(&failed.len()), "{failed:?} in 15 minutes");
    assert_eq!(failed[0], CollectionStatus::Incomplete(CollectionStop::TimedOut));
    assert!(failed[1..].iter().all(|status| *status == CollectionStatus::Incomplete(CollectionStop::InvalidPage)));
    for (database, _) in DATABASES {
        let gap = shard.log.longest_gap(&POLLS, database, start, SETTLED..BUSY.start);
        assert!(gap <= LONGEST_GAP, "{database} had no poll for {gap} s beside a broken read");
    }
    let of = |metrics: &str, name: &str, database: &str| shown(metrics, name, database, "columns");
    let (age, _) = of(&failing, "last_native_observation_age_seconds", "broken").unwrap();
    assert!(age >= BROKEN.end - BROKEN.start, "a failed try is no observation: {age}");
    assert_eq!(of(&failing, "failed", "broken").unwrap().0, 1);
    assert_eq!(of(&failing, "overdue", "broken").unwrap().0, 1);
    assert_eq!(of(&failing, "stopped", "broken").unwrap().1, "invalid-page");
    assert_eq!(of(&failing, "native_coverage", "broken").unwrap().1, "partial");
    let (age, _) = of(&failing, "last_native_observation_age_seconds", "sibling").unwrap();
    assert!(age < 400, "{age}");
    assert_eq!(of(&failing, "failed", "sibling").unwrap().0, 0);
    assert_eq!(of(&failing, "overdue", "sibling").unwrap().0, 0);
    assert_eq!(of(&failing, "stopped", "sibling"), None);
    assert_eq!(of(&failing, "native_coverage", "sibling").unwrap().1, "empty");
    assert_eq!(of(&failing, "failed", "refusing").unwrap().0, 1);
    assert_eq!(of(&failing, "stopped", "refusing").unwrap().1, "source-unavailable");
    assert_eq!(of(&failing, "last_native_observation_age_seconds", "refusing"), None, "it never worked");

    // The others don't notice the busy server, and the activity of its own databases is read all the time.
    for database in ["alone", "refusing", "other"] {
        let gap = shard.log.longest_gap(&POLLS, database, start, SETTLED..END);
        assert!(gap <= LONGEST_GAP, "{database} had no poll for {gap} s beside a busy server");
    }
    for database in ["broken", "sibling"] {
        let gap = shard.log.longest_gap(&["activity"], database, start, SETTLED..END);
        assert!(gap <= LONGEST_GAP, "{database} had no activity poll for {gap} s while its server was busy");
    }
    let refused = CollectionStatus::Incomplete(CollectionStop::Pressure);
    let west = schedules.iter().flat_map(|schedule| {
        ["broken", "sibling"].into_iter().flat_map(|database| shard.log.of(database, &schedule.id))
    });
    let mut refused = west.filter(|(_, status)| *status == refused).map(|(at, _)| at).collect::<Vec<_>>();
    refused.sort();
    let waits = refused.windows(2).map(|pair| (pair[1] - pair[0]).as_secs()).collect::<Vec<_>>();
    // Both databases together ask it once a minute.
    assert!(waits.len() >= 6 && waits.iter().all(|wait| (60..=LONGEST_GAP).contains(wait)), "{waits:?}");
    // Also a read that only waits for its turn says why it is late.
    for schedule in &schedules {
        let reason = (schedule.id != "activity").then(|| "pressure".to_owned());
        assert_eq!(
            shown(&busy, "stopped", "sibling", &schedule.id).map(|(_, reason)| reason),
            reason,
            "{}",
            schedule.id
        );
        assert_eq!(shown(&busy, "stopped", "alone", &schedule.id), None, "{}", schedule.id);
    }

    // It comes back within a minute, and what it retained meanwhile is read without a gap.
    for (database, _) in DATABASES {
        let gap = shard.log.longest_gap(&POLLS, database, start, BUSY.end..END);
        assert!(gap <= LONGEST_GAP, "{database} had no poll for {gap} s after its server was busy");
        assert_eq!(shown(&recovered, "lost_history_seconds_total", database, "resources").unwrap().0, 0);
        let all = windows.lock().unwrap();
        for pair in all.values().flat_map(|windows| windows.windows(2)) {
            assert!(pair[0] == pair[1] || pair[0].1 == pair[1].0, "{pair:?}");
        }
        if ["broken", "sibling"].contains(&database) {
            // It is due a minute after the last one, and a load puts it off for three more. The other database of the pool
            // may go first, and after that the pool rests for up to a minute.
            let (apart, other_first) = (4 * 60, 60);
            let ends = shard.log.of(database, "deadlocks").into_iter();
            let past = ends.filter(|(at, status)| {
                BUSY.contains(&(*at - start).as_secs()) && *status == CollectionStatus::Complete
            });
            assert_eq!(
                past.count() as u64,
                (BUSY.end - BUSY.start) / apart,
                "deadlock reads of {database} past the load"
            );
            let at = |time: &str| culprit_model::parse_utc_instant(time).unwrap();
            let lengths =
                all[&(database.to_owned(), "deadlocks")][1..].iter().map(|(from, until)| at(until) - at(from));
            let longest = lengths.max().unwrap().num_seconds() as u64;
            assert!((apart..=apart + other_first).contains(&longest), "a deadlock read covers {longest} s");
        }
        let windows = &all[&(database.to_owned(), "resources")];
        let caught_up = culprit_model::parse_utc_instant(&windows.last().unwrap().1).unwrap();
        let behind = (culprit_collector::clock::now() - caught_up).num_seconds();
        let ends = shard.log.of(database, "resources").into_iter().map(|(at, _)| (at - start).as_secs());
        let ends = ends.collect::<Vec<_>>();
        assert!(behind < 480, "{database} is {behind} s behind, read at {ends:?}");
        for schedule in schedules.iter().filter(|schedule| (database, &*schedule.id) != ("refusing", "columns")) {
            assert_eq!(shown(&recovered, "failed", database, &schedule.id).unwrap().0, 0, "{}", schedule.id);
            assert_eq!(shown(&recovered, "stopped", database, &schedule.id), None, "{}", schedule.id);
        }
    }
    let queue = Outbox::inspect(&shard.config.state.join("outbox"), 1, None).await.unwrap();
    assert!(queue.captures < 20, "{} captures are left", queue.captures);
}
