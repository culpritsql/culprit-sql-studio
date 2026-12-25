//! Whole hours of query history: which reads the scheduler starts, and what each capture of an hour still lacks.
use super::*;
use crate::collector::{
    capture::{SourceFactory, collect_diagnosed, test_capture_admission},
    fleet::{
        schedule::Work,
        scheduler::{LoadCheck, Outcome},
    },
    outbox::{Outbox, UnsettledCapture},
};
use chrono::{DateTime, TimeDelta, Utc};
use culprit_admission::SourceGate;
use culprit_core::telemetry::{BuiltinCaptureFiles, TelemetrySource};
use culprit_model::{
    DatabaseIdentity, TelemetryInterval,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::DefinitionPayload,
    time::SourceContinuity,
};
use culprit_portable_roster::engine_ids::MSSQL;
use culprit_protocol::{
    CollectionBudget, NativeReadContext, QueryHistoryDescription, SourcePartition, SourceShutdown, TelemetryStream,
    collector_fleet::{ActivityPolicy, IntervalDiscoveryPage, IntervalDiscoveryRequest},
    lost_read::ReadEnd,
    query_definitions::hydration::{
        BodyBatch, BodyKind, BodyRead, BodyRequest, BodyVersion, DefinitionBody, MissingBody, ObservedBody,
    },
    read_metrics::ReadCost,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
    path::Path,
    sync::Mutex,
};

mod retries;

/// Two of them fit into one statement, and three statements into one batch.
const PLAN_BYTES: u32 = 384 * 1024;
const PLANS_PER_BATCH: usize = 6;
/// The plans of the costliest queries.
const TOP_PLANS: usize = 24;
/// The busiest database of the first installation had 955 plans in an hour, which are 17 batches.
const USUAL_BATCHES: usize = 17;
/// The pools of the first installation's five databases.
const POOLS: [&str; 5] = ["west", "west", "north", "east", "east"];

pub(super) fn at(time: &str) -> DateTime<Utc> {
    work::parse_time(&format!("2026-12-01T{time}Z")).unwrap()
}

#[derive(Clone, Debug)]
struct Captured {
    at: DateTime<Utc>,
    connection: String,
    hour: TelemetryInterval,
    missing_top: usize,
    missing: BTreeSet<String>,
}

/// What the next read of a slow plan learns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum News {
    /// It is too large, and not only slow.
    Reason,
    /// The database compiled it again. The new one is fast.
    Version,
}

/// Why nothing of the first database may be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    /// Its server refuses each read before its real work.
    Busy,
    /// An earlier read of its pool may still run.
    Unconfirmed,
}

/// Databases that have new plans every hour.
struct Shard {
    now: Mutex<DateTime<Utc>>,
    plans: usize,
    /// How large each plan is.
    plan_bytes: u32,
    /// The first hour with any query history.
    first_hour: i64,
    /// `every-13` is a plan that each hour has.
    slow: BTreeSet<String>,
    news: Option<News>,
    recompiled: Mutex<bool>,
    stopped: Option<(Stop, Range<DateTime<Utc>>)>,
    /// When a busy server refused a read.
    refused: Mutex<Vec<DateTime<Utc>>>,
    /// When a plan was asked for alone: the database, the hour and the plan.
    alone: Mutex<Vec<(DateTime<Utc>, [String; 3])>>,
    /// Until then the server delivers no plan at all.
    slow_until: DateTime<Utc>,
    /// The captures of these hours fail after so many good ones.
    broken: BTreeMap<&'static str, usize>,
    /// When a capture failed.
    failed: Mutex<Vec<DateTime<Utc>>>,
    /// The database moves to another server while the definitions of this hour are read.
    moves_in: Mutex<Option<&'static str>>,
    /// It also moves before the second part of its first long list is read.
    moves_in_list: Mutex<bool>,
    /// How often it has moved.
    epoch: Mutex<u32>,
    /// In the lists of this database, every hour ends when it starts.
    wrong_lists: Option<&'static str>,
    /// When a list of it was asked for.
    lists: Mutex<Vec<DateTime<Utc>>>,
    /// When each database was polled.
    polls: Mutex<BTreeMap<String, Vec<DateTime<Utc>>>>,
    /// How far back the schedule looks, and what it reconciles, in seconds.
    history: (u32, u32),
    /// The hours for which the source has no interval.
    unrecorded: BTreeSet<&'static str>,
    /// When it says that it doesn't record.
    stops: Option<std::ops::Range<DateTime<Utc>>>,
    captures: Mutex<Vec<Captured>>,
    /// The plans each read asked for, and whether it got them.
    reads: Mutex<Vec<(Vec<String>, bool)>>,
    gate: SourceGate,
}

impl Shard {
    fn new(plans: usize) -> Self {
        Self {
            now: Mutex::new(at("00:00:00")),
            plans,
            plan_bytes: PLAN_BYTES,
            first_hour: 0,
            slow: BTreeSet::new(),
            news: None,
            recompiled: Mutex::default(),
            stopped: None,
            refused: Mutex::default(),
            alone: Mutex::default(),
            slow_until: at("00:00:00"),
            broken: BTreeMap::new(),
            failed: Mutex::default(),
            moves_in: Mutex::default(),
            moves_in_list: Mutex::default(),
            epoch: Mutex::default(),
            wrong_lists: None,
            lists: Mutex::default(),
            polls: Mutex::default(),
            history: (7_200, 7_200),
            unrecorded: BTreeSet::new(),
            stops: None,
            captures: Mutex::default(),
            reads: Mutex::default(),
            gate: SourceGate::default(),
        }
    }

    fn versions(&self, connection: &str, hour: &str) -> Vec<MissingBody> {
        (0..self.plans)
            .map(|index| {
                let every = format!("every-{index}");
                let native_id = if self.slow.contains(&every) { every } else { format!("{hour}-{index}") };
                let identity = digest(format!("{connection} {native_id}").as_bytes());
                let was_recompiled = self.slow.contains(&native_id) && *self.recompiled.lock().unwrap();
                let version = BodyVersion {
                    kind: BodyKind::Plan,
                    native_id,
                    digest: if was_recompiled { digest(identity.as_bytes()) } else { identity.clone() },
                    identity,
                    source_bytes: self.plan_bytes,
                };
                MissingBody { version, priority: index < TOP_PLANS }
            })
            .collect()
    }

    fn is_stopped(&self, stop: Stop, now: DateTime<Utc>) -> bool {
        self.stopped.as_ref().is_some_and(|(by, times)| *by == stop && times.contains(&now))
    }

    /// Whether the server refuses this read because it is busy.
    fn refuses(&self, connection: &str) -> bool {
        let now = *self.now.lock().unwrap();
        let refuses = connection == "db0" && self.is_stopped(Stop::Busy, now);
        if refuses {
            self.refused.lock().unwrap().push(now);
        }
        refuses
    }

    /// When this plan of an hour of the first database was asked for alone.
    fn tries(&self, hour: &str, plan: &str) -> Vec<DateTime<Utc>> {
        let alone = self.alone.lock().unwrap();
        alone.iter().filter(|(_, of)| *of == ["db0", hour, plan]).map(|(at, _)| *at).collect()
    }

    /// The captures of every database and hour, in the order they were taken.
    fn by_hour(&self) -> BTreeMap<(String, String), Vec<Captured>> {
        let mut hours = BTreeMap::<_, Vec<_>>::new();
        for capture in self.captures.lock().unwrap().iter() {
            let key = (capture.connection.clone(), capture.hour.native_id.clone());
            hours.entry(key).or_default().push(capture.clone());
        }
        hours
    }
}

fn database(connection: &str) -> DatabaseIdentity {
    DatabaseIdentity::server(MSSQL, connection, "loopback.invalid", 1433, None)
}

struct History(CollectionDescription);
#[async_trait]
impl SourceFactory<BuiltinCaptureFiles> for History {
    fn capture_admission(
        &self,
    ) -> std::sync::Arc<dyn crate::collector::capture::CaptureAdmission<BuiltinCaptureFiles>> {
        test_capture_admission()
    }
    async fn open(&self, _: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        Ok(Box::new(Self(self.0.clone())))
    }
}
#[async_trait]
impl CaptureSource<BuiltinCaptureFiles> for History {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        Ok(self.0.clone())
    }
    fn query_count(&self) -> u32 {
        1
    }
    async fn read_page(&mut self, _: TelemetryStream, _: Option<&str>) -> Result<CollectionRead> {
        Ok(CollectionRead::Page { records: vec![], next_cursor: None })
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        Ok(SourceCompletion::QueryHistory(Box::new(self.0.query_history().unwrap().clone())))
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
}

#[async_trait]
impl FleetBackend<BuiltinCaptureFiles> for Shard {
    fn saved_connection(&self, _: &str) -> Result<Option<String>> {
        Ok(None)
    }
    fn validate_target(&self, _: &str) -> Result<()> {
        Ok(())
    }
    fn route_revision(&self, connection: &str) -> Result<Option<String>> {
        Ok(Some(digest(connection.as_bytes())))
    }
    async fn unsettled_reads(&self, _: &[UnsettledCapture]) -> Result<UnsettledReads> {
        Ok(UnsettledReads::default())
    }
    async fn check_lost_read(&self, _: &str) -> ReadEnd {
        unreachable!("every read of this shard ends")
    }
    async fn end_lost_read(&self, _: &str, _: &culprit_protocol::lost_read::RecordedSessions) -> bool {
        unreachable!("every read of this shard ends")
    }
    async fn discover(
        &self,
        connection: &str,
        request: &IntervalDiscoveryRequest,
        _: FleetSourceAdmission<'_>,
    ) -> FleetMetadataResult<IntervalDiscoveryPage> {
        let (from, until) = request.bounds()?;
        let mut epoch = self.epoch.lock().unwrap();
        *epoch += u32::from(request.cursor.is_some() && std::mem::take(&mut *self.moves_in_list.lock().unwrap()));
        let now = *self.now.lock().unwrap();
        let records = Some(self.stops.as_ref().is_none_or(|stops| !stops.contains(&now)));
        // A cursor belongs to the server that wrote it.
        let (observed_at, after) = match &request.cursor {
            None => (now.to_rfc3339(), 0),
            Some(cursor) => {
                let (owner, observed_at, after): (u32, String, usize) = serde_json::from_str(cursor).unwrap();
                if owner != *epoch {
                    return Err(FleetMetadataFailure::quiescent(CollectionStop::SourceChanged.error()));
                }
                (observed_at, after)
            }
        };
        let mut intervals = (self.first_hour..24)
            .map(|hour| at("00:00:00") + TimeDelta::hours(hour))
            .filter(|start| *start + TimeDelta::hours(1) > from && *start + TimeDelta::hours(1) <= until)
            .map(|start| TelemetryInterval {
                native_id: start.format("%H").to_string(),
                from: start.to_rfc3339(),
                until: (start + TimeDelta::hours(1)).to_rfc3339(),
            })
            .filter(|interval| !self.unrecorded.contains(interval.native_id.as_str()))
            .skip(after)
            .collect::<Vec<_>>();
        if self.wrong_lists == Some(connection) {
            self.lists.lock().unwrap().push(*self.now.lock().unwrap());
            for interval in &mut intervals {
                interval.until = interval.from.clone();
            }
        }
        let limit = request.limit as usize;
        let more = intervals.len() > limit;
        intervals.truncate(limit);
        Ok(IntervalDiscoveryPage {
            partition: SourcePartition::Target,
            database: database(connection),
            source: "query_store".into(),
            next_cursor: more.then(|| serde_json::to_string(&(*epoch, &observed_at, after + limit)).unwrap()),
            observed_at,
            metadata_from: None,
            records,
            intervals,
        })
    }
    async fn definitions(
        &self,
        connection: &str,
        request: &BodyRequest,
        _: FleetSourceAdmission<'_>,
    ) -> FleetMetadataResult<BodyBatch> {
        if self.refuses(connection) {
            return Err(FleetMetadataFailure::quiescent(CollectionStop::Pressure.error()));
        }
        let ids = request.versions.iter().map(|version| version.native_id.clone()).collect::<Vec<_>>();
        let hour = &request.interval.native_id;
        if self.moves_in.lock().unwrap().take_if(|moving| *moving == hour.as_str()).is_some() {
            return Err(FleetMetadataFailure::quiescent(CollectionStop::SourceChanged.error()));
        }
        let now = *self.now.lock().unwrap();
        if let [id] = ids.as_slice() {
            self.alone.lock().unwrap().push((now, [connection.to_owned(), hour.clone(), id.clone()]));
        }
        let is_slow = !*self.recompiled.lock().unwrap() && ids.iter().any(|id| self.slow.contains(id));
        let too_slow = is_slow || now < self.slow_until;
        self.reads.lock().unwrap().push((ids, !too_slow));
        if too_slow && self.news == Some(News::Version) {
            *self.recompiled.lock().unwrap() = true;
            // The one that was asked for is gone.
            let gone = |version: &BodyVersion| BodyRead { requested: version.clone(), observed: None };
            let reads = request.versions.iter().map(gone).collect();
            return Ok(BodyBatch { reads, cost: ReadCost::default() });
        }
        if too_slow {
            let too_large = self.news == Some(News::Reason);
            let stop = if too_large { CollectionStop::ByteLimit } else { CollectionStop::TimedOut };
            return Err(FleetMetadataFailure::quiescent(stop.error()));
        }
        let read = |version: &BodyVersion| BodyRead {
            requested: version.clone(),
            observed: Some(ObservedBody {
                version: version.clone(),
                body: DefinitionBody::Plan(DefinitionPayload::from_redacted_text("<ShowPlanXML/>".into())),
            }),
        };
        let cost = ReadCost { statements: 3, cpu_ms: Some(110), ..Default::default() };
        Ok(BodyBatch { reads: request.versions.iter().map(read).collect(), cost })
    }
    async fn capture(
        &self,
        connection: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        admission: FleetSourceAdmission<'_>,
    ) -> FleetCaptureOutcome<BuiltinCaptureFiles> {
        let now = *self.now.lock().unwrap();
        let CollectionSelection::QueryHistory { from, until } = &request.selection else {
            panic!("only histories are captured here")
        };
        let start = work::parse_time(from).unwrap();
        assert_eq!(work::parse_time(until).unwrap() - start, TimeDelta::hours(1), "every capture reads a whole hour");
        let hour =
            TelemetryInterval { native_id: start.format("%H").to_string(), from: from.clone(), until: until.clone() };
        if self.refuses(connection) {
            return FleetCaptureOutcome {
                result: Err(CollectionStop::Pressure.error()),
                diagnostic: None,
                source_work: SourceWorkState::Quiescent,
                attempt: None,
            };
        }
        let good = self.captures.lock().unwrap().iter().filter(|capture| capture.hour == hour).count();
        if self.broken.get(hour.native_id.as_str()).is_some_and(|limit| good >= *limit) {
            self.failed.lock().unwrap().push(now);
            return FleetCaptureOutcome {
                result: Err(CollectionStop::ByteLimit.error()),
                diagnostic: None,
                source_work: SourceWorkState::Quiescent,
                attempt: None,
            };
        }
        let every = self.versions(connection, &hour.native_id);
        let definitions = admission.definitions.expect("this source has versioned definitions");
        let versions = every.iter().map(|entry| entry.version.clone()).collect::<Vec<_>>();
        let known = definitions.lookup(&versions).await.unwrap();
        let mut captured =
            Captured { at: now, connection: connection.into(), hour: hour.clone(), missing_top: 0, missing: [].into() };
        for (entry, _) in every.into_iter().zip(known).filter(|(_, body)| body.is_none()) {
            captured.missing_top += usize::from(entry.priority);
            captured.missing.insert(entry.version.native_id.clone());
            definitions.defer(entry).unwrap();
        }
        let owner = NativeReadContext {
            target: database(connection).into(),
            partition: SourcePartition::InstanceLocal {
                member: Some(SharedResourceIdentity {
                    engine: MSSQL,
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("machine"),
                    native: NativeIdentity::new("instance"),
                }),
                epoch: Some("process-and-database".into()),
            },
            observed_from: now.to_rfc3339(),
            observed_until: now.to_rfc3339(),
            database_writable: Some(true),
        };
        let source = History(CollectionDescription {
            target: database(connection).into(),
            partition: SourcePartition::Target,
            source: "query_store".into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::QueryHistory(QueryHistoryDescription {
                interval: hour,
                recording: culprit_protocol::IntervalRecording::Throughout,
                query_ids: culprit_protocol::QueryIdGeneration::InTarget,
                acquisition_owner: Some(Box::new(owner)),
                population_catalog: None,
                population_binding: culprit_protocol::QueryHistoryPopulationBinding::Unknown,
                waits: None,
                dimensions: Default::default(),
                native_properties: [(
                    QueryHistoryDescription::DEFINITION_MODE.into(),
                    QueryHistoryDescription::VERSIONED_DEFINITIONS.into(),
                )]
                .into(),
            }),
        });
        let mut lease = outbox.reserve(connection, &request).await.unwrap();
        let (directory, id) = (lease.directory().to_owned(), lease.identity().clone());
        let capture = collect_diagnosed(&self.gate, &source, request, &directory, id, cancellation, Some(&mut lease))
            .await
            .unwrap();
        lease.finish().await.unwrap();
        self.captures.lock().unwrap().push(captured);
        FleetCaptureOutcome {
            result: Ok(capture.manifest),
            diagnostic: capture.diagnostic,
            source_work: SourceWorkState::Quiescent,
            attempt: None,
        }
    }
}

/// Every database is polled each minute. `pools` names the pool of each one.
pub(super) fn fleet(pools: &[&str], (lookback_seconds, reconcile_seconds): (u32, u32)) -> FleetInventory {
    let mut fleet = inventory(ScheduledCollection::QueryHistory { lookback_seconds, reconcile_seconds });
    let mut target = fleet.targets.remove(0);
    let history = &mut target.schedules[0];
    history.every_seconds = 120;
    history.budget = CollectionBudget { total_timeout_ms: 15_000, statement_timeout_ms: 1_500, ..Default::default() };
    let mut poll = history.clone();
    (poll.id, poll.every_seconds) = ("poll".into(), 60);
    poll.collection = ScheduledCollection::Activity { policy: ActivityPolicy::default() };
    poll.budget.statement_timeout_ms = 1_000;
    poll.budget.max_queries = 12;
    target.schedules.push(poll);
    for (index, pool) in pools.iter().enumerate() {
        let name = format!("db{index}");
        let admission_group = (*pool).to_owned();
        fleet.targets.push(FleetTarget { id: name.clone(), connection: name, admission_group, ..target.clone() });
    }
    fleet
}

/// What a simulated fleet reads. Its clock follows the scheduler.
pub(super) trait Simulated: FleetBackend<BuiltinCaptureFiles> {
    fn set_clock(&self, now: DateTime<Utc>);
    fn polled(&self, _connection: &str, _at: DateTime<Utc>) {}
    /// The pools in which an earlier read may still run.
    fn held(&self, _now: DateTime<Utc>) -> BTreeSet<String> {
        BTreeSet::new()
    }
}

impl Simulated for Shard {
    fn set_clock(&self, now: DateTime<Utc>) {
        *self.now.lock().unwrap() = now;
    }
    fn polled(&self, connection: &str, at: DateTime<Utc>) {
        self.polls.lock().unwrap().entry(connection.to_owned()).or_default().push(at);
    }
    fn held(&self, now: DateTime<Utc>) -> BTreeSet<String> {
        self.is_stopped(Stop::Unconfirmed, now).then(|| "west".to_owned()).into_iter().collect()
    }
}

async fn run(shard: &Shard, pools: &[&str], start: DateTime<Utc>, end: DateTime<Utc>) {
    run_in(tempfile::tempdir().unwrap().path(), shard, pools, start, end).await;
}

async fn run_in(root: &Path, shard: &Shard, pools: &[&str], start: DateTime<Utc>, end: DateTime<Utc>) {
    simulate(root, &fleet(pools, shard.history), shard, start, end).await;
}

/// Run the fleet from `start` to `end`, as fast as this machine can. The reads take as long as measured ones.
/// Another run with the same `root` is the collector after a restart.
pub(super) async fn simulate(
    root: &Path,
    fleet: &FleetInventory,
    backend: &impl Simulated,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) {
    let journal = FleetJournal::open(&root.join("state"), fleet, "one").await.unwrap();
    let queue = root.join("outbox");
    let mut outbox = if queue.exists() {
        let mut outbox = Outbox::open(test_capture_admission(), &queue).unwrap();
        outbox.recover().await.unwrap();
        outbox
    } else {
        outbox(&queue).await
    };
    let mut storage = CaptureStorage::local(&mut outbox);
    let mut scheduler = Scheduler::new(fleet, "one").unwrap();
    let mut now = Duration::ZERO;
    let clock = |now: Duration| start + TimeDelta::from_std(now).unwrap();
    loop {
        scheduler.hold(backend.held(clock(now)));
        now += scheduler.wait(now);
        if clock(now) >= end {
            return;
        }
        let Work::Scheduled(job) = scheduler.take(now).unwrap().expect("a read is due") else {
            panic!("nothing was enqueued")
        };
        if !matches!(job.schedule.collection, ScheduledCollection::QueryHistory { .. }) {
            backend.polled(&job.connection, clock(now));
            now += Duration::from_secs(2);
            scheduler.finish(now, Outcome::Complete).unwrap();
            continue;
        }
        backend.set_clock(clock(now));
        let cancellation = CancellationToken::new();
        let result =
            work::execute(&admitted(backend), &journal, &mut storage, &job, &cancellation, clock(now)).await.unwrap();
        let (seconds, cost) = match result.event.work {
            FleetWork::Capture => (10, ReadCost { statements: 12, cpu_ms: Some(1_900), ..Default::default() }),
            FleetWork::ReadDefinitions => (3, result.cost),
            _ => (1, result.cost),
        };
        now += Duration::from_secs(seconds);
        scheduler.settle(now, result.outcome, cost, &LoadCheck::default()).unwrap();
    }
}

#[tokio::test]
async fn every_hour_starts_with_its_counters_and_top_queries_and_says_what_it_lacks() {
    for load in [1, 3] {
        let shard = Shard::new(load * USUAL_BATCHES * PLANS_PER_BATCH);
        // Two hours are waiting when the collector starts, and three more close.
        run(&shard, &POOLS, at("10:20:00"), at("14:00:00")).await;
        let hours = shard.by_hour();
        for database in (0..POOLS.len()).map(|index| format!("db{index}")) {
            for hour in ["08", "09", "10", "11", "12"] {
                let captures = &hours[&(database.clone(), hour.to_owned())];
                let closed = work::parse_time(&captures[0].hour.until).unwrap();
                let waited = |capture: &Captured| (capture.at - closed.max(at("10:20:00"))).num_seconds();
                let counters = waited(&captures[0]);
                let top = waited(captures.iter().find(|capture| capture.missing_top == 0).unwrap());
                let last = captures.last().unwrap();
                assert!(counters <= 900 && top <= 1_200, "{database} {hour}: {counters} s and {top} s");
                // A later capture never loses what an earlier one had.
                assert!(captures.windows(2).all(|pair| pair[1].missing.is_subset(&pair[0].missing)), "{hour}");
                // The first hour leaves the window 40 minutes after the start. That is too short for all of its plans,
                // and an hour is too short for three times the usual number.
                let everything = load == 1 && hour != "08";
                assert!(!everything || last.missing.is_empty(), "{database} {hour}: {:?}", last.missing);
            }
        }
    }
}

#[tokio::test]
async fn one_slow_plan_holds_back_neither_the_other_top_queries_nor_the_rest() {
    let mut shard = Shard::new(TOP_PLANS + 12);
    // The third batch of the top queries contains it.
    shard.slow = ["09-13".to_owned()].into();
    shard.first_hour = 9;
    run(&shard, &["pool"], at("10:01:00"), at("10:30:00")).await;
    let captures = &shard.by_hour()[&("db0".to_owned(), "09".to_owned())];
    let missing = captures.iter().map(|capture| (capture.missing_top, capture.missing.len())).collect::<Vec<_>>();
    // The counters alone, then the top queries, then everything but the slow plan. Once more for late counters, and once
    // for another try of the slow plan. That brings nothing, so no capture follows it.
    assert_eq!(missing, [(TOP_PLANS, TOP_PLANS + 12), (1, 13), (1, 1), (1, 1), (1, 1)]);
    assert_eq!(captures[2].missing, shard.slow);
    let reads = shard.reads.lock().unwrap();
    let slow = reads.iter().filter(|(_, read)| !read).map(|(ids, _)| ids.len()).collect::<Vec<_>>();
    assert_eq!(slow, [6, 1, 1], "with others, and then alone");
}

#[tokio::test]
async fn plans_that_never_come_rest_across_a_restart_and_stay_named() {
    let slow = ["09-13", "09-14", "09-15", "09-30"].map(str::to_owned);
    let shard = Shard { slow: slow.clone().into(), first_hour: 9, ..Shard::new(TOP_PLANS + 12) };
    let root = tempfile::tempdir().unwrap();
    run_in(root.path(), &shard, &["pool"], at("10:01:00"), at("10:30:00")).await;
    run_in(root.path(), &shard, &["pool"], at("10:30:00"), at("11:00:00")).await;
    let captures = || shard.by_hour().remove(&("db0".to_owned(), "09".to_owned())).unwrap();
    let asked_for = |id: &String| {
        let reads = shard.reads.lock().unwrap();
        reads.iter().filter(|(ids, _)| ids.contains(id)).map(|(ids, _)| ids.len()).collect::<Vec<_>>()
    };
    // One read with others, and one alone. The top plans get another try after a quarter of an hour.
    let (top, other) = slow.split_at(3);
    let tries = [&top[0], &top[1], &top[2], &other[0]].map(asked_for);
    assert_eq!(tries, [vec![6, 1, 1], vec![6, 1, 1], vec![6, 1, 1], vec![6, 1]]);
    let first_hour = captures();
    let last = first_hour.last().unwrap();
    assert_eq!(last.missing, shard.slow, "all the others are there, and these four are named");
    // The counters are read again before another try, but not to say that it brought nothing.
    assert_eq!(first_hour.iter().filter(|capture| capture.missing == shard.slow).count(), 1, "{first_hour:?}");

    // After each try in vain they rest twice as long.
    run_in(root.path(), &shard, &["pool"], at("11:00:00"), at("12:00:00")).await;
    let tries = [&top[0], &top[1], &top[2], &other[0]].map(asked_for);
    assert_eq!(tries, [vec![6, 1, 1, 1], vec![6, 1, 1, 1], vec![6, 1, 1, 1], vec![6, 1, 1]]);
    assert_eq!(captures().last().unwrap().missing, shard.slow);
}

#[tokio::test]
async fn a_plan_that_comes_after_its_rest_completes_its_hour() {
    let slow = "09-13".to_owned();
    let mut shard = Shard { slow: [slow.clone()].into(), first_hour: 9, ..Shard::new(TOP_PLANS + 12) };
    let root = tempfile::tempdir().unwrap();
    run_in(root.path(), &shard, &["pool"], at("10:01:00"), at("10:40:00")).await;
    shard.slow.clear();
    run_in(root.path(), &shard, &["pool"], at("10:40:00"), at("12:00:00")).await;
    let captures = &shard.by_hour()[&("db0".to_owned(), "09".to_owned())];
    let complete = captures.iter().find(|capture| capture.missing.is_empty()).unwrap();
    assert!((at("11:00:00")..at("11:30:00")).contains(&complete.at), "{}", complete.at);
}

/// Many texts fit into one read, and a smaller second read still has several of them.
#[tokio::test]
async fn two_slow_texts_in_one_large_read_hold_back_none_of_the_others() {
    for slow in [["09-3", "09-20"], ["09-3", "09-4"]] {
        let shard = Shard {
            slow: slow.map(str::to_owned).into(),
            first_hour: 9,
            plan_bytes: 4_096,
            ..Shard::new(TOP_PLANS + 12)
        };
        run(&shard, &["pool"], at("10:01:00"), at("10:30:00")).await;
        let captures = &shard.by_hour()[&("db0".to_owned(), "09".to_owned())];
        assert_eq!(captures.last().unwrap().missing, shard.slow);
        let reads = shard.reads.lock().unwrap();
        let in_vain = reads.iter().filter(|(_, read)| !read).map(|(ids, _)| ids.len()).collect::<Vec<_>>();
        // The whole list, one or two smaller parts, and then each slow one alone. A quarter of an hour later once more.
        assert!(in_vain.len() <= 7 && in_vain.ends_with(&[1, 1]), "{in_vain:?}");
    }
}

/// Before slow plans rested, the same six hours took 39 reads and 12 captures. The two short rests of the server cost six
/// reads and three captures more than an hour each time.
#[tokio::test]
async fn a_server_that_delivers_no_plan_is_asked_less_often() {
    let plans = TOP_PLANS + 12;
    let slow = (9..16).flat_map(|hour| (0..plans).map(move |index| format!("{hour:02}-{index}"))).collect();
    let shard = Shard { slow, first_hour: 9, ..Shard::new(plans) };
    run(&shard, &["pool"], at("10:01:00"), at("16:00:00")).await;
    let reads = shard.reads.lock().unwrap().len();
    let captures = shard.captures.lock().unwrap().len();
    assert!(reads <= 24 && captures <= 15, "{reads} reads and {captures} captures");
    // Every hour has its counters nevertheless, and the plans are still asked for.
    let hours = shard.by_hour().into_keys().map(|(_, hour)| hour).collect::<Vec<_>>();
    assert_eq!(hours, ["09", "10", "11", "12", "13", "14"]);
    assert!(reads >= 6, "{reads} reads");
}

/// Somebody who looks into an incident needs the plans of the costliest queries first.
#[tokio::test]
async fn a_server_that_was_slow_for_ten_minutes_delivers_the_top_plans_soon_after() {
    let shard = Shard { slow_until: at("10:12:00"), first_hour: 9, ..Shard::new(TOP_PLANS + 12) };
    run(&shard, &["pool"], at("10:01:00"), at("13:00:00")).await;
    let captures = &shard.by_hour()[&("db0".to_owned(), "09".to_owned())];
    let top = captures.iter().find(|capture| capture.missing_top == 0).unwrap();
    assert!(top.at <= at("10:30:00"), "the top plans came at {}", top.at);
    assert!(captures.last().unwrap().missing.is_empty(), "and all the others");
}

#[tokio::test]
async fn hours_that_waited_for_a_slow_server_become_complete_once_it_answers() {
    let plans = TOP_PLANS + 12;
    let slow = (9..12).flat_map(|hour| (0..plans).map(move |index| format!("{hour:02}-{index}"))).collect();
    let mut shard = Shard { slow, first_hour: 9, ..Shard::new(plans) };
    let root = tempfile::tempdir().unwrap();
    run_in(root.path(), &shard, &["pool"], at("10:01:00"), at("11:30:00")).await;
    shard.slow.clear();
    run_in(root.path(), &shard, &["pool"], at("11:30:00"), at("13:00:00")).await;
    let hours = shard.by_hour();
    // The hour from 10 to 11 was never asked for before.
    for hour in ["10", "11"] {
        let last = hours[&("db0".to_owned(), hour.to_owned())].last().unwrap();
        assert!(last.missing.is_empty(), "{hour}: {last:?}");
    }
}

#[tokio::test]
async fn hours_from_an_outage_are_read_after_the_current_ones_and_each_starts_with_its_top_queries() {
    let shard = Shard { first_hour: 6, ..Shard::new(TOP_PLANS + 12) };
    let root = tempfile::tempdir().unwrap();
    let pools = ["west", "east"];
    // The collector is down from 09:30 until 18:10. Nine hours close meanwhile, and its current window has two of them.
    run_in(root.path(), &shard, &pools, at("08:20:00"), at("09:30:00")).await;
    let before = shard.captures.lock().unwrap().len();
    run_in(root.path(), &shard, &pools, at("18:10:00"), at("21:10:00")).await;
    let captures = shard.captures.lock().unwrap().clone();
    for database in (0..pools.len()).map(|index| format!("db{index}")) {
        let after = captures[before..].iter().filter(|capture| capture.connection == database).collect::<Vec<_>>();
        let first = |hour: &str| after.iter().position(|capture| capture.hour.native_id == hour);
        // The newest hour comes first, then the missed ones from the oldest on.
        assert_eq!((first("17"), first("08")), (Some(0), None), "08 was read before the outage: {database}");
        let missed = ["09", "10", "11", "12", "13", "14", "15"].map(|hour| first(hour).unwrap());
        assert!(missed.is_sorted() && first("16").unwrap() < missed[0], "{database}: {missed:?}");
        for hour in ["09", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19"] {
            let hour = after.iter().filter(|capture| capture.hour.native_id == hour).collect::<Vec<_>>();
            assert!(hour.last().unwrap().missing.is_empty(), "{database} {hour:?}");
            assert!(hour.iter().any(|capture| capture.missing_top == 0 && !capture.missing.is_empty()));
        }
        // An hour that closes meanwhile doesn't wait for the missed ones.
        let closed = after[first("18").unwrap()];
        assert!(closed.at - at("19:00:00") < TimeDelta::minutes(20), "{database}: {}", closed.at);
    }
}

#[tokio::test]
async fn a_database_without_a_closed_hour_is_asked_again_for_the_next_one() {
    let shard = Shard { first_hour: 10, ..Shard::new(TOP_PLANS + 12) };
    let root = tempfile::tempdir().unwrap();
    // Nothing has closed yet, and a restart doesn't change what to ask for next.
    run_in(root.path(), &shard, &["pool"], at("10:05:00"), at("10:30:00")).await;
    assert!(shard.captures.lock().unwrap().is_empty());
    run_in(root.path(), &shard, &["pool"], at("10:30:00"), at("13:10:00")).await;
    let hours = shard.by_hour();
    for (hour, closed) in [("10", "11:00:00"), ("11", "12:00:00"), ("12", "13:00:00")] {
        let first = &hours[&("db0".to_owned(), hour.to_owned())][0];
        assert!(first.at - at(closed) < TimeDelta::minutes(5), "{hour}: {}", first.at);
    }
}

/// With `good` captures before the first failure, only the definitions of the hour are missing.
async fn an_hour_fails_beside_healthy_ones(good: usize) {
    let shard = Shard { first_hour: 8, broken: [("09", good)].into(), ..Shard::new(TOP_PLANS + 12) };
    let root = tempfile::tempdir().unwrap();
    run_in(root.path(), &shard, &["pool"], at("10:05:00"), at("10:50:00")).await;
    run_in(root.path(), &shard, &["pool"], at("10:50:00"), at("13:30:00")).await;
    let hours = shard.by_hour();
    for (hour, closed) in [("08", "10:05:00"), ("10", "11:00:00"), ("11", "12:00:00"), ("12", "13:00:00")] {
        let captures = &hours[&("db0".to_owned(), hour.to_owned())];
        let waited = captures[0].at - at(closed);
        assert!(waited < TimeDelta::minutes(25), "{hour}: {waited}");
        assert!(captures.last().unwrap().missing.is_empty(), "the rest of {hour} doesn't wait for it either");
    }
    let failed = shard.failed.lock().unwrap().clone();
    assert!(failed.windows(2).all(|pair| pair[1] - pair[0] >= TimeDelta::minutes(1)));
    // It left the current window at 12:00, and it's still tried.
    assert!((5..=12).contains(&failed.len()) && failed.last().unwrap() > &at("12:00:00"), "{failed:?}");
}

#[tokio::test]
async fn an_hour_that_always_fails_holds_back_no_other_hour() {
    an_hour_fails_beside_healthy_ones(0).await;
}

#[tokio::test]
async fn an_hour_whose_last_capture_always_fails_holds_back_no_other_hour() {
    an_hour_fails_beside_healthy_ones(1).await;
}

async fn saved_gaps(root: &Path, shard: &Shard) -> Vec<FleetGap> {
    let fleet = fleet(&["pool"], shard.history);
    let journal = FleetJournal::open(&root.join("state"), &fleet, "one").await.unwrap();
    journal.gaps(None, 10).await.unwrap().gaps
}

/// The hour from 9 had so many good captures and then failed until it left the current window. Returns the gaps that the
/// next hours record.
async fn after_a_failing_hour(good: usize, next: &Shard) -> Vec<FleetGap> {
    let failing = Shard { first_hour: 8, broken: [("09", good)].into(), ..Shard::new(1) };
    let root = tempfile::tempdir().unwrap();
    run_in(root.path(), &failing, &["pool"], at("10:05:00"), at("12:30:00")).await;
    let captures = failing.by_hour().remove(&("db0".to_owned(), "09".to_owned())).unwrap_or_default();
    assert_eq!(captures.len(), good);
    run_in(root.path(), next, &["pool"], at("12:30:00"), at("14:00:00")).await;
    saved_gaps(root.path(), next).await
}

#[tokio::test]
async fn an_hour_that_failed_is_read_later_and_leaves_no_gap() {
    for good in [0, 1] {
        let healthy = Shard { first_hour: 8, ..Shard::new(1) };
        let gaps = after_a_failing_hour(good, &healthy).await;
        let captures = &healthy.by_hour()[&("db0".to_owned(), "09".to_owned())];
        assert!(captures.last().unwrap().missing.is_empty(), "{good}");
        assert_eq!(gaps, []);
    }
}

#[tokio::test]
async fn a_deleted_hour_is_no_gap_when_its_counters_were_read() {
    let without_it = Shard { first_hour: 10, ..Shard::new(1) };
    assert_eq!(after_a_failing_hour(1, &without_it).await, []);
}

#[tokio::test]
async fn an_hour_that_failed_until_its_database_deleted_it_is_a_gap() {
    let without_it = Shard { first_hour: 10, ..Shard::new(1) };
    let gaps = after_a_failing_hour(0, &without_it).await;
    let [gap] = gaps.as_slice() else { panic!("{gaps:?}") };
    assert_eq!(gap.reason, FleetGapReason::NativeRetention);
    assert!(matches!(&gap.range, TelemetryRange::NativeInterval { interval } if interval.native_id == "09"), "{gap:?}");
}

#[tokio::test]
async fn an_hour_that_the_database_didnt_record_is_a_gap_with_the_reason_that_is_known() {
    for (stops, reason) in
        [(Some(at("11:05:00")..at("12:10:00")), FleetGapReason::NotRecorded), (None, FleetGapReason::NoInterval)]
    {
        let shard = Shard { first_hour: 8, unrecorded: ["11"].into(), stops, ..Shard::new(1) };
        let root = tempfile::tempdir().unwrap();
        run_in(root.path(), &shard, &["pool"], at("10:05:00"), at("14:30:00")).await;
        let gaps = saved_gaps(root.path(), &shard).await;
        let [gap] = gaps.as_slice() else { panic!("{gaps:?}") };
        let TelemetryRange::TimeWindow { from, until } = &gap.range else { panic!("{gap:?}") };
        let hour = [from, until].map(|time| work::parse_time(time).unwrap());
        assert_eq!((hour, gap.reason), ([at("11:00:00"), at("12:00:00")], reason));
        assert!(shard.by_hour().contains_key(&("db0".to_owned(), "12".to_owned())), "the next hour is read as usual");
    }
}

#[tokio::test]
async fn a_failed_hour_does_not_end_the_catch_up_of_the_others() {
    let shard = Shard {
        first_hour: 8,
        broken: [("09", 0)].into(),
        moves_in: Mutex::new(Some("12")),
        ..Shard::new(TOP_PLANS + 12)
    };
    let root = tempfile::tempdir().unwrap();
    run_in(root.path(), &shard, &["pool"], at("09:05:00"), at("09:30:00")).await;
    // Down until 18:10. The first missed hour fails and has a turn of its own while the catch-up is interrupted.
    run_in(root.path(), &shard, &["pool"], at("18:10:00"), at("21:10:00")).await;
    assert_eq!(*shard.moves_in.lock().unwrap(), None);
    let hours = shard.by_hour();
    for hour in ["10", "11", "12", "13", "14", "15", "16", "17", "18", "19"] {
        let captures = hours.get(&("db0".to_owned(), hour.to_owned()));
        assert!(captures.is_some_and(|captures| captures.last().unwrap().missing.is_empty()), "{hour}: {captures:?}");
    }
    assert_eq!(saved_gaps(root.path(), &shard).await, []);
}

#[tokio::test]
async fn a_list_that_a_moved_database_no_longer_continues_is_asked_from_the_start() {
    let shard = Shard { history: (43_200, 3_600), moves_in_list: Mutex::new(true), ..Shard::new(1) };
    let root = tempfile::tempdir().unwrap();
    run_in(root.path(), &shard, &["pool"], at("12:10:00"), at("15:00:00")).await;
    assert_eq!(*shard.epoch.lock().unwrap(), 1);
    let hours = shard.by_hour();
    for hour in 0..14 {
        assert!(hours.contains_key(&("db0".to_owned(), format!("{hour:02}"))), "{hour}: {:?}", hours.keys());
    }
}

#[tokio::test]
async fn a_list_that_cannot_be_used_delays_only_its_own_schedule() {
    let shard = Shard { wrong_lists: Some("db0"), ..Shard::new(1) };
    run(&shard, &["pool", "pool"], at("12:10:00"), at("15:00:00")).await;
    let lists = shard.lists.lock().unwrap().clone();
    let waits = lists.windows(2).map(|pair| (pair[1] - pair[0]).num_seconds()).collect::<Vec<_>>();
    assert!(waits.len() >= 8, "{waits:?}");
    for (wait, least) in waits.iter().zip([120, 240, 480].into_iter().chain(std::iter::repeat(900))) {
        assert!((least..least + 75).contains(wait), "{waits:?}");
    }
    for (database, polls) in shard.polls.lock().unwrap().iter() {
        let gaps = polls.windows(2).map(|pair| (pair[1] - pair[0]).num_seconds()).collect::<Vec<_>>();
        assert!(gaps.len() > 100 && gaps.iter().all(|gap| *gap <= 75), "{database}: {gaps:?}");
    }
    for hour in ["11", "12", "13"] {
        assert!(shard.by_hour().contains_key(&("db1".to_owned(), hour.to_owned())), "{hour}");
    }
}

/// Steps of one schedule at chosen times.
struct Steps<'a> {
    shard: &'a Shard,
    journal: FleetJournal,
    outbox: Outbox,
    job: Job,
}

impl<'a> Steps<'a> {
    async fn of(root: &Path, shard: &'a Shard) -> Self {
        let inventory = fleet(&["pool"], shard.history);
        let journal = FleetJournal::open(&root.join("state"), &inventory, "one").await.unwrap();
        let mut outbox = Outbox::open(test_capture_admission(), &root.join("outbox")).unwrap();
        outbox.recover().await.unwrap();
        let mut scheduler = Scheduler::new(&inventory, "one").unwrap();
        let job = loop {
            let job = periodic_job(scheduler.take(Duration::from_secs(3_600)).unwrap().expect("a read is due"));
            scheduler.finish(Duration::from_secs(3_600), Outcome::NoRoom).unwrap();
            if matches!(job.schedule.collection, ScheduledCollection::QueryHistory { .. }) {
                break job;
            }
        };
        Self { shard, journal, outbox, job }
    }

    async fn take(&mut self, now: DateTime<Utc>) -> Option<TelemetryRange> {
        *self.shard.now.lock().unwrap() = now;
        let token = CancellationToken::new();
        let mut storage = CaptureStorage::local(&mut self.outbox);
        let backend = admitted(self.shard);
        work::execute(&backend, &self.journal, &mut storage, &self.job, &token, now).await.unwrap().event.gap
    }

    async fn failed_gaps(&self) -> Vec<TelemetryRange> {
        let gaps = self.journal.gaps(None, 100).await.unwrap().gaps;
        gaps.into_iter().filter(|gap| gap.reason == FleetGapReason::ReadFailed).map(|gap| gap.range).collect()
    }
}

/// The hour from 9 had so many good captures and then failed. The collector is down from 11:30 until a day after that hour
/// closed. Returns what the events and the saved gaps say about it.
async fn a_day_after_a_failing_hour(good: usize, history: (u32, u32)) -> (Vec<TelemetryRange>, Vec<TelemetryRange>) {
    let root = tempfile::tempdir().unwrap();
    let shard = Shard { first_hour: 8, broken: [("09", good)].into(), history, ..Shard::new(1) };
    run_in(root.path(), &shard, &["pool"], at("10:05:00"), at("11:30:00")).await;
    let mut steps = Steps::of(root.path(), &shard).await;
    let mut lost = vec![];
    for minute in [0, 40, 80] {
        lost.extend(steps.take(at("10:00:00") + TimeDelta::days(1) + TimeDelta::minutes(minute)).await);
    }
    (lost, steps.failed_gaps().await)
}

#[tokio::test]
async fn an_hour_that_failed_for_a_day_is_given_up_and_named_once() {
    let (lost, gaps) = a_day_after_a_failing_hour(0, (7_200, 7_200)).await;
    let [TelemetryRange::NativeInterval { interval }] = gaps.as_slice() else { panic!("{gaps:?}") };
    assert_eq!(interval.native_id, "09");
    assert_eq!(lost[0].canonical().unwrap(), gaps[0], "the event says it too");
}

#[tokio::test]
async fn an_hour_with_counters_in_the_archive_is_no_gap_after_a_day() {
    assert_eq!(a_day_after_a_failing_hour(1, (7_200, 7_200)).await.1, []);
}

#[tokio::test]
async fn an_hour_is_not_given_up_while_the_window_still_has_it() {
    let two_days = 48 * 3_600;
    assert_eq!(a_day_after_a_failing_hour(0, (two_days, two_days)).await.1, []);
}

/// The saved progress has a size that the collector can't exceed, and an error there would end it.
#[tokio::test]
async fn too_many_failing_intervals_leave_in_the_same_step() {
    let root = tempfile::tempdir().unwrap();
    let shard = Shard { first_hour: 8, broken: [("09", 0)].into(), ..Shard::new(1) };
    run_in(root.path(), &shard, &["pool"], at("09:05:00"), at("09:30:00")).await;
    let mut steps = Steps::of(root.path(), &shard).await;
    let mut checkpoint = serde_json::to_value(steps.journal.load(&steps.job.key).await.unwrap()).unwrap();
    let minute = |index: i64| at("00:00:00") + TimeDelta::minutes(index);
    let others = (0..256).map(|index| {
        let interval = TelemetryInterval {
            native_id: format!("minute-{index}"),
            from: minute(index).to_rfc3339(),
            until: minute(index + 1).to_rfc3339(),
        };
        serde_json::json!({ "interval": interval, "scope_id": digest(b"scope"), "tries": 3, "again_at": at("23:00:00") })
    });
    checkpoint["failing"]["intervals"] = others.collect();
    steps.journal.save(&steps.job.key, &serde_json::from_value(checkpoint).unwrap()).await.unwrap();
    let mut now = at("10:05:00");
    while shard.failed.lock().unwrap().len() < 3 {
        now += TimeDelta::minutes(2);
        assert!(now < at("10:55:00"));
        steps.take(now).await;
    }
    let saved = serde_json::to_value(steps.journal.load(&steps.job.key).await.unwrap()).unwrap();
    assert_eq!(saved["failing"]["intervals"].as_array().unwrap().len(), 256);
    let gaps = steps.failed_gaps().await;
    assert!(
        matches!(gaps.as_slice(), [TelemetryRange::NativeInterval { interval }] if interval.native_id == "minute-0")
    );
}
