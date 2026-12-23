//! Whole hours of query history: which reads the scheduler starts, and what each capture of an hour still lacks.
use super::*;
use crate::collector::{
    capture::{SourceFactory, collect_diagnosed, test_capture_admission},
    fleet::{schedule::Work, scheduler::Outcome},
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
    sync::Mutex,
};

/// Two of them fit into one statement, and three statements into one batch.
const PLAN_BYTES: u32 = 384 * 1024;
const PLANS_PER_BATCH: usize = 6;
/// The plans of the costliest queries.
const TOP_PLANS: usize = 24;
/// The busiest database of the first installation had 955 plans in an hour, which are 17 batches.
const USUAL_BATCHES: usize = 17;
/// The pools of the first installation's five databases.
const POOLS: [&str; 5] = ["west", "west", "north", "east", "east"];

fn at(time: &str) -> DateTime<Utc> {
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

/// Databases that have new plans every hour.
struct Shard {
    now: Mutex<DateTime<Utc>>,
    plans: usize,
    /// The first hour with any query history.
    first_hour: i64,
    slow: BTreeSet<String>,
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
            first_hour: 0,
            slow: BTreeSet::new(),
            captures: Mutex::default(),
            reads: Mutex::default(),
            gate: SourceGate::default(),
        }
    }

    fn versions(&self, connection: &str, hour: &str) -> Vec<MissingBody> {
        (0..self.plans)
            .map(|index| {
                let native_id = format!("{hour}-{index}");
                let identity = digest(format!("{connection} {native_id}").as_bytes());
                let version = BodyVersion {
                    kind: BodyKind::Plan,
                    native_id,
                    digest: identity.clone(),
                    identity,
                    source_bytes: PLAN_BYTES,
                };
                MissingBody { version, priority: index < TOP_PLANS }
            })
            .collect()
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
    async fn close(&mut self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
}

#[async_trait]
impl FleetBackend<BuiltinCaptureFiles> for Shard {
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
    async fn discover(
        &self,
        connection: &str,
        request: &IntervalDiscoveryRequest,
        _: FleetSourceAdmission,
    ) -> FleetMetadataResult<IntervalDiscoveryPage> {
        let (from, until) = request.bounds()?;
        let intervals = (self.first_hour..24)
            .map(|hour| at("00:00:00") + TimeDelta::hours(hour))
            .filter(|start| *start + TimeDelta::hours(1) > from && *start + TimeDelta::hours(1) <= until)
            .map(|start| TelemetryInterval {
                native_id: start.format("%H").to_string(),
                from: start.to_rfc3339(),
                until: (start + TimeDelta::hours(1)).to_rfc3339(),
            })
            .collect();
        Ok(IntervalDiscoveryPage {
            partition: SourcePartition::Target,
            database: database(connection),
            source: "query_store".into(),
            observed_at: request.until.clone(),
            metadata_from: None,
            intervals,
            next_cursor: None,
        })
    }
    async fn definitions(
        &self,
        _: &str,
        request: &BodyRequest,
        _: FleetSourceAdmission,
    ) -> FleetMetadataResult<BodyBatch> {
        let ids = request.versions.iter().map(|version| version.native_id.clone()).collect::<Vec<_>>();
        let too_slow = ids.iter().any(|id| self.slow.contains(id));
        self.reads.lock().unwrap().push((ids, !too_slow));
        if too_slow {
            return Err(FleetMetadataFailure::quiescent(CollectionStop::TimedOut.error()));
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
        admission: FleetSourceAdmission,
    ) -> FleetCaptureOutcome<BuiltinCaptureFiles> {
        let now = *self.now.lock().unwrap();
        let CollectionSelection::QueryHistory { from, until } = &request.selection else {
            panic!("only histories are captured here")
        };
        let start = work::parse_time(from).unwrap();
        assert_eq!(work::parse_time(until).unwrap() - start, TimeDelta::hours(1), "every capture reads a whole hour");
        let hour =
            TelemetryInterval { native_id: start.format("%H").to_string(), from: from.clone(), until: until.clone() };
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
fn fleet(pools: &[&str]) -> FleetInventory {
    let mut fleet = inventory(ScheduledCollection::QueryHistory { lookback_seconds: 7_200, reconcile_seconds: 7_200 });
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

/// Run the fleet from `start` to `end`, as fast as this machine can. The reads take as long as measured ones.
async fn run(shard: &Shard, pools: &[&str], start: DateTime<Utc>, end: DateTime<Utc>) {
    let root = tempfile::tempdir().unwrap();
    let fleet = fleet(pools);
    let journal = FleetJournal::open(&root.path().join("state"), &fleet, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let mut storage = CaptureStorage::local(&mut outbox);
    let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
    let mut now = Duration::ZERO;
    let clock = |now: Duration| start + TimeDelta::from_std(now).unwrap();
    loop {
        now += scheduler.wait(now);
        if clock(now) >= end {
            return;
        }
        let Work::Scheduled(job) = scheduler.take(now).unwrap().expect("a read is due") else {
            panic!("nothing was enqueued")
        };
        if !matches!(job.schedule.collection, ScheduledCollection::QueryHistory { .. }) {
            now += Duration::from_secs(2);
            scheduler.finish(now, Outcome::Complete).unwrap();
            continue;
        }
        *shard.now.lock().unwrap() = clock(now);
        let cancellation = CancellationToken::new();
        let result =
            work::execute(&admitted(shard), &journal, &mut storage, &job, &cancellation, clock(now)).await.unwrap();
        let (seconds, cost) = match result.event.work {
            FleetWork::Capture => (10, ReadCost { statements: 12, cpu_ms: Some(1_900), ..Default::default() }),
            FleetWork::ReadDefinitions => (3, result.cost),
            _ => (1, result.cost),
        };
        now += Duration::from_secs(seconds);
        scheduler.finish_with_cost(now, result.outcome, cost).unwrap();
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
    // The counters alone, then the top queries, then everything but the slow plan.
    assert_eq!(missing[..3], [(TOP_PLANS, TOP_PLANS + 12), (1, 13), (1, 1)]);
    assert_eq!(captures[2].missing, shard.slow);
    let reads = shard.reads.lock().unwrap();
    let slow = reads.iter().filter(|(_, read)| !read).map(|(ids, _)| ids.len()).collect::<Vec<_>>();
    assert_eq!(slow[..3], [6, 1, 1], "a batch, the first of its plans, and once more after everything else");
}
