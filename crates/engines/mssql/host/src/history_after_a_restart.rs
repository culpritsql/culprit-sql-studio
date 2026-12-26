//! After a restart the costliest queries still come first, with their texts and with every plan. Here the real reader
//! of Query Store ranks them, and the test ranks them again from the workload itself.
mod server;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};
use culprit_admission::SourceGate;
use culprit_core::{
    facts::mssql::QueryStoreHistoryBinding,
    telemetry::{
        BuiltinCaptureFiles, CollectionManifest, CollectionRequest, CollectionSelection, ExportedRecord,
        FleetInventory, FleetSchedule, ScheduledCollection, TelemetryRecord, TelemetrySource,
    },
};
use culprit_model::{
    DatabaseIdentity, Result, TelemetryInterval,
    plan::{DefinitionPayload, PayloadUnavailable, digest},
};
use culprit_mssql::{
    database_identity::acquisition::DatabaseAcquisition,
    query_store::{
        history::{HistoryMetadata, HistoryPage, HistoryRecheck, HistoryRow},
        reads::history::{HistoryRead, HistorySelection, read_bodies},
    },
};
use culprit_native_collector::collector::{
    capture::{CaptureAdmission, SourceFactory, collect_diagnosed, test_capture_admission},
    fleet::{
        FleetBackend, FleetCaptureOutcome, FleetMetadataFailure, FleetMetadataResult, FleetSourceAdmission,
        UnsettledReads,
        test_support::simulation::{Simulated, at, fleet, simulate},
    },
    outbox::{Outbox, UnsettledCapture},
};
use culprit_protocol::{
    CollectionStatus, SourceDomain, SourcePartition, SourceShutdown, SourceWorkState, TelemetryStream,
    collector_fleet::{IntervalDiscoveryPage, IntervalDiscoveryRequest},
    lost_read::ReadEnd,
    query_definitions::hydration::{BodyBatch, BodyKind, BodyRequest},
    read_metrics::ReadCost,
};
use culprit_read::{HistorySource, NativeHistoryCapture};
use server::{Absent, Database, Session, interval_id};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::{Arc, Mutex},
};
use tokio_util::sync::CancellationToken;

const HOST: &str = "loopback.invalid";
const TOP: usize = 20;

struct Reader(HistoryRead<Session>);

#[async_trait]
impl NativeHistoryCapture for Reader {
    type Header = HistoryMetadata;
    type Row = HistoryRow;
    type Completion = HistoryRecheck;
    type Work = <BuiltinCaptureFiles as SourceDomain>::ReadMetrics;

    async fn observe(&mut self) -> Result<HistoryMetadata> {
        self.0.observe().await
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<HistoryPage> {
        self.0.read_page(stream, cursor).await
    }
    async fn recheck(&mut self) -> Result<HistoryRecheck> {
        self.0.recheck().await
    }
    fn query_count(&self) -> u32 {
        self.0.session().queries
    }
    fn read_metrics(&self) -> Option<Self::Work> {
        None
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        self.0.close().await
    }
}

struct OneSource(Mutex<Option<Box<TelemetrySource>>>);

#[async_trait]
impl SourceFactory<BuiltinCaptureFiles> for OneSource {
    fn capture_admission(&self) -> Arc<dyn CaptureAdmission<BuiltinCaptureFiles>> {
        test_capture_admission()
    }
    async fn open(&self, _: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        Ok(self.0.lock().unwrap().take().expect("one capture opens its source once"))
    }
}

/// A definition by its kind and number.
type Definition = (BodyKind, i64);

/// One capture as the collector delivers it, and how many bodies had been asked for before it.
struct Capture {
    at: DateTime<Utc>,
    hour: i64,
    complete: bool,
    records: Vec<ExportedRecord>,
    bodies_before: usize,
}

#[derive(Default)]
struct Seen {
    captures: Vec<Capture>,
    /// Every body that a read asked for, in order, and when.
    bodies: Vec<(DateTime<Utc>, Definition)>,
    /// Every body that arrived.
    received: Vec<Definition>,
    polls: Vec<DateTime<Utc>>,
}

struct Shard {
    now: Mutex<DateTime<Utc>>,
    databases: BTreeMap<String, Arc<Database>>,
    /// The next captures of this database break off.
    breaks: Mutex<BTreeMap<String, u32>>,
    seen: Mutex<BTreeMap<String, Seen>>,
    gate: SourceGate,
}

impl Shard {
    fn new(databases: impl IntoIterator<Item = Database>) -> Self {
        let databases = databases.into_iter().map(|database| (database.name.clone(), Arc::new(database)));
        Self {
            now: Mutex::new(at("00:00:00")),
            databases: databases.collect(),
            breaks: Mutex::default(),
            seen: Mutex::default(),
            gate: SourceGate::default(),
        }
    }

    fn session(&self, connection: &str) -> Session {
        let database = Arc::clone(&self.databases[connection]);
        Session { database, now: *self.now.lock().unwrap(), breaks: false, queries: 0 }
    }

    fn see(&self, connection: &str, note: impl FnOnce(&mut Seen)) {
        note(self.seen.lock().unwrap().entry(connection.into()).or_default());
    }

    async fn identity(&self, connection: &str) -> DatabaseIdentity {
        let acquisition = DatabaseAcquisition::read(&mut self.session(connection), HOST, 1433).await.unwrap();
        acquisition.target().database().unwrap().clone()
    }
}

impl Simulated for Shard {
    fn set_clock(&self, now: DateTime<Utc>) {
        *self.now.lock().unwrap() = now;
    }
    fn polled(&self, connection: &str, at: DateTime<Utc>) {
        self.see(connection, |seen| seen.polls.push(at));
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
        // Nothing ran before nine o'clock.
        let intervals = (9..24)
            .map(|hour| at("00:00:00") + TimeDelta::hours(hour))
            .filter(|start| *start + TimeDelta::hours(1) > from && *start + TimeDelta::hours(1) <= until)
            .map(|start| TelemetryInterval {
                native_id: interval_id(&start.to_rfc3339()).to_string(),
                from: start.to_rfc3339(),
                until: (start + TimeDelta::hours(1)).to_rfc3339(),
            })
            .collect::<Vec<_>>();
        assert!(request.cursor.is_none() && intervals.len() <= request.limit as usize);
        Ok(IntervalDiscoveryPage {
            partition: SourcePartition::Target,
            database: self.identity(connection).await,
            source: "query_store".into(),
            next_cursor: None,
            observed_at: self.now.lock().unwrap().to_rfc3339(),
            metadata_from: None,
            records: Some(true),
            intervals,
        })
    }
    async fn definitions(
        &self,
        connection: &str,
        request: &BodyRequest,
        _: FleetSourceAdmission<'_>,
    ) -> FleetMetadataResult<BodyBatch> {
        let now = *self.now.lock().unwrap();
        let asked = request.versions.iter().map(|version| (now, (version.kind, version.native_id.parse().unwrap())));
        self.see(connection, |seen| seen.bodies.extend(asked));
        let reads = read_bodies(&mut self.session(connection), HOST, 1433, request).await;
        let reads = reads.map_err(FleetMetadataFailure::quiescent)?;
        let received = reads.iter().filter(|read| read.observed.is_some());
        let received = received.map(|read| (read.requested.kind, read.requested.native_id.parse().unwrap()));
        self.see(connection, |seen| seen.received.extend(received));
        Ok(BodyBatch { reads, cost: ReadCost { statements: 3, cpu_ms: Some(110), ..Default::default() } })
    }
    async fn capture(
        &self,
        connection: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        admission: FleetSourceAdmission<'_>,
    ) -> FleetCaptureOutcome<BuiltinCaptureFiles> {
        let CollectionSelection::QueryHistory { from, until } = &request.selection else {
            panic!("only histories are captured here")
        };
        let hour = interval_id(from);
        let mut session = self.session(connection);
        if let Some(left) = self.breaks.lock().unwrap().get_mut(connection).filter(|left| **left > 0) {
            *left -= 1;
            session.breaks = true;
        }
        let selection = HistorySelection::new(from, until, request.budget.clone())
            .unwrap()
            .with_definitions(admission.definitions.expect("this source has versioned definitions"));
        let reader = Reader(HistoryRead::new(session, selection, HOST.into(), 1433));
        let source: Box<TelemetrySource> = Box::new(HistorySource::new(reader, QueryStoreHistoryBinding));
        let mut lease = outbox.reserve(connection, &request).await.unwrap();
        let (directory, id) = (lease.directory().to_owned(), lease.identity().clone());
        let source = OneSource(Mutex::new(Some(source)));
        let result = collect_diagnosed(&self.gate, &source, request, &directory, id, cancellation, Some(&mut lease));
        let result = result.await;
        let captured = |manifest: &CollectionManifest| {
            let lines = manifest.files.iter().map(|file| std::fs::read_to_string(directory.join(&file.file)).unwrap());
            let lines = lines.collect::<String>();
            lines.lines().map(|line| serde_json::from_str(line).unwrap()).collect::<Vec<ExportedRecord>>()
        };
        let complete = result.as_ref().is_ok_and(|capture| capture.manifest.status == CollectionStatus::Complete);
        let records = result.as_ref().map(|capture| captured(&capture.manifest)).unwrap_or_default();
        let at = *self.now.lock().unwrap();
        self.see(connection, |seen| {
            let bodies_before = seen.bodies.len();
            seen.captures.push(Capture { at, hour, complete, records, bodies_before });
        });
        lease.finish().await.unwrap();
        let (mut diagnostic, source_work) = (None, SourceWorkState::Quiescent);
        let result = result.map(|capture| {
            diagnostic = capture.diagnostic;
            capture.manifest
        });
        FleetCaptureOutcome { result, diagnostic, source_work, attempt: None }
    }
}

/// The union of the twenty costliest queries by total CPU, duration and logical reads, with all of their plans.
fn top_definitions(database: &Database) -> BTreeSet<Definition> {
    let mut top = BTreeSet::new();
    for metric in 0..3 {
        let mut totals = BTreeMap::<i64, i64>::new();
        for plan in &database.plans {
            *totals.entry(plan.query).or_default() += plan.executions * plan.costs[metric];
        }
        let mut totals = totals.into_iter().map(|(query, total)| (total, query)).collect::<Vec<_>>();
        totals.sort_unstable_by(|a, b| b.cmp(a));
        assert_ne!(totals[TOP - 1].0, totals[TOP].0, "the last place is not shared");
        top.extend(totals[..TOP].iter().map(|(_, query)| *query));
    }
    let plans = database.plans.iter().filter(|plan| top.contains(&plan.query));
    let plans = plans.map(|plan| (BodyKind::Plan, plan.id)).collect::<Vec<_>>();
    top.into_iter().map(|query| (BodyKind::Query, query)).chain(plans).collect()
}

fn all_definitions(database: &Database) -> BTreeSet<Definition> {
    let plans = database.plans.iter();
    plans.flat_map(|plan| [(BodyKind::Query, plan.query), (BodyKind::Plan, plan.id)]).collect()
}

/// The definitions that a capture has with their right text, and why it lacks the others.
fn payloads(
    database: &Database,
    capture: &Capture,
) -> (BTreeSet<Definition>, BTreeMap<Definition, PayloadUnavailable>) {
    let (mut available, mut lacking) = (BTreeSet::new(), BTreeMap::new());
    for row in &capture.records {
        let (definition, payload, text) = match &row.record {
            TelemetryRecord::QueryDefinition(row) => {
                let id = row.identity.query_id.parse().unwrap();
                ((BodyKind::Query, id), &row.sql, database.sql(id, "'?'"))
            }
            TelemetryRecord::PlanDefinition(row) => {
                let id = row.identity.plan_id.parse().unwrap();
                ((BodyKind::Plan, id), &row.plan, database.xml(id, "&apos;?&apos;"))
            }
            _ => continue,
        };
        match payload {
            DefinitionPayload::Available { text: found, sha256, .. } => {
                assert_eq!((found, sha256.to_string()), (&text, digest(text.as_bytes())), "the text without its value");
                assert!(available.insert(definition));
            }
            DefinitionPayload::Unavailable { reason } => assert!(lacking.insert(definition, *reason).is_none()),
        }
    }
    (available, lacking)
}

/// Executions and milliseconds of waits, when the latest row of each record counts.
fn totals<'a>(captures: impl IntoIterator<Item = &'a Capture>) -> (u64, u64) {
    let rows = captures.into_iter().flat_map(|capture| &capture.records);
    let latest = rows.map(|row| (row.record_id.as_deref(), &row.record)).collect::<BTreeMap<_, _>>();
    latest.into_values().fold((0, 0), |(executions, waited), record| match record {
        TelemetryRecord::QueryRuntime(row) => (executions + row.executions.get(), waited),
        TelemetryRecord::QueryWaits(row) => {
            (executions, waited + row.total.as_ref().and_then(|total| total.integer()).unwrap())
        }
        _ => (executions, waited),
    })
}

fn small_pages(pools: &[&str]) -> FleetInventory {
    let mut fleet = fleet(pools, (7_200, 7_200));
    // The counts of a plan can lie on two pages, and the top queries take several reads.
    let history =
        |schedule: &&mut FleetSchedule| matches!(schedule.collection, ScheduledCollection::QueryHistory { .. });
    for schedule in fleet.targets.iter_mut().flat_map(|target| &mut target.schedules).filter(history) {
        schedule.budget.page_rows = 24;
    }
    fleet
}

/// How long the collector is down.
const RESTART: TimeDelta = TimeDelta::minutes(3);

/// The collector stops at `stop` and starts again on the same store.
async fn run_with_a_restart(root: &Path, shard: &Shard, pools: &[&str], stop: DateTime<Utc>, end: DateTime<Utc>) {
    let fleet = small_pages(pools);
    simulate(root, &fleet, shard, at("10:01:00"), stop).await;
    simulate(root, &fleet, shard, stop + RESTART, end).await;
}

/// What the restart interrupted in one database.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Interrupted {
    NothingYet,
    AfterAFailedRead,
    AmidTheTopQueries,
    AmidTheRest,
    NothingLeft,
}

impl Seen {
    fn interrupted(&self, stop: DateTime<Utc>, top: usize, all: usize) -> Interrupted {
        let captures = self.captures.iter().filter(|capture| capture.at < stop).collect::<Vec<_>>();
        let bodies = self.bodies.iter().filter(|(at, _)| *at < stop).count();
        match captures.iter().any(|capture| capture.complete) {
            false if captures.is_empty() => Interrupted::NothingYet,
            false => Interrupted::AfterAFailedRead,
            true if bodies < top => Interrupted::AmidTheTopQueries,
            true if bodies < all => Interrupted::AmidTheRest,
            true => Interrupted::NothingLeft,
        }
    }

    fn asked(&self) -> Vec<Definition> {
        self.bodies.iter().map(|(_, definition)| *definition).collect()
    }

    fn complete(&self, hour: i64) -> Vec<&Capture> {
        self.captures.iter().filter(|capture| capture.hour == hour && capture.complete).collect()
    }
}

#[tokio::test]
async fn after_a_restart_the_top_queries_still_come_first_and_nothing_is_read_or_counted_twice() {
    let mut interrupted = BTreeSet::new();
    for stop in ["10:03:20", "10:06:00", "10:13:00"].map(at) {
        let shard = Shard::new((0..3).map(Database::generated));
        shard.breaks.lock().unwrap().insert("db2".into(), 1);
        let root = tempfile::tempdir().unwrap();
        run_with_a_restart(root.path(), &shard, &["west", "west", "north"], stop, at("11:08:00")).await;
        for (name, seen) in shard.seen.lock().unwrap().iter() {
            let database = &shard.databases[name];
            let (top, all) = (top_definitions(database), all_definitions(database));
            let case = format!("{name}, stopped at {stop}");
            assert!(top.len() > TOP && top.len() < all.len());
            interrupted.insert(seen.interrupted(stop, top.len(), all.len()));

            // Each body is asked for once, also in the next hour, and those of the top queries before the others.
            let asked = seen.asked();
            assert_eq!(asked.len(), all.len(), "{case}");
            assert_eq!(asked.iter().copied().collect::<BTreeSet<_>>(), all, "{case}");
            assert_eq!(asked[..top.len()].iter().copied().collect::<BTreeSet<_>>(), top, "{case}");
            // They are delivered before any other body is asked for.
            let (hour, next) = (seen.complete(9), seen.complete(10));
            let delivered = hour.iter().find(|capture| top.is_subset(&payloads(database, capture).0));
            assert_eq!(delivered.unwrap().bodies_before, top.len(), "{case}");

            let once = database.plans.iter().map(|plan| plan.executions as u64).sum::<u64>();
            assert!(hour.len() > 1, "{case}: the hour was read again");
            for hour in [&hour, &next] {
                assert_eq!(totals(hour[..1].iter().copied()), (once, once), "the first read, {case}");
                assert_eq!(totals(hour.iter().copied()), (once, once), "all reads, {case}");
            }
            for capture in [hour.last().unwrap(), &next[0]] {
                assert_eq!(payloads(database, capture), (all.clone(), BTreeMap::new()), "{case}");
            }

            // Nothing of this delays the counters of the next hour, or a poll by more than one read and all polls.
            assert!(next[0].at - at("11:00:00") < TimeDelta::minutes(5), "{case}");
            let (before, after) = seen.polls.split_at(seen.polls.partition_point(|at| *at < stop));
            for run in [before, after] {
                let gaps = run.windows(2).map(|polls| polls[1] - polls[0]);
                assert!(gaps.max().unwrap() <= TimeDelta::seconds(60 + 10 + 3 * 2), "{case}");
            }
        }
    }
    use Interrupted::*;
    assert_eq!(interrupted, [NothingYet, AfterAFailedRead, AmidTheTopQueries, AmidTheRest].into());
}

#[tokio::test]
async fn a_top_query_whose_body_is_unavailable_says_why_and_all_others_still_arrive() {
    let mut database = Database::generated(0);
    let (top, all) = (top_definitions(&database), all_definitions(&database));
    let mut plans = top.iter().filter(|(kind, _)| *kind == BodyKind::Plan);
    let mut queries = top.iter().filter(|(kind, _)| *kind == BodyKind::Query);
    let mut lacking = BTreeMap::new();
    for (absent, reason) in [
        (Absent::Restricted, PayloadUnavailable::Restricted),
        (Absent::Encrypted, PayloadUnavailable::Encrypted),
        (Absent::Oversized, PayloadUnavailable::Oversized),
        (Absent::Missing, PayloadUnavailable::Missing),
        (Absent::Evicted, PayloadUnavailable::NotCollected),
        (Absent::TooSlow, PayloadUnavailable::NotInTime),
    ] {
        let (plan, query) = (*plans.next().unwrap(), *queries.next().unwrap());
        database.absent_plans.insert(plan.1, absent);
        database.absent_queries.insert(query.1, absent);
        lacking.extend([(plan, reason), (query, reason)]);
    }
    let shard = Shard::new([database]);
    let root = tempfile::tempdir().unwrap();
    run_with_a_restart(root.path(), &shard, &["pool"], at("10:05:00"), at("11:30:00")).await;
    let seen = shard.seen.lock().unwrap();
    let (database, seen) = (&shard.databases["db0"], &seen["db0"]);
    assert_eq!(seen.interrupted(at("10:05:00"), top.len(), all.len()), Interrupted::AmidTheTopQueries);
    let (available, reasons) = payloads(database, seen.complete(9).last().unwrap());
    assert_eq!(reasons, lacking);
    assert_eq!(available, all.iter().filter(|definition| !lacking.contains_key(definition)).copied().collect());
    // What the server refuses is never asked for. A batch that ends too early asks again for the others in it, until
    // each has arrived once.
    let asked = seen.asked();
    for definition in &all {
        let refused = !matches!(
            lacking.get(definition),
            None | Some(PayloadUnavailable::NotCollected | PayloadUnavailable::NotInTime)
        );
        assert_eq!(asked.contains(definition), !refused, "{definition:?}");
        let received = seen.received.iter().filter(|received| *received == definition).count();
        assert_eq!(received, usize::from(!lacking.contains_key(definition)), "{definition:?}");
    }
    assert!(seen.complete(10)[0].at - at("11:00:00") < TimeDelta::minutes(5));
}
