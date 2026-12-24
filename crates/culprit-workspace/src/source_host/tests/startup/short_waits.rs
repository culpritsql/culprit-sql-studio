//! Requests that waited a few milliseconds for a page in memory and had ended before anybody could ask again. The
//! collector is whole and reads through the installed SQL Server reader. Only the server's rows, the archive and the
//! warehouse are stand-ins.

use super::shard::{self, Archive, Samples, Warehouse, schedule};
use super::*;
use crate::ProviderConstructionPolicy;
use crate::registry::mssql::telemetry_routes::query_history::closing_hour::ClosingHour;
use chrono::{DateTime, TimeDelta, Utc};
use culprit_collector::clock;
use culprit_core::evidence::NativeRange;
use culprit_core::telemetry::{ExportedRecord, RecipeSelector};
use culprit_evidence::analytical::{catalog::LogicalCatalog, envelope::Envelope};
use culprit_evidence::delivery::recovery::{TypedRecoveryRecords, reopen};
use culprit_mssql::activity::reads::held::fixture::{awaiting_command, census_row};
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql::sql_parameter::SqlParameter;
use culprit_mssql_provider::native_test_support::scripted::{self, page_targets};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{CollectionTarget, RecipePurpose, TelemetryStream};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Mutex;

/// No waiting request of this database has a statement.
const SHOP: &str = "shop";
/// The other cases: a statement, no usable owner, and a session that goes on.
const STORE: &str = "store";
/// One request waits here, and it goes on waiting.
const KIOSK: &str = "kiosk";
/// The session that every waiting request names.
const NAMED: i64 = 55;
const FIRST: i64 = 101;
/// A request that already waited this long still waits when a follow-up asks for it. The others have ended.
const LASTING_MS: i64 = 5_000;
pub(super) const PAGES: [&str; 2] = ["7:1:4144", "7:1:5152"];
/// SQL that a customer wrote. Nobody asked the server for it.
const CUSTOMER_TEXT: &str = "UPDATE orders SET card = '4111-1111'";

/// The server's own clock is two hours ahead of UTC.
fn native(at: DateTime<Utc>) -> String {
    (at + TimeDelta::hours(2)).format("%Y-%m-%dT%H:%M:%S%.6f").to_string()
}

fn text(value: impl Into<String>) -> Val {
    Val::Text(value.into())
}

fn with(row: &NativeRow, extra: &[(&str, Val)]) -> NativeRow {
    let mut columns = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    columns.retain(|(name, _)| extra.iter().all(|(changed, _)| changed != name));
    columns.extend_from_slice(extra);
    NativeRow::of(&columns)
}

/// What the server says about the session that a request waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Owner {
    Login,
    Nobody,
    LoginUnknown,
    /// The session ID belongs to somebody else by now.
    EarlierLogin,
}

#[derive(Clone)]
pub(super) struct Wait {
    pub(super) session: i64,
    pub(super) kind: &'static str,
    pub(super) page: &'static str,
    /// How long it had waited at the first poll. A later request has a negative number.
    pub(super) ms: i64,
    pub(super) has_statement: bool,
    pub(super) owner: Owner,
}

/// Twelve requests want to change the first page and one wants to read it. For the second page it is six and two.
fn short_waits() -> Vec<Wait> {
    let [first, second] = PAGES;
    let groups = [
        ("PAGELATCH_EX", first, 12, 106),
        ("PAGELATCH_SH", first, 1, 111),
        ("PAGELATCH_EX", second, 6, 6),
        ("PAGELATCH_SH", second, 2, 10),
    ];
    let waits = groups.into_iter().flat_map(|(kind, page, count, least)| {
        let wait = Wait { session: 0, kind, page, ms: least, has_statement: false, owner: Owner::Login };
        (0..count).map(move |index| Wait { ms: least + index % 6, ..wait.clone() })
    });
    waits.enumerate().map(|(index, wait)| Wait { session: FIRST + index as i64, ..wait }).collect()
}

/// What the scripted server answers, and what it was asked.
pub(super) struct Server {
    database: String,
    since: DateTime<Utc>,
    /// One census each. Later ones find nobody waiting.
    waits: Vec<Vec<Wait>>,
    first_census: Option<DateTime<Utc>>,
    pub(super) censuses: usize,
    /// With it, every census finds requests that have only just begun to wait.
    pub(super) hour: Option<ClosingHour>,
    /// The rest of what a follow-up reads about a request that still waits.
    followup: VecDeque<Vec<NativeRow>>,
    statements: Vec<(String, usize)>,
}

impl Server {
    pub(super) fn new(database: &str, waits: Vec<Vec<Wait>>) -> Self {
        let since = clock::now() - TimeDelta::hours(1);
        let (followup, statements) = (VecDeque::new(), vec![]);
        Self {
            database: database.into(),
            since,
            waits,
            first_census: None,
            censuses: 0,
            hour: None,
            followup,
            statements,
        }
    }

    fn row(&self, row: &NativeRow, now: DateTime<Utc>) -> NativeRow {
        let mut changed = vec![
            ("observed_at", text(now.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string())),
            ("native_observed_at", text(native(now))),
            ("session_generation", text(native(self.since))),
            ("last_request_start", text(native(self.since))),
            ("last_request_end", text(native(self.since))),
        ];
        let has = |name: &str| row.columns().any(|(column, _)| column == name);
        for name in ["database_name", "catalog_database_name", "session_database", "session_database_name"] {
            if has(name) {
                changed.push((name, text(self.database.as_str())));
            }
        }
        if has("sample_at") {
            changed.push(("sample_at", text(now.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string())));
        }
        for name in ["incarnation", "physical_incarnation", "database_file_guid"] {
            if has(name) {
                changed.push((name, text(format!("{name} of {}", self.database))));
            }
        }
        with(row, &changed)
    }

    fn waiting(&self, wait: &Wait, now: DateTime<Utc>) -> NativeRow {
        let request = census_row(wait.session, Some(0), "Running");
        let request = if wait.has_statement {
            with(&request, &[("query_hash", text(format!("{:016X}", wait.session)))])
        } else {
            awaiting_command(&request)
        };
        let began = self.first_census.unwrap() - TimeDelta::milliseconds(wait.ms);
        let ms = Val::Int((now - began).num_milliseconds());
        let began = text(native(began));
        let (owner, login) = match wait.owner {
            Owner::Login => (NAMED, Some(self.since)),
            Owner::Nobody => (0, None),
            Owner::LoginUnknown => (NAMED, None),
            Owner::EarlierLogin => (NAMED, Some(self.since - TimeDelta::hours(1))),
        };
        with(
            &self.row(&request, now),
            &[
                ("request_generation", began.clone()),
                ("transaction_start", began),
                ("elapsed_ms", ms.clone()),
                ("wait_type", text(wait.kind)),
                ("wait_resource", text(wait.page)),
                ("wait_ms", ms),
                ("blocking_session_id", Val::Int(owner)),
                ("blocker_generation", login.map_or(Val::Null, |login| text(native(login)))),
                ("payload", text(CUSTOMER_TEXT)),
            ],
        )
    }

    /// The number of parameters tells the statements apart.
    fn answer(&mut self, sql: &str, parameters: &[SqlParameter]) -> Vec<NativeRow> {
        let now = clock::now();
        self.statements.push((sql.into(), parameters.len()));
        if let Some(rows) = self.followup.pop_front() {
            return rows.iter().map(|row| self.row(row, now)).collect();
        }
        if let Some(rows) = self.hour.as_ref().and_then(|hour| hour.answer(sql, parameters, now)) {
            return rows;
        }
        let context = self.row(&scripted::database_context(5), now);
        match parameters.len() {
            0 => vec![self.row(&scripted::azure_metadata(), now)],
            1 => vec![with(
                &context,
                &[
                    ("page_info_available", Val::Int(1)),
                    ("page_permission", Val::Int(1)),
                    ("task_visibility", Val::Bool(true)),
                ],
            )],
            2 => {
                if self.hour.is_some() {
                    self.first_census = None;
                }
                self.first_census.get_or_insert(now);
                let waits = self.waits.get(self.censuses).map_or(&[][..], Vec::as_slice);
                let named = self.row(&census_row(NAMED, None, "Sleeping"), now);
                self.censuses += 1;
                waits.iter().map(|wait| self.waiting(wait, now)).chain([named]).collect()
            }
            3 => {
                let [_, SqlParameter::Integer(session), _] = parameters else { panic!("{parameters:?}") };
                let last =
                    self.waits.get(self.censuses - 1).into_iter().flatten().find(|wait| wait.session == *session);
                let Some(wait) = last.filter(|wait| wait.ms >= LASTING_MS) else {
                    return vec![with(&context, &[("session_id", Val::Null)])];
                };
                let waiting = self.waiting(wait, now);
                let columns = waiting.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
                let row = with(&page_targets::page_wait(wait.session, wait.kind, wait.page), &columns);
                let mut replies = page_targets::coordinator_replies(vec![row]).into_iter().map(|rows| rows.unwrap());
                let focused = replies.nth(2).unwrap();
                self.followup = replies.collect();
                focused
            }
            _ => panic!("nobody expected {sql}"),
        }
    }

    /// How often somebody asked for the counters of the hour.
    pub(super) fn reads_of_the_hour(&self) -> usize {
        self.statements.iter().filter(|(sql, _)| ClosingHour::is_counted_by(sql)).count()
    }

    pub(super) fn asked(&self, parameters: usize) -> usize {
        self.statements.iter().filter(|(_, count)| *count == parameters).count()
    }
}

type Servers = Arc<Mutex<BTreeMap<String, Server>>>;

/// The installed SQL Server reader with its own recipes and safety rules. Of the baseline it has the activity poll, and
/// Query Store if a server has an hour of it.
fn installed(servers: &Servers) -> ProviderRegistration {
    let hour = servers.lock().unwrap().values().any(|server| server.hour.is_some());
    use crate::registry::mssql::{builtin_safety, recipes};
    let polled = move |selector: &RecipeSelector| match selector {
        RecipeSelector::Collection(TelemetryCollection::Activity) => true,
        RecipeSelector::Collection(TelemetryCollection::QueryHistory) => hour,
        _ => false,
    };
    let mut declared = recipes::declarations();
    declared.retain(|recipe| recipe.purpose != RecipePurpose::Baseline || polled(&recipe.selector));
    let servers = servers.clone();
    let factory = move |connection: &culprit_protocol::connection::ConnectionSpec, _: crate::ProviderReadContext| {
        let (servers, database) = (servers.clone(), connection.database.clone().unwrap());
        let answer: scripted::ScanHandler = Arc::new(move |sql, parameters, _| {
            (Ok(servers.lock().unwrap().get_mut(&database).unwrap().answer(sql, parameters)), None)
        });
        Ok(crate::registry::bind_mssql(scripted::scan_provider("fixture.invalid", 1433, answer)?))
    };
    let construction = ProviderConstructionPolicy::DeferredNativeWork;
    ProviderRegistration::new(engine_ids::MSSQL, Arc::new(factory), construction, declared)
        .unwrap()
        .with_builtin_safety(culprit_mssql_provider::component_version(), Arc::new(builtin_safety::verify))
        .unwrap()
        .with_profile_selectors(recipes::profile_selectors().into_iter().filter(polled).collect())
        .unwrap()
}

/// A row as the warehouse gets it, by the names of its columns.
pub(super) type Row = Map<String, Value>;

pub(super) fn string<'a>(row: &'a Row, column: &str) -> &'a str {
    row[column].as_str().unwrap()
}

/// The warehouse keeps lists and objects as text.
pub(super) fn parsed(row: &Row, column: &str) -> Value {
    serde_json::from_str(string(row, column)).unwrap()
}

pub(super) struct Collector {
    pub(super) config: CollectorConfig,
    pub(super) runtime: CollectorRuntime,
    pub(super) local: OpenAdapters<Workspace>,
    pub(super) servers: Servers,
    pub(super) warehouse: Warehouse,
    log: Samples,
    _root: tempfile::TempDir,
}

impl Collector {
    async fn new(servers: Vec<Server>) -> Self {
        Self::with(servers.into_iter().map(|server| (server, "west")).collect(), None).await
    }

    /// Each server with its pool. The warehouse can batch, for the first time and be done after the second.
    pub(super) async fn with(servers: Vec<(Server, &str)>, batching: Option<(Duration, Duration)>) -> Self {
        let (root, archive) = (tempfile::tempdir().unwrap(), Archive::default());
        let databases = servers.iter().map(|(server, pool)| (server.database.as_str(), *pool)).collect::<Vec<_>>();
        let placeholder = schedule("activity", 60, ScheduledCollection::Activity { policy: ActivityPolicy::default() });
        let mut config = shard::config(root.path(), &databases, &[placeholder]);
        // The policy that a new collector has, not a schedule of this test.
        config.inventory.targets.iter_mut().for_each(|target| target.schedules.clear());
        config.monitoring = MonitoringPolicy::default();
        culprit_admission::durable_fs::skip_the_disk();
        let servers = servers.into_iter().map(|(server, _)| (server.database.clone(), server)).collect();
        let (servers, mut warehouse) = (Arc::new(Mutex::new(servers)), Warehouse::at(root.path()));
        if let Some((window, ingestion)) = batching {
            let TargetConfig::Adx(culprit_store_adx::write::WriteOptions { delivery, .. }) = &mut config.target else {
                panic!("the fixture delivers to ADX")
            };
            delivery.batching_window_seconds = Some(window.as_secs().try_into().unwrap());
            warehouse = warehouse.with_windows(window, ingestion);
        }
        let runtime = CollectorRuntime::empty(Arc::new(culprit_portable_roster::builtin_roster()))
            .with_recovery_provider(Arc::new(ExternalRecovery::new(archive)))
            .unwrap()
            .with_provider(engine_ids::MSSQL, installed(&servers))
            .unwrap()
            .with_credentials(Arc::new(super::collection::LocalProfiles::slow_warehouse(Duration::from_secs(20))))
            .unwrap()
            .with_sink(warehouse.sink());
        let local = ConfiguredAdapters::new(&config, SourceMode::DeliveryOnly, &runtime)
            .unwrap()
            .open(RecoveryStart::Initialize)
            .await
            .unwrap();
        Self { config, runtime, local, servers, warehouse, log: Samples::default(), _root: root }
    }

    /// Stops as soon as the collector has this many polls of every database.
    async fn polls(&self, times: usize) {
        let answered = || self.servers.lock().unwrap().values().all(|server| server.censuses >= times);
        let accepted = || self.log.taken.lock().unwrap().values().map(Vec::len).sum::<usize>();
        let script = async {
            while !answered() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let before = accepted();
            while accepted() == before {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        shard::during(&self.runtime, &self.config, &self.log, script).await;
    }

    async fn delivers_the_rest(&self) {
        shard::everything_is_delivered(&self.runtime, &self.config, &self.log).await;
    }

    /// The captures that are still on the collector's own disk.
    pub(super) async fn local_copies(&self) -> BTreeSet<String> {
        let state = self.config.state.join("outbox");
        let kept = Outbox::inspect(&state, 100, None).await.unwrap();
        assert_eq!(kept.next_cursor, None);
        kept.entries.into_iter().map(|entry| entry.capture.observation_id).collect()
    }

    /// What the warehouse gets, read back from the archive.
    pub(super) async fn delivered(&self) -> Delivered {
        let catalog = LogicalCatalog::new().unwrap();
        let mut delivered = Delivered::default();
        for range in self.local.recovery.committed_ranges().await.unwrap() {
            let range = reopen::<NativeRange>(&*self.local.recovery, &range.range_id).await.unwrap();
            for batch in &range.manifest().batches {
                let rows = match batch.stream {
                    TelemetryStream::ActivityObservations => &mut delivered.activity,
                    TelemetryStream::DerivedIncidents => &mut delivered.incidents,
                    TelemetryStream::QueryRuntime => &mut delivered.runtime,
                    TelemetryStream::QueryWaits => &mut delivered.waited,
                    _ => continue,
                };
                let CollectionTarget::Database(database) = &range.manifest().source.target else { panic!() };
                let (schema, mut ordinal) = (catalog.get(batch.stream).unwrap(), 0);
                let envelope = Envelope::committed(&range, &batch.batch_id).unwrap();
                let archive = &*self.local.recovery;
                let mut records = TypedRecoveryRecords::<ExportedRecord>::open(archive, batch).await.unwrap();
                while let Some(record) = records.next().await.unwrap() {
                    ordinal += 1;
                    let row = schema.project(&envelope.input(ordinal, &record).unwrap()).unwrap();
                    let mut row: Row = serde_json::from_slice(&schema.encode(&row).unwrap()).unwrap();
                    // The warehouse has the name in the list of ranges.
                    row.insert("Database".into(), database.database.clone().into());
                    rows.push(row);
                }
            }
        }
        delivered
    }
}

#[derive(Default)]
pub(super) struct Delivered {
    activity: Vec<Row>,
    incidents: Vec<Row>,
    pub(super) runtime: Vec<Row>,
    pub(super) waited: Vec<Row>,
}

impl Delivered {
    fn waits(&self, database: &str) -> Vec<&Row> {
        let waits = self.activity.iter().filter(|row| row["WaitType"].is_string());
        waits.filter(|row| string(row, "NativeDatabase") == database).collect()
    }

    /// The named session, as the same poll saw it.
    fn sleeping(&self, waiting: &Row) -> &Row {
        let same = |row: &&Row| {
            row["ObservationId"] == waiting["ObservationId"] && string(row, "SessionId") == NAMED.to_string()
        };
        self.activity.iter().find(same).unwrap()
    }

    /// Every revision of every page wait, in order. A request that lasts gets other incidents too.
    pub(super) fn incidents(&self, database: &str) -> BTreeMap<&str, Vec<&Row>> {
        let mut incidents = BTreeMap::<_, Vec<_>>::new();
        for row in self.incidents.iter().filter(|row| string(row, "ConnectionAlias") == database) {
            if string(row, "Title").starts_with("Page-wait") {
                incidents.entry(string(row, "EpisodeId")).or_default().push(row);
            }
        }
        for revisions in incidents.values_mut() {
            revisions.sort_by_key(|row| string(row, "Revision").parse::<u32>().unwrap());
        }
        incidents
    }

    /// The recorded wait that this revision names as affected. The same columns have to agree as in the warehouse.
    fn affected(&self, revision: &Row) -> Option<&Row> {
        let affected = parsed(revision, "AffectedQueries");
        let [query] = affected.as_array().unwrap().as_slice() else {
            assert!(affected.as_array().unwrap().is_empty(), "{affected}");
            return None;
        };
        let [link] = query["evidence"].as_array().unwrap().as_slice() else { panic!("{query}") };
        assert_eq!(link["stream"], "activity-observations");
        let (capture, manifest) = (&link["capture"], &link["manifest_sha256"]);
        let inputs = parsed(revision, "InputReferences");
        let received = |input: &Value| {
            let input = &input["capture"];
            (&input["capture"], &input["manifest_sha256"], &input["source_scope_id"])
                == (capture, manifest, &link["source_scope_id"])
        };
        assert!(inputs.as_array().unwrap().iter().any(received), "the analysis hasn't read what it links to");
        let mut linked = self.activity.iter().filter(|row| {
            row["ObservationId"] == capture["observation_id"]
                && row["BatchId"] == link["batch_id"]
                && row["RecordId"] == link["record_id"]
                && row["RowOrdinal"].as_u64().unwrap() == link["row_ordinal"].as_u64().unwrap() + 1
                && row["NativePayloadDigest"] == link["payload_sha256"]
                && row["SourceId"] == link["source_scope_id"]
                && row["RepresentationVersion"] == link["representation_version"]
        });
        let row = linked.next().expect("no delivered row is behind this link");
        assert!(linked.next().is_none());
        Some(row)
    }
}

/// What a delivered row says about a wait.
pub(super) struct Recorded {
    pub(super) session: String,
    kind: String,
    page: String,
    named: Option<(String, Option<String>)>,
    has_statement: bool,
}

impl Recorded {
    pub(super) fn of(row: &Row) -> Self {
        let (pages, named) = (parsed(row, "WaitResources"), parsed(row, "WaitOwners"));
        let [page] = pages.as_array().unwrap().as_slice() else { panic!("{pages}") };
        assert_eq!(page["kind"], "memory-page");
        let text = |value: &Value| value.as_str().map(str::to_owned);
        Self {
            session: string(row, "SessionId").into(),
            kind: string(row, "WaitType").into(),
            page: text(&page["native"]["id"]).unwrap(),
            named: named
                .as_array()
                .unwrap()
                .first()
                .map(|named| (text(&named["id"]).unwrap(), text(&named["generation"]))),
            has_statement: row["StatementIdentity"].is_string() && row["QueryHash"].is_string(),
        }
    }
}

/// One unbroken chain that ended, with the affected request behind every revision and nobody to blame.
pub(super) fn settled<'a>(delivered: &'a Delivered, revisions: &[&Row]) -> &'a Row {
    let mut previous = Value::Null;
    let mut waited = None;
    for (index, revision) in revisions.iter().enumerate() {
        assert_eq!(string(revision, "Revision"), (index + 1).to_string());
        assert_eq!(revision["PreviousRevision"], previous);
        previous = revision["Revision"].clone();
        let affected = delivered.affected(revision).expect("a revision names nobody");
        assert_eq!(*waited.get_or_insert(affected), affected, "the affected request changed");
        assert_eq!(string(revision, "AttributionStatus"), "unestablished");
        assert_eq!((parsed(revision, "CulpritQueries"), parsed(revision, "CandidateQueries")), (json!([]), json!([])));
        assert!(!string(revision, "Details").contains("were not retained locally"));
    }
    assert_eq!(string(revisions.last().unwrap(), "Lifecycle"), "resolved");
    waited.unwrap()
}

/// One wait for each way in which the server can name the owner. By the second poll, the first session runs another
/// request, which waits for another page.
fn other_waits() -> Vec<Vec<Wait>> {
    let wait = Wait { ms: 7, ..short_waits().remove(0) };
    let next = Wait { session: 201, page: PAGES[1], ms: -30_000, ..wait.clone() };
    let first = vec![
        Wait { session: 201, has_statement: true, ..wait.clone() },
        Wait { session: 202, owner: Owner::Nobody, ..wait.clone() },
        Wait { session: 203, owner: Owner::LoginUnknown, has_statement: true, ..wait.clone() },
        Wait { session: 204, owner: Owner::EarlierLogin, ..wait },
    ];
    vec![first, vec![next]]
}

/// What the last revision says about the session that this request waited for.
fn owner_sentence(owner: Owner, named: Option<&str>) -> String {
    let named = named.map(|login| {
        format!(
            "SQL Server named session {NAMED}, which had logged in at {login} on the server's clock, as the one this \
             request waited for. That does not show that the session caused the wait. "
        )
    });
    match owner {
        Owner::Login => named.unwrap() + "The original Activity frame at ",
        Owner::EarlierLogin => {
            named.unwrap() + "A generation-qualified reported blocking session has no matching context"
        }
        Owner::LoginUnknown => "A reported blocking session has no native generation".into(),
        Owner::Nobody => "SQL Server named no session as the holder of this page when the wait was recorded".into(),
    }
}

#[tokio::test(start_paused = true)]
async fn a_short_page_wait_keeps_its_evidence_until_its_last_revision_is_delivered() {
    let lasting = vec![Wait { ms: 2 * LASTING_MS, ..short_waits().remove(0) }];
    let all = [(SHOP, vec![short_waits()]), (STORE, other_waits()), (KIOSK, vec![lasting; 3])];
    let all = BTreeMap::from(all);
    let servers = all.iter().map(|(database, waits)| Server::new(database, waits.clone())).collect();
    let collector = Collector::new(servers).await;

    // The warehouse is away, and the process stops while every incident is still open. Then the waits end.
    collector.warehouse.answers(false);
    collector.polls(1).await;
    let before = collector.delivered().await;
    let original = string(before.waits(SHOP)[0], "ObservationId").to_owned();
    let ended = |revisions: &Vec<&Row>| string(revisions.last().unwrap(), "Lifecycle") == "resolved";
    assert!(!all.keys().any(|database| before.incidents(database).values().any(ended)));
    assert!(collector.local_copies().await.contains(&original), "no incident has its last revision yet");

    collector.warehouse.answers(true);
    collector.polls(4).await;
    collector.delivers_the_rest().await;
    assert!(!collector.local_copies().await.contains(&original), "the local copy has to leave in the end");
    let after = collector.delivered().await;

    for (database, waits) in &all {
        let incidents = after.incidents(database);
        for (id, revisions) in before.incidents(database) {
            assert_eq!(incidents[id][..revisions.len()], revisions, "a restart changes neither the ID nor its history");
        }
        let expected = waits.iter().flatten().map(|wait| ((wait.session.to_string(), wait.page.to_owned()), wait));
        let expected = expected.collect::<BTreeMap<_, _>>();
        let mut affected = BTreeMap::new();
        for revisions in incidents.values() {
            let row = settled(&after, revisions);
            let recorded = Recorded::of(row);
            let request = (recorded.session.clone(), recorded.page.clone());
            assert!(affected.insert(request, (recorded, row, *revisions.last().unwrap())).is_none());
        }
        assert!(affected.keys().eq(expected.keys()), "one incident for each request");
        for (request, wait) in expected {
            let (recorded, row, last) = affected.remove(&request).unwrap();
            assert_eq!((recorded.kind.as_str(), recorded.has_statement), (wait.kind, wait.has_statement));
            let sleeping = after.sleeping(row);
            assert!(sleeping["RequestId"].is_null(), "the named session runs nothing");
            let login = string(sleeping, "SessionGeneration");
            let named = match (wait.owner, &recorded.named) {
                (Owner::Nobody, None) => None,
                (Owner::LoginUnknown, Some((session, None))) if *session == NAMED.to_string() => None,
                (Owner::Login, Some((session, Some(named)))) if *session == NAMED.to_string() && named == login => {
                    Some(login)
                }
                (Owner::EarlierLogin, Some((session, Some(named))))
                    if *session == NAMED.to_string() && named != login =>
                {
                    Some(named.as_str())
                }
                other => panic!("{other:?}"),
            };

            let mechanism = string(last, "Mechanism");
            assert!(mechanism.contains(&owner_sentence(wait.owner, named)), "{mechanism}");
            assert_eq!(mechanism.contains("SQL Server showed no active statement"), !wait.has_statement, "{mechanism}");
            if wait.ms >= LASTING_MS {
                assert!(mechanism.contains("The current catalog mapped the page to dbo.orders"), "{mechanism}");
                assert!(!mechanism.contains("cause is unknown"), "a follow-up has looked at it: {mechanism}");
                continue;
            }
            let victim = string(last, "VictimSummary");
            let waited = format!("{} ms", wait.ms);
            let waited = if wait.ms < 0 { victim.split(' ').nth(3).unwrap().to_owned() + " s" } else { waited };
            let (session, page) = &request;
            assert_eq!(victim, format!("Session {session} waited {waited} for page {page} in memory ({}).", wait.kind));
            let unknown = "The wait had ended before a follow-up could look at it, so its cause is unknown.";
            assert!(mechanism.ends_with(unknown), "{mechanism}");
            assert_eq!(
                string(last, "DeveloperAction"),
                "There is no known cause to fix. If requests wait for this page again, compare what they run at that time."
            );
            let reasons = &parsed(last, "Details")["entry"]["reasons"];
            assert_eq!(
                reasons[0],
                "What this follow-up asks about was no longer there: it had ended, or the server had dropped its record."
            );
        }
    }
    let groups = after.waits(SHOP).into_iter().fold(BTreeMap::<_, usize>::new(), |mut groups, row| {
        let recorded = Recorded::of(row);
        *groups.entry((recorded.page, recorded.kind)).or_default() += 1;
        groups
    });
    let group = |page: usize, kind: &str, count| ((PAGES[page].to_owned(), kind.to_owned()), count);
    let [change, read] = ["PAGELATCH_EX", "PAGELATCH_SH"];
    let expected = [group(0, change, 12), group(0, read, 1), group(1, change, 6), group(1, read, 2)];
    assert_eq!(groups, BTreeMap::from(expected));
    let everything = format!("{:?}", (&after.activity, &after.incidents));
    for words in ["UPDATE orders", "4111-1111"] {
        assert!(CUSTOMER_TEXT.contains(words) && !everything.contains(words), "nobody asked for the statement");
    }

    // However many requests wait, one poll sends the same four statements, and one follow-up its five.
    let servers = collector.servers.lock().unwrap();
    let poll = |database: &str| servers[database].statements[..4].to_vec();
    assert_eq!(poll(SHOP), poll(STORE));
    for server in [&servers[SHOP], &servers[STORE]] {
        assert_eq!(server.statements.len(), 4 * server.asked(2) + 5 * server.asked(3));
    }
}
