//! The collector's own capture gets the answers of a server and keeps them, both as a schedule sends the read after its
//! approval and as somebody sends it who has none. Then the diagnosis has to open what the server has.
use super::{
    captures::{MysqlPageBinding, bind_mysql_frozen},
    recipe_catalog,
};
use crate::{
    replay::{captured, named_by},
    searched::is_searched_for_incidents,
};
use culprit_core::telemetry::{
    CollectionRequest, CollectionSelection, CounterIncidentInterval, DiagnosticEpisode, ExportedRecord,
    TelemetryRecord, TelemetrySource,
};
use culprit_model::{Engine, ErrorCode, Result, SharedResourceIdentity, SharedResourceKind};
use culprit_mysql_knowledge::{
    frozen_capture::FrozenCapture,
    instance,
    operational_history::OperationalChange,
    own_histories::MysqlChange,
    paged_capture::{MysqlPagedHeader, MysqlSettingsFrame, MysqlSnapshotRow},
    read_request::{ReadDeclaration, ReadKind},
    reads::{
        Flavor,
        capture::{
            galera::Galera,
            group_replication::GroupReplication,
            instance::{InstanceQuery, NativeFailures},
            paged::{EarlierDigests, PagedRead},
            profile::{CaptureHost, CaptureProfile, check_release},
            recipes::{DECLARED, DECLARED_READS},
            thread_pool::ThreadPool,
        },
        native::metadata::Metadata,
        session::{QueryRead, Rec, Scope, SessionHost, Target, Value},
        testing::{
            Read,
            server::{BUSY_APPLICATION, IDLE_SESSION, Moment, READS, Server, Troubles},
        },
    },
    resource_discovery::InstanceRead,
};
use culprit_native_collector::collector::analytical::test_support::native_capture::OwnedCaptures;
use culprit_portable_roster::{builtin_roster, engine_ids};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, CountedStatements, NativeReadContext, SnapshotRecheck, SnapshotRecord,
    SourcePartition, SourceShutdown, StatementObservation, list_parts::Took, read_metrics::ClientReadMetrics,
};
use culprit_read::{
    FrozenSource, LastRead, NativeFrozenCapture, NativePagedCapture, ReadBatch, ReadMetricsRecorder, ReadProgress,
    ReadTaskOutcome, SnapshotSource,
};
use std::{collections::BTreeSet, sync::Arc, time::Duration};

/// The oldest and the newest release that a read can have an approval for, and those between them whose cost was measured.
const VERSIONS: [&str; 7] = [
    "8.0.46",
    "8.4.13",
    "9.7.1",
    "10.6.28-MariaDB-ubu2204",
    "10.11.20-MariaDB-ubu2204",
    "11.8.9-MariaDB-ubu2404",
    "12.3.2-MariaDB-ubu2404",
];

#[derive(Clone, Copy)]
struct Host {
    server: Server,
    /// Whether the read has an approval.
    is_approved: bool,
}

impl CaptureProfile for Host {
    fn verify_metadata(&self, _: &Metadata) -> Result<()> {
        Ok(())
    }
    fn bind_native(&self, _: &NativeReadContext, _: Option<u64>) -> Result<()> {
        Ok(())
    }
    fn verify_final(&self, _: &NativeReadContext, _: Option<u64>) -> Result<()> {
        Ok(())
    }
}

impl CaptureHost for Host {
    fn profile(&self) -> Option<&dyn CaptureProfile> {
        self.is_approved.then_some(self)
    }
    fn check_profile(&self) -> Result<()> {
        Ok(())
    }
}

impl SessionHost for Host {
    type Reader = Read;

    fn target(&self) -> Target<'_> {
        Target { host: "db.example", port: 3306, database: Some("shop") }
    }
    fn owner(&self) -> Engine {
        builtin_roster().require(&engine_ids::MYSQL).unwrap()
    }
    fn flavor(&self) -> Flavor {
        self.server.flavor()
    }
    fn version(&self) -> Option<&str> {
        Some(self.server.version)
    }
    fn source_shutdown(&self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
    fn application(self: &Arc<Self>, _: Scope) -> Read {
        unreachable!("a read in pages has one session")
    }
    fn bounded(self: &Arc<Self>, _: CollectionBudget) -> Read {
        unreachable!("a read in pages has one session")
    }
}

/// Answers by the text of a statement, and counts it as the driver does.
struct Session {
    server: Server,
    sent: Read,
    accounts: ReadMetricsRecorder,
    at: Moment,
}

impl Session {
    fn new(host: &Host, read: u64) -> Self {
        let accounts = ReadMetricsRecorder::with_grammar(host.owner().grammar());
        Self { server: host.server, sent: Read::with(vec![]), accounts, at: Moment::of_read(read) }
    }
}

impl QueryRead for Session {
    fn connection_generation(&self) -> Option<u64> {
        self.sent.connection_generation()
    }
    async fn read(&mut self, sql: &str, parameters: Vec<Value>, limit: usize) -> Result<Vec<Rec>> {
        let answer = self.server.answer(sql, self.at);
        let answer = answer.unwrap_or_else(|| panic!("nobody has said what the server answers to this:\n{sql}"));
        let answer = if parameters.is_empty() { answer.into_iter().map(Rec::sent_as_text).collect() } else { answer };
        self.sent.replies.push_back(Ok(answer));
        let counted = self.accounts.begin(sql);
        let rows = self.sent.read(sql, parameters, limit).await;
        let took = Duration::from_millis(1);
        self.accounts.finish(counted.as_deref(), took, &ReadProgress::default(), &ReadTaskOutcome::default());
        rows
    }
    async fn explain(&mut self, _: &str) -> Result<Option<Rec>> {
        unreachable!("no read in pages explains a statement")
    }
    fn queries_left(&self) -> u32 {
        self.sent.queries_left()
    }
    async fn until_innodb_looks_again(&mut self) -> Result<bool> {
        Ok(true)
    }
}

/// The driver's part of a read in pages.
struct Pages {
    session: Session,
    host: Host,
    read: PagedRead,
    last: LastRead<EarlierDigests>,
}

#[async_trait::async_trait]
impl NativePagedCapture for Pages {
    type Header = MysqlPagedHeader;
    type Row = SnapshotRecord<MysqlSnapshotRow>;
    type Settings = MysqlSettingsFrame;
    type Work = ClientReadMetrics;

    async fn describe(&mut self) -> Result<MysqlPagedHeader> {
        self.read.describe(&mut self.session, &self.host).await
    }
    async fn begin(&mut self) -> Result<()> {
        self.read.begin()
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<Self::Row>> {
        let took = Took { statement: Duration::from_millis(1), read: Duration::from_millis(10) };
        loop {
            let statement = self.read.next_statement()?.expect("each statement is over before the next one");
            let answer = self.session.read(&statement.sql, statement.parameters, statement.row_limit).await?;
            let rows = self.read.decode(answer, true, self.host.owner().grammar())?;
            let complete = self.read.finish_stream(Ok(()), took)?;
            if complete || !rows.is_empty() {
                return Ok(ReadBatch { rows, complete });
            }
        }
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck<MysqlSettingsFrame>> {
        self.session.at.millisecond = 800;
        let verified = self.read.recheck(&mut self.session, &self.host).await?;
        if let Some(read) = self.read.remembered().filter(|_| verified.unchanged) {
            self.last.set(read);
        }
        Ok(verified)
    }
    fn query_count(&self) -> u32 {
        self.session.sent.recorded_count()
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.session.accounts.snapshot()
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        self.session.sent.finish()
    }
}

/// The same for a read of the whole server.
struct Instance<C: InstanceQuery> {
    session: Session,
    expected: SharedResourceIdentity,
    limit: usize,
    context: Option<C::Context>,
}

#[async_trait::async_trait]
impl<C: InstanceQuery> NativeFrozenCapture for Instance<C> {
    type Frame = FrozenCapture;
    type Work = ClientReadMetrics;

    async fn observe(&mut self) -> Result<FrozenCapture> {
        let (frame, context) = C::observe(&mut self.session, &self.expected, self.limit).await?;
        self.context = Some(context);
        Ok(frame)
    }
    async fn verify(&mut self) -> Result<bool> {
        self.session.at.millisecond = 800;
        C::verify(&mut self.session, self.context.as_ref().expect("the read is over")).await
    }
    fn query_count(&self) -> u32 {
        self.session.sent.recorded_count()
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.session.accounts.snapshot()
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        self.session.sent.finish()
    }
}

/// What a schedule asks for with this read.
fn request(declared: &ReadDeclaration, server: &Server) -> CollectionRequest {
    let (subject, dataset) = match declared.kind {
        ReadKind::Instance(read) => {
            let named = server.member();
            let resource = instance::decode_member(server.flavor(), &named).unwrap();
            (CollectionSubject::Shared { resource }, read.dataset())
        }
        ReadKind::Snapshot(kind) => (CollectionSubject::Database, kind.dataset()),
        _ => unreachable!("{} has tests of its own", declared.id),
    };
    let budget = declared.bounded(&CollectionBudget::default());
    CollectionRequest { subject, selection: CollectionSelection::plain_snapshot(dataset), budget }
}

/// The reads of one provider, each with its number.
#[derive(Clone)]
struct Reads {
    host: Host,
    kind: ReadKind,
    last: LastRead<EarlierDigests>,
}

fn open(reads: &Reads, number: u64, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
    let Reads { host, kind, last } = reads.clone();
    let session = Session::new(&host, number);
    match kind {
        ReadKind::Snapshot(kind) => {
            let read = PagedRead::new(kind, &request.budget).after(last.get());
            Ok(Box::new(SnapshotSource::new(Pages { session, host, read, last }, MysqlPageBinding, request)?))
        }
        ReadKind::Instance(InstanceRead::NativeFailures) => instance_of::<NativeFailures>(session, request),
        ReadKind::Instance(InstanceRead::GroupReplication) => instance_of::<GroupReplication>(session, request),
        ReadKind::Instance(InstanceRead::Galera) => instance_of::<Galera>(session, request),
        ReadKind::Instance(InstanceRead::ThreadPool) => instance_of::<ThreadPool>(session, request),
        _ => unreachable!("this read has tests of its own"),
    }
}

fn instance_of<C: InstanceQuery>(session: Session, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
    let CollectionSubject::Shared { resource } = &request.subject else { unreachable!("it reads the whole server") };
    let limit = C::row_limit(&C::budget(&request.budget));
    let read = Instance::<C> { session, expected: resource.clone(), limit, context: None };
    Ok(Box::new(FrozenSource::bind(Box::new(read), bind_mysql_frozen, request)?))
}

#[tokio::test]
async fn the_collector_keeps_the_answer_of_every_read_in_pages_with_and_without_an_approval() {
    let mut captures = OwnedCaptures::new().unwrap();
    let mut refused = vec![];
    let mut searched = BTreeSet::new();
    for declared in DECLARED.iter().filter(|declared| matches!(declared.kind, ReadKind::Snapshot(_))) {
        for version in VERSIONS {
            let covered = check_release(declared.approved, Flavor::of_version(version), version).is_ok();
            for (is_approved, is_replica) in [(false, false), (true, false), (true, true)] {
                if is_approved && !covered {
                    continue;
                }
                let server = Server { version, is_replica, troubles: Troubles::None };
                let host = Host { server, is_approved };
                let label = format!("{} on {version}, approved: {is_approved}, replica: {is_replica}", declared.id);
                let reads = Reads { host, kind: declared.kind, last: LastRead::default() };
                let opened = |request: &CollectionRequest| open(&reads, 0, request);
                let captured = match captured(&mut captures, "replay", request(declared, &server), opened).await {
                    Ok(captured) => captured,
                    Err(error) => {
                        refused.push(format!("{label}: {error}"));
                        continue;
                    }
                };
                let context = captured.source().unwrap().observation.snapshot_acquisition_context().cloned();
                let context = context.unwrap_or_else(|| panic!("{label} doesn't say which server answered"));
                assert!(
                    matches!(context.partition, SourcePartition::InstanceLocal { member: Some(member), .. }
                    if member.kind == SharedResourceKind::Instance),
                    "{label}"
                );
                assert_eq!(context.database_writable, Some(!is_replica), "{label}");
                match is_searched_for_incidents(&DECLARED_READS.questions, declared.id, captured.source().unwrap()) {
                    Some(true) => drop(searched.insert(declared.id)),
                    Some(false) => refused.push(format!("{label}: nobody looks for incidents in it")),
                    None => {}
                }
            }
        }
    }
    assert!(refused.is_empty(), "the collector has nothing of {refused:#?}");
    let with_incidents = ["mysql.operational", "mysql.replication", "mysql.sequences", "mysql.statement-counters"];
    assert_eq!(searched, with_incidents.into(), "the reads in pages that show an incident first");
}

/// The reads that have tests of their own from the session or the event to the incident.
const ELSEWHERE: [&str; 2] = ["mysql.activity", "mysql.deadlock-history"];
/// The analysis of a whole hour opens these from the same answers, and compares it with the hours before.
const OF_AN_HOUR: [&str; 2] = ["HeavyStatement", "FailingStatement"];
/// What a product doesn't have. The read says so there.
const ONLY_IN: [(&str, Flavor); 4] = [
    ("mysql.native-failures", Flavor::Mysql),
    ("mysql.group-replication", Flavor::Mysql),
    ("mariadb.galera", Flavor::Mariadb),
    ("mariadb.thread-pool", Flavor::Mariadb),
];

/// The script that measures what a question costs gets it the same way.
#[tokio::test]
async fn an_open_incident_asks_what_its_engine_declares_for_it() {
    assert_eq!(
        asked_after("mysql.group-replication", false).await,
        [
            ("GroupMemberGone", "mysql.group-member-log".into()),
            ("ReplicationMemberChange", "mysql.conflict-losers".into())
        ]
        .into()
    );
    assert_eq!(
        asked_after("mysql.replication", true).await,
        [("ChannelStopped", "mysql.replica-writers".into())].into()
    );
}

/// The incidents that open with this read, and the reads that they ask for.
async fn asked_after(read: &str, is_replica: bool) -> BTreeSet<(&'static str, String)> {
    let declared = DECLARED.iter().find(|declared| declared.id == read).unwrap();
    let server = Server { version: "8.4.13", is_replica, troubles: Troubles::Every };
    let (request, mut captures) = (request(declared, &server), OwnedCaptures::new().unwrap());
    let reads = Reads { host: Host { server, is_approved: true }, kind: declared.kind, last: LastRead::default() };
    let mut asked = BTreeSet::new();
    for number in 0..READS {
        let source = |request: &CollectionRequest| open(&reads, number, request);
        let captured = captured(&mut captures, "replay", request.clone(), source).await.unwrap();
        for incident in captures.open_incidents("replay", request.subject.clone()).await.unwrap() {
            for question in captured.questions(&incident).unwrap() {
                let recipe = recipe_catalog().into_iter().find(|recipe| recipe.selector == question.selector).unwrap();
                assert!(question.scope.is_valid(), "{}", recipe.id);
                asked.insert((incident.trigger().name(), recipe.id));
            }
        }
    }
    asked
}

/// The incidents that open with these reads, or why there is no answer.
async fn opened(declared: &'static ReadDeclaration, host: Host) -> Result<Vec<DiagnosticEpisode>> {
    let mut captures = OwnedCaptures::new()?;
    let request = request(declared, &host.server);
    let reads = Reads { host, kind: declared.kind, last: LastRead::default() };
    for number in 0..READS {
        let source = |request: &CollectionRequest| open(&reads, number, request);
        let captured = captured(&mut captures, "replay", request.clone(), source).await?;
        if declared.id == "mysql.statement-counters" && number > 0 {
            let records = captured.records.iter().map(|row| &row.record);
            let counted_since = captured.source()?.recorded_from(records);
            assert!(counted_since.is_some(), "nobody can say in which hour this server has counted");
        }
    }
    captures.incidents("replay", request.subject).await
}

/// Without it, nobody could tell which statement an incident is about.
#[tokio::test]
async fn the_counters_bring_the_sql_of_the_statements_that_did_most() {
    let declared = DECLARED.iter().find(|declared| declared.id == "mysql.statement-counters").unwrap();
    for version in VERSIONS {
        let server = Server { version, is_replica: false, troubles: Troubles::Every };
        let (request, mut captures) = (request(declared, &server), OwnedCaptures::new().unwrap());
        let reads = Reads { host: Host { server, is_approved: false }, kind: declared.kind, last: LastRead::default() };
        for number in 0..2 {
            let source = |request: &CollectionRequest| open(&reads, number, request);
            let captured = captured(&mut captures, "replay", request.clone(), source).await.unwrap();
            let texts: BTreeSet<_> = captured.records.iter().filter_map(shown).flatten().collect();
            let expected = [
                "INSERT INTO `orders` ( `id` , `name` ) VALUES (...)",
                "SELECT `name` FROM `orders` WHERE `id` = ?",
                "UPDATE `orders` SET `state` = ? WHERE `id` = ?",
            ];
            assert_eq!(texts, expected.map(String::from).into(), "read {number} of {version}");
        }
    }
}

fn shown(row: &ExportedRecord) -> Option<Vec<String>> {
    let TelemetryRecord::Operational(row) = &row.record else { return None };
    let CountedStatements::Shown(shown) = row.counted_statements()? else { return None };
    Some(shown.definitions.iter().map(|one| one.sql.whole_text().unwrap().to_owned()).collect())
}

fn kinds_of(incidents: &[DiagnosticEpisode]) -> BTreeSet<&'static str> {
    incidents.iter().map(|incident| incident.trigger().name()).collect()
}

/// A counter alone names nobody, so the same read lists who can have caused it.
#[tokio::test]
async fn refused_connections_and_a_held_up_purge_name_who_is_responsible() {
    let declared = DECLARED.iter().find(|declared| declared.id == "mysql.operational").unwrap();
    for version in VERSIONS {
        let server = Server { version, is_replica: false, troubles: Troubles::Every };
        let incidents = opened(declared, Host { server, is_approved: false }).await.unwrap();
        let responsible = |incident: &DiagnosticEpisode| {
            let CounterIncidentInterval::Mysql(MysqlChange::Operational(change)) =
                incident.signal.counter_interval()?
            else {
                return None;
            };
            match change {
                OperationalChange::ConnectionRefusals(interval) => Some(named_by(interval, &incident.first)),
                OperationalChange::PurgeBacklog(crossing) => Some(named_by(crossing, &incident.first)),
                _ => None,
            }
        };
        let named: BTreeSet<_> = incidents.iter().filter_map(responsible).collect();
        let expected = [format!("Application {BUSY_APPLICATION}"), format!("Retainer {IDLE_SESSION}")];
        assert_eq!(named, expected.map(|one| vec![one]).into(), "{version}");
    }
}

#[tokio::test]
async fn every_trouble_of_a_server_opens_its_incident_and_none_opens_just_below_its_limit() {
    let mut wrong = vec![];
    for (id, kinds) in &DECLARED_READS.questions.opening_reads() {
        if ELSEWHERE.contains(id) {
            continue;
        }
        let declared = DECLARED.iter().find(|declared| declared.id == *id).unwrap();
        let only = ONLY_IN.iter().find(|(read, _)| read == id).map(|(_, flavor)| *flavor);
        for version in VERSIONS {
            for in_trouble in [true, false] {
                let troubles = if in_trouble { Troubles::Every } else { Troubles::None };
                let server = Server { version, is_replica: false, troubles };
                let is_approved = check_release(declared.approved, server.flavor(), version).is_ok();
                let opened = opened(declared, Host { server, is_approved }).await;
                let label = format!("{id} on {version}, in trouble: {in_trouble}");
                if only.is_some_and(|flavor| flavor != server.flavor()) {
                    assert_eq!(opened.err().map(|error| error.code), Some(ErrorCode::Unsupported), "{label}");
                    continue;
                }
                let expected = kinds.iter().copied().filter(|kind| in_trouble && !OF_AN_HOUR.contains(kind)).collect();
                match opened {
                    Ok(opened) if kinds_of(&opened) == expected => {}
                    Ok(opened) => wrong.push(format!("{label}: {:?} instead of {expected:?}", kinds_of(&opened))),
                    Err(error) => wrong.push(format!("{label}: {error}")),
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
