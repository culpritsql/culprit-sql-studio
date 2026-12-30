//! Every read in pages goes through the collector's own capture with the answers of a server, both as a schedule sends it
//! after its approval and as somebody sends it who has none.
use super::captures::MysqlPageBinding;
use crate::replay::{captured, is_searched_for_incidents};
use culprit_core::telemetry::{CollectionRequest, CollectionSelection, TelemetrySource};
use culprit_model::{Engine, Result, SharedResourceKind};
use culprit_mysql_knowledge::{
    grants::{SHOW_GRANTS_SQL, test_support as grants},
    instance,
    paged_capture::{MysqlPagedHeader, MysqlSettingsFrame, MysqlSnapshotRow},
    read_request::ReadKind,
    reads::{
        Flavor,
        capture::{
            paged::PagedRead,
            profile::{CaptureHost, CaptureProfile, check_release},
            progress::test_support::{AFTER, BEFORE, UID, UUID},
            recipes::{DECLARED, DECLARED_READS},
        },
        native::metadata::Metadata,
        session::{QueryRead, Rec, Scope, SessionHost, Target, Value},
        testing::Read,
    },
    workload,
};
use culprit_native_collector::collector::analytical::test_support::native_capture::OwnedCaptures;
use culprit_portable_roster::{builtin_roster, engine_ids};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, NativeReadContext, SnapshotRecheck, SnapshotRecord, SourcePartition,
    SourceShutdown, list_parts::Took, read_metrics::ClientReadMetrics,
};
use culprit_read::{NativePagedCapture, ReadBatch, ReadMetricsRecorder, ReadProgress, ReadTaskOutcome, SnapshotSource};
use std::{collections::BTreeSet, sync::Arc, time::Duration};

/// One of each release that a read can have an approval for.
const VERSIONS: [&str; 5] =
    ["8.0.46", "8.4.13", "10.6.28-MariaDB-ubu2204", "10.11.20-MariaDB-ubu2204", "11.8.9-MariaDB-ubu2404"];

#[derive(Clone, Copy)]
struct Server {
    version: &'static str,
    is_replica: bool,
    /// Whether the read has an approval.
    is_approved: bool,
}

impl CaptureProfile for Server {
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

impl CaptureHost for Server {
    fn profile(&self) -> Option<&dyn CaptureProfile> {
        self.is_approved.then_some(self)
    }
    fn check_profile(&self) -> Result<()> {
        Ok(())
    }
}

impl SessionHost for Server {
    type Reader = Read;

    fn target(&self) -> Target<'_> {
        Target { host: "db.example", port: 3306, database: Some("shop") }
    }
    fn owner(&self) -> Engine {
        builtin_roster().require(&engine_ids::MYSQL).unwrap()
    }
    fn flavor(&self) -> Flavor {
        Flavor::of_version(self.version)
    }
    fn version(&self) -> Option<&str> {
        Some(self.version)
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

impl Server {
    /// The two statements at the end ask the same as those at the start, but later.
    fn identity(&self, at: &str) -> Rec {
        let member = if self.flavor() == Flavor::Mysql { UUID } else { UID };
        Rec::from_values(vec![
            ("database_name", "shop".into()),
            ("server_id", 1u64.into()),
            ("server_name", "db-1".into()),
            ("connection_id", 90u64.into()),
            ("version", self.version.into()),
            ("login", "culprit_reader@%".into()),
            ("performance_schema", 1u64.into()),
            ("read_only", u64::from(self.is_replica).into()),
            ("innodb_read_only", 0u64.into()),
            ("observed_at", at.into()),
            ("native_member", member.into()),
            ("observed_second", 1_577_858_400u64.into()),
            ("uptime", 100u64.into()),
        ])
    }

    fn digests(at: &str) -> Rec {
        let row = Self::DIGEST_COLUMNS.map(|name| (name, Value::from("7")));
        Rec::from_values(row.into()).with_fields(&[
            ("statements", 1u64.into()),
            ("calls", 0u64.into()),
            ("counted_since_us", 1_500_000_000_000_000u64.into()),
            ("first_seen_us", 1_500_000_000_000_000u64.into()),
            ("took_us", 200u64.into()),
            ("schema_name", "shop".into()),
            ("digest", "0123456789abcdef0123456789abcdef".into()),
            ("observed_at", at.into()),
        ])
    }

    const DIGEST_COLUMNS: [&str; 7] =
        ["SCHEMA_NAME", "DIGEST", "DIGEST_TEXT", "COUNT_STAR", "SUM_TIMER_WAIT", "FIRST_SEEN", "LAST_SEEN"];

    fn answer(&self, sql: &str, at: &str) -> Vec<Rec> {
        let named = |name: &str| Rec::from_values(vec![("name", name.into()), ("enabled", "YES".into())]);
        match sql {
            SHOW_GRANTS_SQL => grants::answer("SELECT, PROCESS, REPLICATION CLIENT, REPLICA MONITOR"),
            workload::DIGEST_COLUMNS_QUERY => Self::DIGEST_COLUMNS.map(named).into(),
            workload::STATEMENT_CONSUMERS_SQL => {
                ["global_instrumentation", "thread_instrumentation", "statements_digest"].map(named).into()
            }
            _ if sql.contains(" AS took_us") => vec![Self::digests(at)],
            _ if sql == instance::connection_context_sql() || sql.contains(" AS native_member") => {
                vec![self.identity(at)]
            }
            _ if sql.starts_with("SHOW GLOBAL STATUS") => {
                vec![Rec::from_values(vec![("variable_name", "Threads_running".into()), ("value", "3".into())])]
            }
            _ if sql.starts_with("SHOW GLOBAL VARIABLES") => {
                vec![Rec::from_values(vec![("variable_name", "max_connections".into()), ("value", "151".into())])]
            }
            _ => vec![],
        }
    }
}

/// Answers by the text of a statement, and counts it as the driver does.
struct Session {
    server: Server,
    sent: Read,
    accounts: ReadMetricsRecorder,
    is_over: bool,
}

impl QueryRead for Session {
    fn connection_generation(&self) -> Option<u64> {
        self.sent.connection_generation()
    }
    async fn read(&mut self, sql: &str, parameters: Vec<Value>, limit: usize) -> Result<Vec<Rec>> {
        let answer = self.server.answer(sql, if self.is_over { AFTER } else { BEFORE });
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
struct Replay {
    session: Session,
    read: PagedRead,
}

#[async_trait::async_trait]
impl NativePagedCapture for Replay {
    type Header = MysqlPagedHeader;
    type Row = SnapshotRecord<MysqlSnapshotRow>;
    type Settings = MysqlSettingsFrame;
    type Work = ClientReadMetrics;

    async fn describe(&mut self) -> Result<MysqlPagedHeader> {
        let server = self.session.server;
        self.read.describe(&mut self.session, &server).await
    }
    async fn begin(&mut self) -> Result<()> {
        self.read.begin()
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<Self::Row>> {
        let took = Took { statement: Duration::from_millis(1), read: Duration::from_millis(10) };
        let server = self.session.server;
        loop {
            let statement = self.read.next_statement()?.expect("each statement is over before the next one");
            let answer = self.session.read(&statement.sql, statement.parameters, statement.row_limit).await?;
            let rows = self.read.decode(answer, true, server.owner().grammar())?;
            let complete = self.read.finish_stream(Ok(()), took)?;
            if complete || !rows.is_empty() {
                return Ok(ReadBatch { rows, complete });
            }
        }
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck<MysqlSettingsFrame>> {
        self.session.is_over = true;
        let server = self.session.server;
        self.read.recheck(&mut self.session, &server).await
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

#[tokio::test]
async fn the_collector_keeps_the_answer_of_every_read_in_pages_with_and_without_an_approval() {
    let mut captures = OwnedCaptures::new().unwrap();
    let mut refused = vec![];
    let mut searched = BTreeSet::new();
    for declared in DECLARED {
        let ReadKind::Snapshot(kind) = declared.kind else { continue };
        for version in VERSIONS {
            let covered = check_release(declared.approved, Flavor::of_version(version), version).is_ok();
            for (is_approved, is_replica) in [(false, false), (true, false), (true, true)] {
                if is_approved && !covered {
                    continue;
                }
                let server = Server { version, is_replica, is_approved };
                let request = CollectionRequest {
                    subject: CollectionSubject::Database,
                    selection: CollectionSelection::plain_snapshot(kind.dataset()),
                    budget: declared.bounded(&CollectionBudget::default()),
                };
                let open = move |request: &CollectionRequest| -> Result<Box<TelemetrySource>> {
                    let sent = Read::with(vec![]);
                    let accounts = ReadMetricsRecorder::with_grammar(server.owner().grammar());
                    let session = Session { server, sent, accounts, is_over: false };
                    let read = PagedRead::new(kind, &request.budget);
                    Ok(Box::new(SnapshotSource::new(Replay { session, read }, MysqlPageBinding, request)?))
                };
                let label = format!("{} on {version}, approved: {is_approved}, replica: {is_replica}", declared.id);
                let captured = match captured(&mut captures, "replay", request, open).await {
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
                match is_searched_for_incidents(&DECLARED_READS.questions, declared.id, &captured).unwrap() {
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
