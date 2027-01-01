//! The troubles of one product, each at a server that speaks the engine's own protocol. So the engine's driver
//! and its whole reader run, and only the server is made up. The engine's package says what the server answers. Nothing
//! here knows an engine.
use super::loopback::Loopback;
use super::*;
use crate::{ProviderRegistration, evidence::EvidenceService, source_host::tests::product_read};
use chrono::{DateTime, TimeDelta, Utc};
use culprit_native_collector::collector_service::config::Decoder;
use culprit_protocol::{
    CollectionSubject,
    connection::{AuthKind, ConnectionSpec, ConnectionTransport},
};
use culprit_read::scripted_trouble::{Dialled, Moment, Trouble, UnknownStatements};
use std::{fs, iter, path::Path};

/// Those whose read the collector of a user asks. The others wait for an approval, and `WITHOUT_A_PROOF` has them. A log in
/// a file has no recipe: the configuration says where it is.
pub(super) fn asked(engine: &EngineId, troubles: Vec<Trouble>) -> impl Iterator<Item = Trouble> {
    troubles.into_iter().filter(|trouble| trouble.log.is_some() || is_asked_by_itself(engine, trouble.shown_by))
}

/// One test for each kind. So each is right or wrong by itself, and they run beside each other.
macro_rules! each_alone {
    ($($test:ident: $product:literal, $kind:literal, $shown_by:literal;)+) => {
        $(
            #[tokio::test(start_paused = true)]
            async fn $test() {
                is_told($product, $kind, $shown_by).await;
            }
        )+

        const TESTED: &[(&str, &str, &str)] = &[$(($product, $kind, $shown_by)),+];
    };
}

each_alone! {
    postgresql_client_wait: "postgres", "ClientWait", "postgres.activity";
    postgresql_long_request: "postgres", "LongRequest", "postgres.activity";
    postgresql_heavy_statement: "postgres", "HeavyStatement", "postgres.statement-counters";
    postgresql_transaction_metadata_wait: "postgres", "TransactionMetadataWait", "postgres.activity";
    postgresql_slot_lost: "postgres", "SlotLost", "postgres.replication";
    postgresql_cleanup_horizon: "postgres", "PostgresCleanupHorizon", "postgres.cleanup";
    postgresql_replication_errors: "postgres", "PostgresReplicationErrors", "postgres.operational";
    postgresql_checksum_failure: "postgres", "ChecksumFailure", "postgres.operational";
    postgresql_sequence_boundary: "postgres", "SequenceBoundary", "postgres.sequences";
    postgresql_logged_failure: "postgres", "LoggedFailure", "postgres.native-failures";
    postgresql_archive_failure: "postgres", "ArchiveFailure", "postgres.instance-operational";
    timescaledb_materialization_late: "postgres", "TimescaleMaterializationLate", "postgres.timescale-jobs";
    timescaledb_job_failed: "postgres", "TimescaleJobFailed", "postgres.timescale-jobs";
    mysql_client_wait: "mysql", "ClientWait", "mysql.activity";
    mysql_long_request: "mysql", "LongRequest", "mysql.activity";
    mysql_deadlock: "mysql", "Deadlock", "mysql.deadlock-history";
    mysql_channel_stopped: "mysql", "ChannelStopped", "mysql.replication";
    mysql_digest_regression: "mysql", "MysqlDigestRegression", "mysql.statement-counters";
    mysql_heavy_statement: "mysql", "HeavyStatement", "mysql.statement-counters";
    mysql_failing_statement: "mysql", "FailingStatement", "mysql.statement-counters";
    mysql_logged_failure: "mysql", "LoggedFailure", "mysql.native-failures";
    mysql_connection_refusals: "mysql", "ConnectionRefusals", "mysql.operational";
    mysql_purge_backlog: "mysql", "InnodbPurgeBacklog", "mysql.operational";
    mysql_innodb_waits: "mysql", "InnodbWaits", "mysql.operational";
    mysql_auto_increment_boundary: "mysql", "AutoIncrementBoundary", "mysql.sequences";
    mysql_group_member_unreachable: "mysql", "GroupMemberUnreachable", "mysql.group-replication";
    mysql_group_member_error: "mysql", "GroupMemberError", "mysql.group-replication";
    mysql_group_member_gone: "mysql", "GroupMemberGone", "mysql.group-replication";
    mysql_group_member_change: "mysql", "ReplicationMemberChange", "mysql.group-replication";
    mariadb_client_wait: "mariadb", "ClientWait", "mysql.activity";
    mariadb_long_request: "mariadb", "LongRequest", "mysql.activity";
    mariadb_deadlock: "mariadb", "Deadlock", "mysql.deadlock-history";
    mariadb_channel_stopped: "mariadb", "ChannelStopped", "mysql.replication";
    mariadb_digest_regression: "mariadb", "MysqlDigestRegression", "mysql.statement-counters";
    mariadb_heavy_statement: "mariadb", "HeavyStatement", "mysql.statement-counters";
    mariadb_failing_statement: "mariadb", "FailingStatement", "mysql.statement-counters";
    mariadb_galera_member_change: "mariadb", "ReplicationMemberChange", "mariadb.galera";
    mariadb_galera_non_primary: "mariadb", "GaleraNonPrimary", "mariadb.galera";
    mariadb_galera_disconnected: "mariadb", "GaleraDisconnected", "mariadb.galera";
    mariadb_thread_pool_stalled: "mariadb", "ThreadPoolGroupStalled", "mariadb.thread-pool";
    yugabytedb_client_wait: "yugabyte", "ClientWait", "yugabyte.activity";
    yugabytedb_long_request: "yugabyte", "LongRequest", "yugabyte.activity";
    yugabytedb_heavy_statement: "yugabyte", "HeavyStatement", "yugabyte.statement-counters";
    yugabytedb_logged_failure: "yugabyte", "LoggedFailure", "yugabyte.native-failures";
    yugabytedb_logged_deadlock: "yugabyte", "LoggedFailure", "yugabyte.logged-deadlock";
    yugabytedb_storage_wait: "yugabyte", "YsqlStorageWait", "yugabyte.operational";
    yugabytedb_held_rows: "yugabyte", "YsqlLockWait", "yugabyte.operational";
    yugabytedb_memory_limit: "yugabyte", "TserverMemoryLimit", "yugabyte.operational";
    yugabytedb_temp_file_limit: "yugabyte", "TempFileLimit", "yugabyte.operational";
    yugabytedb_termination: "yugabyte", "YsqlTermination", "yugabyte.operational";
    clickhouse_memory_limit: "clickhouse", "MemoryLimit", "clickhouse.operational";
    clickhouse_parts_limit: "clickhouse", "PartsLimit", "clickhouse.operational";
    clickhouse_concurrency_limit: "clickhouse", "ConcurrencyLimit", "clickhouse.operational";
    clickhouse_task_scheduling_failure: "clickhouse", "TaskSchedulingFailure", "clickhouse.operational";
    clickhouse_deadlock_avoided: "clickhouse", "DeadlockAvoided", "clickhouse.operational";
    clickhouse_timeout: "clickhouse", "Timeout", "clickhouse.operational";
    clickhouse_disk_space: "clickhouse", "DiskSpace", "clickhouse.operational";
    clickhouse_keeper: "clickhouse", "Keeper", "clickhouse.operational";
    clickhouse_rejected_query: "clickhouse", "RejectedQuery", "clickhouse.operational";
    clickhouse_query_limit: "clickhouse", "QueryLimit", "clickhouse.operational";
    clickhouse_replica_unavailable: "clickhouse", "ReplicaUnavailable", "clickhouse.operational";
    clickhouse_network_failure: "clickhouse", "NetworkFailure", "clickhouse.operational";
    clickhouse_read_only_write: "clickhouse", "ReadOnlyWrite", "clickhouse.operational";
    clickhouse_external_sort: "clickhouse", "ExternalSort", "clickhouse.operational";
    clickhouse_external_aggregation: "clickhouse", "ExternalAggregation", "clickhouse.operational";
    clickhouse_external_join: "clickhouse", "ExternalJoin", "clickhouse.operational";
    clickhouse_external_distinct: "clickhouse", "ExternalDistinct", "clickhouse.operational";
    clickhouse_external_set: "clickhouse", "ExternalSet", "clickhouse.operational";
    clickhouse_packed_part_writer_spill: "clickhouse", "PackedPartWriterSpill", "clickhouse.operational";
    clickhouse_memory_overcommit_wait: "clickhouse", "MemoryOvercommitWait", "clickhouse.operational";
    clickhouse_worker_queue_wait: "clickhouse", "WorkerQueueWait", "clickhouse.operational";
    clickhouse_cpu_slot_wait: "clickhouse", "CpuSlotWait", "clickhouse.operational";
    clickhouse_thread_pool_lock_wait: "clickhouse", "ThreadPoolLockWait", "clickhouse.operational";
    clickhouse_read_write_lock_wait: "clickhouse", "ReadWriteLockWait", "clickhouse.operational";
    clickhouse_sustained_cpu: "clickhouse", "SustainedCpu", "clickhouse.node-health";
    clickhouse_low_memory_headroom: "clickhouse", "LowMemoryHeadroom", "clickhouse.node-health";
    clickhouse_growing_merge_queue: "clickhouse", "GrowingMergeQueue", "clickhouse.node-health";
    clickhouse_global_worker_queue_delay: "clickhouse", "GlobalWorkerQueueDelay", "clickhouse.node-health";
    clickhouse_mutation_failure: "clickhouse", "MutationFailure", "clickhouse.operational";
    clickhouse_replication_retry: "clickhouse", "ReplicationRetry", "clickhouse.operational";
    clickhouse_replica_read_only: "clickhouse", "ReplicaReadOnly", "clickhouse.operational";
    clickhouse_replica_session_expired: "clickhouse", "ReplicaSessionExpired", "clickhouse.operational";
    clickhouse_replica_delay: "clickhouse", "ReplicaDelay", "clickhouse.operational";
    clickhouse_distributed_send_blocked: "clickhouse", "DistributedSendBlocked", "clickhouse.operational";
    clickhouse_async_insert_failure: "clickhouse", "AsyncInsertFailure", "clickhouse.operational";
    clickhouse_materialized_view_failure: "clickhouse", "MaterializedViewFailure", "clickhouse.operational";
    clickhouse_slow_materialized_view: "clickhouse", "SlowMaterializedView", "clickhouse.operational";
    clickhouse_distributed_query_regression: "clickhouse", "DistributedQueryRegression", "clickhouse.operational";
    clickhouse_long_request: "clickhouse", "LongRequest", "clickhouse.activity";
    clickhouse_heavy_statement: "clickhouse", "HeavyStatement", "clickhouse.operational";
}

#[test]
fn each_trouble_of_a_scripted_server_has_a_test() {
    let caused = AT_THE_WIRE.iter().flat_map(|(_, troubles)| troubles());
    let caused = caused.map(|trouble| (trouble.product, trouble.kind, trouble.shown_by));
    let (mut caused, mut tested) = (caused.collect::<Vec<_>>(), TESTED.to_vec());
    caused.sort();
    tested.sort();
    assert_eq!(tested, caused);
}

async fn is_told(product: &str, kind: &str, shown_by: &str) {
    let mut troubles =
        AT_THE_WIRE.iter().flat_map(|(engine, troubles)| troubles().into_iter().map(move |it| (engine, it)));
    let is_it = |it: &Trouble| (it.product, it.kind, it.shown_by) == (product, kind, shown_by);
    let (engine, trouble) = troubles.find(|(_, trouble)| is_it(trouble)).unwrap();
    if trouble.log.is_none() && waits_for_its_approval(engine, kind, shown_by) {
        return;
    }
    let problems = problems_of(engine, trouble).await;
    assert!(problems.is_empty(), "{}", problems.join("\n\n"));
}

/// So long the collector runs before the first whole hour, so that it reads that one from its beginning.
const BEFORE_THE_HOUR: i64 = 10;

pub(super) async fn problems_of(engine: &EngineId, trouble: Trouble) -> Vec<String> {
    let Collected { told, reader, log, lasts_from, mut problems } = collected(engine, trouble).await;
    problems.extend(told.problems(&reader, &log, lasts_from).await);
    problems
}

/// What a collector has saved of a trouble from its beginning to its end.
pub(super) struct Collected {
    told: Told,
    pub(super) reader: EvidenceService,
    log: Samples,
    lasts_from: DateTime<Utc>,
    /// What already went wrong before anybody read it.
    pub(super) problems: Vec<String>,
}

impl Collected {
    /// Every page that a person gets about it.
    pub(super) async fn pages(&self) -> Vec<WarehouseWindowReport> {
        product_read::told_about(&self.reader, &self.told.connection, self.told.hours).await
    }

    /// How often the read that shows it has ended.
    pub(super) fn asked(&self) -> usize {
        self.log.ended(&self.told.connection, |recipe| recipe == self.told.shown_by)
    }
}

pub(super) async fn collected(engine: &EngineId, trouble: Trouble) -> Collected {
    let Trouble {
        product,
        kind,
        shown_by,
        subject,
        options,
        title,
        who,
        left_out,
        asks,
        stages,
        start: starts,
        log: files,
    } = trouble;
    // What a statement does is judged by the hours of the clock, so the time of day of a test may not matter.
    let start = shard::minutes_before_an_hour_ends(BEFORE_THE_HOUR).await - TimeDelta::minutes(BEFORE_THE_HOUR);
    let [nearly, lasts, _] = stages;
    let (lasts_from, over_from) = (start + nearly, start + nearly + lasts);
    let moment = move || Moment { now: clock::now(), lasts_from, over_from };
    let server = starts(Arc::new(moment)).await;
    let connection = connection(product, kind, shown_by);
    let (unknown, hours) = (server.unknown.clone(), (stages.iter().sum::<Duration>().as_secs() / 3_600) as i64 + 1);
    let told = Told { connection, shown_by, subject, title, who, left_out, asks, unknown, hours };
    let own = told.connection.as_str();
    let beside = told.database_beside();
    let databases: Vec<_> = iter::once((own, own)).chain(beside.as_deref().map(|beside| (beside, own))).collect();
    let relay = (server.dialled == Dialled::ByTheTest).then(|| Loopback::new(server.port));
    let mut collector = Collector::at_servers(&databases, dialling(engine, relay)).await;
    let workspace = collector.runtime.host(&collector.config.workspace);
    collector.config.source_credentials.clear();
    for target in &mut collector.config.inventory.targets {
        let mut stored = workspace.store.get(&target.connection).unwrap();
        (stored.engine, stored.host) = (engine.clone(), host(own));
        if server.dialled == Dialled::ByItself {
            (stored.host, stored.port) = ("127.0.0.1".into(), Some(server.port));
        }
        (stored.auth, stored.user) = (AuthKind::PASSWORD, Some("monitor".into()));
        stored.password_env = Some("PATH".into());
        stored.options = options.iter().map(|(name, value)| ((*name).into(), value.clone())).collect();
        workspace.store.put(&target.connection, stored).unwrap();
        if target.connection == own {
            target.subject = told.subject.clone();
        }
    }
    collector.has_the_schedule_of_a_user();
    let written = files.map(|log| (log, tempfile::tempdir().unwrap()));
    if let Some((log, folder)) = &written {
        let decoder = Decoder::named(engine, log.format).unwrap();
        collector.follows(own, log.server.as_ref(), shown_by, folder.path(), decoder);
    }
    let log = Samples::with_all_incomplete();
    let time = async {
        let minutes = stages.iter().sum::<Duration>().as_secs() / 60;
        for minute in 0..minutes {
            if let Some((log, folder)) = &written {
                write(folder.path(), minute, &(log.entries)(moment()));
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    };
    shard::during(&collector.runtime, &collector.config, &log, time).await;
    shard::everything_is_delivered(&collector.runtime, &collector.config, &log).await;
    drop(server);
    let (reader, mut problems) = (collector.reader().await, log.all_incomplete());
    // The log waits until the server has said for the first time when it started.
    problems.retain(|one| written.is_none() || !one.contains(": Incomplete(SourceNotReady), "));
    Collected { told, reader, log, lasts_from, problems }
}

/// The server begins a file every ten minutes.
fn write(folder: &Path, minute: u64, entries: &str) {
    let file = folder.join(format!("server-{}.log", minute / 10));
    let mut file = fs::OpenOptions::new().create(true).append(true).open(file).unwrap();
    file.write_all(entries.as_bytes()).unwrap();
}

/// Two products of one engine can have the same kind of trouble, and two reads of one product can show it. The name of a
/// connection has no more than 64 letters, so the engine isn't in it a second time.
fn connection(product: &str, kind: &str, shown_by: &str) -> String {
    let (_, read) = shown_by.split_once('.').unwrap();
    format!("{product}-{kind}-{read}")
}

/// No such host exists, so nothing leaves this machine.
fn host(connection: &str) -> String {
    format!("{}.invalid", connection.to_ascii_lowercase())
}

/// The installed engine with all its reads. Its driver dials the server of this test.
fn dialling(engine: &EngineId, relay: Option<Loopback>) -> ProviderRegistration {
    let declared = registry::declared(engine).unwrap();
    let (open, engine) = (declared.open, engine.clone());
    let transport = relay.map(|relay| Arc::new(relay) as Arc<dyn ConnectionTransport>);
    let factory = move |spec: &ConnectionSpec, context: crate::ProviderReadContext| {
        let owner = registry::driver_owner(spec, &context, engine.clone())?;
        let dialled = ConnectionSpec { transport: transport.clone(), ..spec.copy_with_credentials() };
        open(&dialled, owner, context)
    };
    ProviderRegistration::declared_with(declared, Arc::new(factory)).unwrap()
}

struct Told {
    connection: String,
    shown_by: &'static str,
    subject: CollectionSubject,
    title: &'static str,
    who: &'static [&'static str],
    left_out: Option<&'static str>,
    asks: &'static [&'static str],
    unknown: UnknownStatements,
    /// How far back to look for it, so that nothing of the test is left out.
    hours: i64,
}

/// What a person reads about an incident.
struct Read {
    title: String,
    began: DateTime<Utc>,
    is_open: bool,
    /// What it says itself. A finding beside it can say more.
    says: String,
}

impl Told {
    /// What is wrong with it, or nothing.
    async fn problems(&self, reader: &EvidenceService, log: &Samples, lasts_from: DateTime<Utc>) -> Vec<String> {
        let mut problems = vec![];
        for sql in self.unknown.all() {
            problems.push(format!("nobody has said what the server answers to this:\n{sql}"));
        }
        for recipe in self.asks.iter().chain([&self.shown_by]) {
            if log.ended(&self.connection, |ended| ended == *recipe) == 0 {
                problems.push(format!("nobody asks {recipe}"));
            }
        }
        let read = match self.read(reader, &self.connection).await {
            Ok(read) => read,
            Err(others) => {
                problems.push(format!("not one incident, but these:\n{others}"));
                return problems;
            }
        };
        if !read.title.starts_with(self.title) {
            problems.push(format!("its title is {:?}", read.title));
        }
        // No title here has a value from a table or a statement.
        if ["?", culprit_model::REDACTED_PLACEHOLDER].iter().any(|hidden| read.title.contains(hidden)) {
            problems.push(format!("its title hides something: {:?}", read.title));
        }
        if read.began < lasts_from {
            problems.push(format!("it opened at {}, and its limit was passed at {lasts_from}", read.began));
        }
        if read.is_open {
            problems.push("it is still open".into());
        }
        for who in self.who.iter().filter(|who| !read.says.contains(**who)) {
            problems.push(format!("nobody reads {who:?} here:\n{}", read.says));
        }
        if let Some(said) = self.left_out.filter(|left_out| read.says.contains(left_out)) {
            problems.push(format!("it says {said:?} now, so its trouble shouldn't have that as left out"));
        }
        problems.extend(self.not_found(reader, &self.connection, read.began).await);
        if let Some(database) = self.database_beside() {
            if let Err(others) = self.read(reader, &database).await {
                problems.push(format!("whoever opens a database of the server reads this:\n{others}"));
            }
            problems.extend(self.not_found(reader, &database, read.began).await);
        }
        problems
    }

    /// A trouble of a whole server also concerns each of its databases, and this connection reads one.
    fn database_beside(&self) -> Option<String> {
        matches!(self.subject, CollectionSubject::Shared { .. }).then(|| format!("{}-database", self.connection))
    }

    /// Each way to look an incident up that doesn't lead to this one.
    async fn not_found(&self, reader: &EvidenceService, connection: &str, around: DateTime<Utc>) -> Vec<String> {
        let found = product_read::looked_up(reader, connection, around).await.into_iter();
        let wrong = found.filter_map(|(way, report)| {
            let report = match report {
                Ok(report) => report,
                Err(error) => return Some(format!("whoever looks {connection} up {way} gets the error {error}")),
            };
            // A lookup has every revision of an incident.
            let found = report.incidents.iter().map(|incident| &incident.entry);
            let incidents: BTreeSet<_> = found.clone().map(|entry| &entry.episode_id).collect();
            let is_it = incidents.len() == 1 && found.clone().all(|entry| entry.title.as_str().starts_with(self.title));
            let titles: BTreeSet<_> = found.map(|entry| entry.title.as_str()).collect();
            (!is_it).then(|| format!("whoever looks {connection} up {way} finds {incidents:?} with {titles:?}"))
        });
        wrong.collect()
    }

    async fn read(&self, reader: &EvidenceService, connection: &str) -> Result<Read, String> {
        let pages = product_read::told_about(reader, connection, self.hours).await;
        let mut incidents = answers(&pages);
        incidents.retain(|answer| answer.kind == DerivedAnswerKind::Incident);
        let [answer] = incidents[..] else { return Err(list(&pages)) };
        let says = product_read::all_said(&pages, answer);
        let (title, began) = (answer.title.clone(), answer.seen_from.datetime());
        Ok(Read { title, began, is_open: answer.is_open, says })
    }
}
