//! A positive native verdict may produce a finding and an archived incident. Queue size alone is context.
use super::async_failures::AsyncInsertStatus;
use super::*;
use crate::{reads::source_id, who};
use culprit_check_kit::incident_limit::{Extent, FailureLimit, IncidentLimit};
use culprit_model::i18n::{Message, MessageValue};
use culprit_model::message;
use culprit_protocol::derived_diagnosis::responsibility::Responsibility;
use culprit_protocol::diagnostic_revision::AfterRestart;
use std::time::Duration;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub enum ClickHouseIncident {
    SustainedCpu,
    LowMemoryHeadroom,
    GrowingMergeQueue,
    GlobalWorkerQueueDelay,
    MemoryLimit,
    PartsLimit,
    ConcurrencyLimit,
    TaskSchedulingFailure,
    DeadlockAvoided,
    Timeout,
    DiskSpace,
    Keeper,
    RejectedQuery,
    QueryLimit,
    ReplicaUnavailable,
    NetworkFailure,
    ReadOnlyWrite,
    MutationFailure,
    ReplicaReadOnly,
    ReplicaSessionExpired,
    ReplicationRetry,
    DistributedSendBlocked,
    ReplicaDelay,
    AsyncInsertFailure,
    MaterializedViewFailure,
    SlowMaterializedView,
    DistributedQueryRegression,
    ExternalSort,
    ExternalAggregation,
    ExternalJoin,
    ExternalDistinct,
    ExternalSet,
    PackedPartWriterSpill,
    MemoryOvercommitWait,
    WorkerQueueWait,
    CpuSlotWait,
    ThreadPoolLockWait,
    ReadWriteLockWait,
}

impl ClickHouseIncident {
    /// Who or what can be responsible for it, and what shows that.
    pub fn responsible(self) -> Responsibility {
        match self {
            Self::SustainedCpu | Self::LowMemoryHeadroom | Self::GlobalWorkerQueueDelay => who::NODE_LOAD,
            Self::GrowingMergeQueue | Self::PartsLimit => who::PARTS,
            Self::MemoryLimit
            | Self::DiskSpace
            | Self::ConcurrencyLimit
            | Self::TaskSchedulingFailure
            | Self::DeadlockAvoided
            | Self::Timeout
            | Self::RejectedQuery
            | Self::QueryLimit
            | Self::ReadOnlyWrite
            | Self::AsyncInsertFailure
            | Self::MaterializedViewFailure => who::FAILED_QUERY,
            Self::SlowMaterializedView
            | Self::DistributedQueryRegression
            | Self::ExternalSort
            | Self::ExternalAggregation
            | Self::ExternalJoin
            | Self::ExternalDistinct
            | Self::ExternalSet
            | Self::PackedPartWriterSpill => culprit_check_kit::who::MEASURED_STATEMENT,
            Self::MemoryOvercommitWait
            | Self::WorkerQueueWait
            | Self::CpuSlotWait
            | Self::ThreadPoolLockWait
            | Self::ReadWriteLockWait => who::WAITING_QUERY,
            Self::MutationFailure | Self::ReplicationRetry | Self::DistributedSendBlocked | Self::ReplicaDelay => {
                who::REPLICATION
            }
            Self::Keeper
            | Self::ReplicaUnavailable
            | Self::NetworkFailure
            | Self::ReplicaReadOnly
            | Self::ReplicaSessionExpired => who::CLUSTER,
        }
    }

    /// The query itself did what is reported here. In all other cases it failed, got slower or had to wait, and
    /// something else can be the reason.
    pub fn is_the_work_of_the_query(self) -> bool {
        match self {
            Self::ExternalSort
            | Self::ExternalAggregation
            | Self::ExternalJoin
            | Self::ExternalDistinct
            | Self::ExternalSet
            | Self::PackedPartWriterSpill => true,
            Self::SustainedCpu
            | Self::LowMemoryHeadroom
            | Self::GrowingMergeQueue
            | Self::GlobalWorkerQueueDelay
            | Self::MemoryLimit
            | Self::PartsLimit
            | Self::ConcurrencyLimit
            | Self::TaskSchedulingFailure
            | Self::DeadlockAvoided
            | Self::Timeout
            | Self::DiskSpace
            | Self::Keeper
            | Self::RejectedQuery
            | Self::QueryLimit
            | Self::ReplicaUnavailable
            | Self::NetworkFailure
            | Self::ReadOnlyWrite
            | Self::MutationFailure
            | Self::ReplicaReadOnly
            | Self::ReplicaSessionExpired
            | Self::ReplicationRetry
            | Self::DistributedSendBlocked
            | Self::ReplicaDelay
            | Self::AsyncInsertFailure
            | Self::MaterializedViewFailure
            | Self::SlowMaterializedView
            | Self::DistributedQueryRegression
            | Self::MemoryOvercommitWait
            | Self::WorkerQueueWait
            | Self::CpuSlotWait
            | Self::ThreadPoolLockWait
            | Self::ReadWriteLockWait => false,
        }
    }
}

pub const CLICKHOUSE_INCIDENT_SOURCES: &[&str] = &[
    source_id::CLICKHOUSE_FAILURES,
    source_id::CLICKHOUSE_MUTATIONS,
    source_id::CLICKHOUSE_VIEW_EVENTS,
    source_id::CLICKHOUSE_DISTRIBUTED_REGRESSIONS,
    CLICKHOUSE_PRESSURE_SOURCE,
    source_id::CLICKHOUSE_REPLICAS,
    source_id::CLICKHOUSE_REPLICATION_QUEUE,
    source_id::CLICKHOUSE_DISTRIBUTION_QUEUE,
    source_id::CLICKHOUSE_ASYNC_INSERTS,
];
const REPLICA_DELAY_SECONDS: u64 = 300;
impl ClickHouseFailure {
    pub(crate) fn summary_message(&self) -> Message {
        // Only a code recognized by this owner's incident vocabulary can outlive the private row.
        let error = match ClickHouseIncident::explained(&self.exception_name) {
            None => MessageValue::private_engine_text(&self.exception_name),
            Some((name, _)) => MessageValue::word(name),
        };
        let example = culprit_model::message!(
            "provider.clickhouse.query_summary",
            node = self.node.as_str(),
            database = self.database.as_str(),
            error = error,
            request = self.query_id.as_str(),
            duration = MessageValue::Duration(self.query_duration_ms as f64),
            rows = MessageValue::Count(self.read_rows as f64)
        );
        let Some(counted) = self.counted else { return example };
        let how_often = culprit_model::message!(
            "provider.clickhouse.counted_failures",
            failures = MessageValue::Count(counted.failures as f64),
            runs = MessageValue::Count(counted.runs as f64)
        );
        Message::append_paragraph(example, how_often)
    }
}

/// The system table already supplies one decoded name. Quote it as one component
/// when embedding it into prose, including names with literal dots or spaces.
pub(crate) fn table_argument(name: &str) -> MessageValue {
    if culprit_model::dialect::is_valid_quoted_identifier_content(name)
        && let Ok(label) = culprit_clickhouse_portable::PROFILE.grammar.render_identifier(name)
    {
        MessageValue::Text(label)
    } else {
        MessageValue::private_engine_text(name)
    }
}

fn relation_label(name: &str) -> MessageValue {
    let grammar = culprit_clickhouse_portable::PROFILE.grammar;
    if name
        .split_once('.')
        .is_some_and(|(schema, table)| grammar.is_regular_identifier(schema) && grammar.is_regular_identifier(table))
    {
        MessageValue::Text(name.to_owned())
    } else {
        MessageValue::private_engine_text(name)
    }
}

impl ClickHouseViewEvent {
    fn summary_message(&self) -> Message {
        let request = self.initial_query_id.as_str();
        let duration = MessageValue::Duration(self.view_duration_ms as f64);
        let view = relation_label(&self.view_name);
        let destination = relation_label(&self.view_target);
        if self.exception_code == 0 {
            culprit_model::message!(
                "provider.clickhouse.view_duration",
                view = view,
                duration = duration,
                request = request,
                destination = destination
            )
        } else {
            culprit_model::message!(
                "provider.clickhouse.view_summary",
                view = view,
                destination = destination,
                duration = duration,
                request = request,
                code = self.exception_code
            )
        }
    }
}

impl ClickHouseObservation {
    pub fn execution_lookup(&self, target: &DatabaseIdentity) -> Option<ClickHouseInvestigation> {
        let (request, table, earlier_request) = match self {
            Self::Failure(failure) => {
                let table = match failure.tables.as_slice() {
                    [table] if failure.total_tables == 1 => {
                        table.strip_prefix(&format!("{}.", target.database)).map(str::to_owned)
                    }
                    _ => None,
                };
                (failure.request(), table, None)
            }
            Self::DistributedRegression(regression) => (regression.request(), None, regression.earlier_request()),
            Self::ExecutionPressure(row) => (row.request.clone(), None, None),
            _ => return None,
        };
        let lookup = ClickHouseInvestigation { target: target.clone(), request, table, earlier_request };
        lookup.is_valid().then_some(lookup)
    }

    /// Recurring faults share a subject while the original execution or queue entry keeps its own identity.
    pub fn incident_subject(&self) -> Option<String> {
        let incident = self.incident()?;
        let identity = self.identity();
        if let Self::WorkerPoolWindow(row) = self {
            return identity_key(
                &NativeIdentity::new("clickhouse-global-worker-queue-v1").qualified("node", &row.node),
            )
            .ok();
        }
        if let Self::NodePressure(row) = self {
            return identity_key(
                &NativeIdentity::new("clickhouse-node-condition-v1")
                    .qualified("node", &row.node)
                    .qualified("metric", row.metric.key()),
            )
            .ok();
        }
        let mut group = NativeIdentity::new("clickhouse-incident-subject-v1")
            .qualified("node", identity.qualifiers.get("node")?)
            .qualified("database", identity.qualifiers.get("database")?)
            .qualified("condition", serde_json::to_string(&incident).ok()?);
        match self {
            Self::DistributedRegression(row) => group = group.qualified("family", &row.family),
            Self::ExecutionPressure(row) => {
                group = group.qualified("family", &row.family).qualified("event", row.event.native_name())
            }
            Self::Failure(row) => {
                group = group.qualified("family", &row.family).qualified("exception", &row.exception_name);
            }
            _ => group = group.qualified("table", identity.qualifiers.get("table")?),
        }
        identity_key(&group).ok()
    }
    /// A completed minute preceding the native failure is context only. A later merge cannot explain an earlier error.
    pub fn preceding_parts(&self, minute: &ClickHousePartsMinute) -> bool {
        let Self::Failure(failure) = self else { return false };
        let end = failure.ended_us / 1_000_000;
        failure.node == minute.node
            && failure.database == minute.database
            && failure.tables.contains(&format!("{}.{}", minute.database, minute.table))
            && (end - CLICKHOUSE_PART_CONTEXT_US / 1_000_000..=end - 60).contains(&minute.minute)
    }
    /// Compare only the last complete shared node minute with the time of this specific memory error.
    pub fn resource_context(&self, context: &Self) -> Option<Message> {
        let Self::Failure(failure) = self else { return None };
        let last_complete_minute = failure.ended_us.div_euclid(60_000_000) * 60 - 60;
        if let Self::ActivityMinute(row) = context
            && matches!(self.incident(), Some(ClickHouseIncident::MemoryLimit | ClickHouseIncident::Timeout))
            && row.node == failure.node
            && row.database == failure.database
            && row.minute == last_complete_minute
        {
            return Some(message!(
                "provider.clickhouse.activity_context",
                running = MessageValue::Count(row.running_queries as f64),
                merges = MessageValue::Count(row.merges as f64),
                mutations = MessageValue::Count(row.mutations as f64)
            ));
        }
        let Self::NodeMinute(row) = context else { return None };
        if self.incident() != Some(ClickHouseIncident::MemoryLimit)
            || row.node != failure.node
            || row.database != failure.database
            || last_complete_minute != row.minute
        {
            return None;
        }
        Some(message!(
            "provider.clickhouse.memory_context",
            memory = MessageValue::Bytes(failure.memory_usage as f64),
            resident = MessageValue::Bytes(row.resident_bytes?),
            headroom = MessageValue::Bytes(row.cgroup_headroom_bytes?)
        ))
    }
    /// Render the recorded entity and native clock/counters for both live and archived findings.
    pub fn summary(&self) -> String {
        self.summary_message().render()
    }

    pub(crate) fn summary_message(&self) -> Message {
        match self {
            Self::Failure(row) => row.summary_message(),
            Self::ExecutionPressure(row) => row.summary_message(),
            Self::WorkerPoolWindow(row) => row.summary_message(),
            Self::NodePressure(row) => row.summary_message(),
            Self::DistributedRegression(row) => culprit_model::message!(
                "provider.clickhouse.regression_summary",
                family = row.family.as_str(),
                earlier = MessageValue::Duration(row.earlier_ms as f64 / row.earlier_runs as f64),
                recent = MessageValue::Duration(row.recent_ms as f64 / row.recent_runs as f64),
                runs = MessageValue::Count(row.recent_runs as f64)
            ),
            Self::ViewEvent(row) => row.summary_message(),
            Self::Replica(row) => culprit_model::message!(
                "provider.clickhouse.replica_summary",
                node = row.node.as_str(),
                table = relation_label(&format!("{}.{}", row.database, row.table)),
                replica = row.replica_name.as_str(),
                tasks = MessageValue::Count(row.queue_size as f64),
                lag = MessageValue::Duration(row.absolute_delay as f64 * 1000.)
            ),
            _ => self.table_summary(),
        }
    }

    fn table_summary(&self) -> Message {
        let identity = self.identity();
        let label = |key: &str| identity.qualifiers.get(key).map(String::as_str).unwrap_or_default();
        let record = ["mutation_id", "node_name", "replica_name", "query_id", "queue"]
            .iter()
            .find_map(|key| identity.qualifiers.get(*key))
            .map(String::as_str)
            .unwrap_or_default();
        let table = label("table");
        culprit_model::message!(
            "provider.clickhouse.table_summary",
            node = label("node"),
            database = label("database"),
            table = table_argument(table),
            record = record
        )
    }

    /// What this row adds to its trouble.
    pub fn incident_extent(&self) -> Extent {
        let seconds = |from: u64, until: u64| until.checked_sub(from).map(Duration::from_secs);
        match self {
            Self::Failure(row) => {
                row.counted.map_or_else(Extent::default, |counted| Extent::failed(counted.failures, counted.runs))
            }
            Self::Mutation(row) => Extent::lasting(seconds(row.created_seconds, row.last_failure_seconds)),
            Self::ReplicationTask(row) => Extent::lasting(seconds(row.created_seconds, row.attempted_seconds)),
            Self::Replica(row) => {
                let readonly = row.readonly_start_seconds.and_then(|start| seconds(start, row.read_seconds));
                // An older server only says how far the replica is behind.
                Extent::lasting(readonly.or((row.queue_size > 0).then(|| Duration::from_secs(row.absolute_delay))))
            }
            Self::DistributedRegression(row) => row.more_time(),
            _ => Extent::times(1),
        }
    }

    pub fn incident(&self) -> Option<ClickHouseIncident> {
        use ClickHouseIncident::*;
        if !self.is_valid() {
            return None;
        }
        Some(match self {
            Self::WorkerPoolWindow(row) if row.sustained() => GlobalWorkerQueueDelay,
            Self::NodePressure(row) => match row.metric {
                ClickHousePressureMetric::QuotaCpu => SustainedCpu,
                ClickHousePressureMetric::MemoryHeadroom => LowMemoryHeadroom,
                ClickHousePressureMetric::ReplicatedMergeQueue => GrowingMergeQueue,
            },
            Self::DistributedRegression(_) => DistributedQueryRegression,
            Self::ExecutionPressure(row) => row.event.incident(),
            Self::Failure(row) => return ClickHouseIncident::from_exception_name(&row.exception_name),
            Self::ViewEvent(row) => {
                if row.exception_code > 0 {
                    MaterializedViewFailure
                } else {
                    SlowMaterializedView
                }
            }
            Self::Mutation(row) if row.last_failure_seconds > 0 && !row.latest_failed_part.is_empty() => {
                MutationFailure
            }
            Self::Replica(row) if row.is_session_expired == 1 => ReplicaSessionExpired,
            Self::Replica(row) if row.is_readonly == 1 => ReplicaReadOnly,
            Self::ReplicationTask(row) if row.has_exception == 1 && row.num_tries > 0 => ReplicationRetry,
            Self::DistributedQueue(row) if row.is_blocked == 1 && row.data_files > 0 => DistributedSendBlocked,
            Self::Replica(row) if row.queue_size > 0 && row.absolute_delay >= REPLICA_DELAY_SECONDS => ReplicaDelay,
            Self::AsyncInsert(row)
                if matches!(row.outcome(), Some(AsyncInsertStatus::ParsingError | AsyncInsertStatus::FlushError)) =>
            {
                AsyncInsertFailure
            }
            _ => return None,
        })
    }
}
impl ClickHouseIncident {
    pub fn from_exception_name(name: &str) -> Option<Self> {
        if matches!(name, "QUERY_WAS_CANCELLED" | "QUERY_WAS_CANCELLED_BY_CLIENT") {
            return None;
        }
        Some(Self::explained(name).map_or(Self::RejectedQuery, |(_, incident)| incident))
    }

    /// The exception under the name that ClickHouse gives it, when it has an incident of its own.
    fn explained(name: &str) -> Option<(&'static str, Self)> {
        use ClickHouseIncident::*;
        const EXPLAINED: &[(&str, ClickHouseIncident)] = &[
            ("TOO_MANY_ROWS", QueryLimit),
            ("TOO_MANY_BYTES", QueryLimit),
            ("QUOTA_EXCEEDED", QueryLimit),
            ("TOO_SLOW", QueryLimit),
            ("NO_ACTIVE_REPLICAS", ReplicaUnavailable),
            ("TOO_FEW_LIVE_REPLICAS", ReplicaUnavailable),
            ("ALL_REPLICAS_ARE_STALE", ReplicaUnavailable),
            ("NETWORK_ERROR", NetworkFailure),
            ("ALL_CONNECTION_TRIES_FAILED", NetworkFailure),
            ("CANNOT_READ_FROM_SOCKET", NetworkFailure),
            ("READONLY", ReadOnlyWrite),
            ("TABLE_IS_READ_ONLY", ReadOnlyWrite),
            ("MEMORY_LIMIT_EXCEEDED", MemoryLimit),
            ("MEMORY_LIMIT_EXCEEDED_FOR_USER", MemoryLimit),
            ("TOO_MANY_PARTS", PartsLimit),
            ("TOO_MANY_SIMULTANEOUS_QUERIES", ConcurrencyLimit),
            ("TOO_MANY_SIMULTANEOUS_QUERIES_FOR_USER", ConcurrencyLimit),
            ("CANNOT_SCHEDULE_TASK", TaskSchedulingFailure),
            ("DEADLOCK_AVOIDED", DeadlockAvoided),
            ("TIMEOUT_EXCEEDED", Timeout),
            ("SOCKET_TIMEOUT", Timeout),
            ("NOT_ENOUGH_SPACE", DiskSpace),
            ("CANNOT_RESERVE", DiskSpace),
            ("KEEPER_EXCEPTION", Keeper),
            ("NO_ZOOKEEPER", Keeper),
        ];
        EXPLAINED.iter().copied().find(|(known, _)| *known == name)
    }
    /// What becomes of this trouble when the node is started again.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub fn after_restart(self) -> AfterRestart {
        match self {
            // The load of the process, its queues, its locks and its session with Keeper.
            Self::SustainedCpu
            | Self::LowMemoryHeadroom
            | Self::GlobalWorkerQueueDelay
            | Self::MemoryLimit
            | Self::ConcurrencyLimit
            | Self::TaskSchedulingFailure
            | Self::DeadlockAvoided
            | Self::Timeout
            | Self::ReplicaSessionExpired
            | Self::MemoryOvercommitWait
            | Self::WorkerQueueWait
            | Self::CpuSlotWait
            | Self::ThreadPoolLockWait
            | Self::ReadWriteLockWait => AfterRestart::Over,
            // Parts, disks and queues that are saved.
            Self::GrowingMergeQueue
            | Self::PartsLimit
            | Self::DiskSpace
            | Self::MutationFailure
            | Self::ReplicaReadOnly
            | Self::ReplicationRetry
            | Self::DistributedSendBlocked
            | Self::ReplicaDelay
            // Another server has it.
            | Self::Keeper
            | Self::ReplicaUnavailable
            | Self::NetworkFailure
            // The query, the data or a setting is the reason, and all of them are the same afterwards.
            | Self::RejectedQuery
            | Self::QueryLimit
            | Self::ReadOnlyWrite
            | Self::AsyncInsertFailure
            | Self::MaterializedViewFailure
            | Self::SlowMaterializedView
            | Self::DistributedQueryRegression
            | Self::ExternalSort
            | Self::ExternalAggregation
            | Self::ExternalJoin
            | Self::ExternalDistinct
            | Self::ExternalSet
            | Self::PackedPartWriterSpill => AfterRestart::GoesOn,
        }
    }
    /// From when on this trouble opens an incident.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub fn incident_limit(self) -> IncidentLimit {
        match self {
            Self::SustainedCpu | Self::LowMemoryHeadroom | Self::GrowingMergeQueue | Self::GlobalWorkerQueueDelay => {
                IncidentLimit::Decided("the node is under pressure for minutes in a row")
            }
            Self::ReplicaDelay => IncidentLimit::Decided("the replica is behind by its own limit"),
            Self::DiskSpace => IncidentLimit::Once("a disk has no space left"),
            Self::DistributedSendBlocked => IncidentLimit::Once("rows don't reach the other nodes"),
            Self::MemoryLimit
            | Self::PartsLimit
            | Self::ConcurrencyLimit
            | Self::TaskSchedulingFailure
            | Self::DeadlockAvoided
            | Self::Timeout
            | Self::Keeper
            | Self::RejectedQuery
            | Self::QueryLimit
            | Self::ReplicaUnavailable
            | Self::NetworkFailure
            | Self::ReadOnlyWrite => IncidentLimit::Failures(FailureLimit::STATEMENT),
            // The server tries all of them again by itself. After a restart of Keeper, a replica needs a moment for its new
            // session.
            Self::MutationFailure | Self::ReplicationRetry | Self::ReplicaReadOnly | Self::ReplicaSessionExpired => {
                IncidentLimit::STILL_FAILS
            }
            Self::DistributedQueryRegression => IncidentLimit::SLOWER,
            // One insert or one report that has more work than usual is nothing. The logs don't say how many runs there
            // were, so a share can't be asked for.
            Self::AsyncInsertFailure
            | Self::MaterializedViewFailure
            | Self::SlowMaterializedView
            | Self::ExternalSort
            | Self::ExternalAggregation
            | Self::ExternalJoin
            | Self::ExternalDistinct
            | Self::ExternalSet
            | Self::PackedPartWriterSpill
            | Self::MemoryOvercommitWait
            | Self::WorkerQueueWait
            | Self::CpuSlotWait
            | Self::ThreadPoolLockWait
            | Self::ReadWriteLockWait => IncidentLimit::SAME_EVENT,
        }
    }

    pub fn is_shared_node(self) -> bool {
        matches!(
            self,
            Self::SustainedCpu | Self::LowMemoryHeadroom | Self::GrowingMergeQueue | Self::GlobalWorkerQueueDelay
        )
    }
    /// Whether the log of finished queries has the statements that failed or spilled.
    pub fn has_execution_lookup(self) -> bool {
        !self.asks().reads().is_empty()
    }
    pub fn title(self) -> Message {
        match self {
            Self::SustainedCpu => message!("provider.clickhouse.pressure.cpu.title"),
            Self::LowMemoryHeadroom => message!("provider.clickhouse.pressure.memory.title"),
            Self::GlobalWorkerQueueDelay => message!("provider.clickhouse.pressure.worker_queue.title"),
            Self::GrowingMergeQueue => message!("provider.clickhouse.pressure.merges.title"),
            Self::DistributedQueryRegression => message!("provider.clickhouse.incident.regression.title"),
            Self::ExternalSort => message!("provider.clickhouse.execution_pressure.sort.title"),
            Self::ExternalAggregation => message!("provider.clickhouse.execution_pressure.aggregation.title"),
            Self::ExternalJoin => message!("provider.clickhouse.execution_pressure.join.title"),
            Self::ExternalDistinct => message!("provider.clickhouse.execution_pressure.distinct.title"),
            Self::ExternalSet => message!("provider.clickhouse.execution_pressure.set.title"),
            Self::PackedPartWriterSpill => {
                message!("provider.clickhouse.execution_pressure.packed_part.title")
            }
            Self::MemoryOvercommitWait => message!("provider.clickhouse.execution_pressure.memory_wait.title"),
            Self::WorkerQueueWait => message!("provider.clickhouse.execution_pressure.worker.title"),
            Self::CpuSlotWait => message!("provider.clickhouse.execution_pressure.cpu_slot.title"),
            Self::ThreadPoolLockWait => message!("provider.clickhouse.execution_pressure.pool_lock.title"),
            Self::ReadWriteLockWait => message!("provider.clickhouse.execution_pressure.rwlock.title"),
            Self::MemoryLimit => message!("provider.clickhouse.incident.memorylimit.title"),
            Self::PartsLimit => message!("provider.clickhouse.incident.partslimit.title"),
            Self::ConcurrencyLimit => message!("provider.clickhouse.incident.concurrencylimit.title"),
            Self::TaskSchedulingFailure => message!("provider.clickhouse.incident.scheduling.title"),
            Self::DeadlockAvoided => message!("provider.clickhouse.incident.deadlock_avoided.title"),
            Self::Timeout => message!("provider.clickhouse.incident.timeout.title"),
            Self::DiskSpace => message!("provider.clickhouse.incident.diskspace.title"),
            Self::Keeper => message!("provider.clickhouse.incident.keeper.title"),
            Self::QueryLimit => message!("provider.clickhouse.incident.querylimit.title"),
            Self::ReplicaUnavailable => message!("provider.clickhouse.incident.replicaunavailable.title"),
            Self::NetworkFailure => message!("provider.clickhouse.incident.networkfailure.title"),
            Self::ReadOnlyWrite => message!("provider.clickhouse.incident.readonlywrite.title"),
            Self::RejectedQuery => message!("provider.clickhouse.incident.rejectedquery.title"),
            Self::MutationFailure => message!("provider.clickhouse.incident.mutationfailure.title"),
            Self::ReplicaReadOnly => message!("provider.clickhouse.incident.replicareadonly.title"),
            Self::ReplicaSessionExpired => {
                message!("provider.clickhouse.incident.replicasessionexpired.title")
            }
            Self::ReplicationRetry => message!("provider.clickhouse.incident.replicationretry.title"),
            Self::DistributedSendBlocked => message!("provider.clickhouse.incident.distributed.title"),
            Self::ReplicaDelay => message!("provider.clickhouse.incident.lag.title"),
            Self::MaterializedViewFailure => message!("provider.clickhouse.incident.view_failure.title"),
            Self::SlowMaterializedView => message!("provider.clickhouse.incident.view_slow.title"),
            Self::AsyncInsertFailure => message!("provider.clickhouse.incident.asyncinsertfailure.title"),
        }
    }
    pub fn followup(self) -> Message {
        match self {
            Self::SustainedCpu => message!("provider.clickhouse.pressure.cpu.followup"),
            Self::LowMemoryHeadroom => message!("provider.clickhouse.pressure.memory.followup"),
            Self::GlobalWorkerQueueDelay => message!("provider.clickhouse.pressure.worker_queue.followup"),
            Self::GrowingMergeQueue => message!("provider.clickhouse.pressure.merges.followup"),
            Self::DistributedQueryRegression => message!("provider.clickhouse.incident.regression.followup"),
            Self::ExternalSort => message!("provider.clickhouse.execution_pressure.sort.followup"),
            Self::ExternalAggregation => {
                message!("provider.clickhouse.execution_pressure.aggregation.followup")
            }
            Self::ExternalJoin => message!("provider.clickhouse.execution_pressure.join.followup"),
            Self::ExternalDistinct => message!("provider.clickhouse.execution_pressure.distinct.followup"),
            Self::ExternalSet => message!("provider.clickhouse.execution_pressure.set.followup"),
            Self::PackedPartWriterSpill => {
                message!("provider.clickhouse.execution_pressure.packed_part.followup")
            }
            Self::MemoryOvercommitWait => {
                message!("provider.clickhouse.execution_pressure.memory_wait.followup")
            }
            Self::WorkerQueueWait => message!("provider.clickhouse.execution_pressure.worker.followup"),
            Self::CpuSlotWait => message!("provider.clickhouse.execution_pressure.cpu_slot.followup"),
            Self::ThreadPoolLockWait => message!("provider.clickhouse.execution_pressure.pool_lock.followup"),
            Self::ReadWriteLockWait => message!("provider.clickhouse.execution_pressure.rwlock.followup"),
            Self::MemoryLimit => message!("provider.clickhouse.incident.memorylimit.followup"),
            Self::PartsLimit => message!("provider.clickhouse.incident.partslimit.followup"),
            Self::ConcurrencyLimit => message!("provider.clickhouse.incident.concurrencylimit.followup"),
            Self::TaskSchedulingFailure => message!("provider.clickhouse.incident.scheduling.followup"),
            Self::DeadlockAvoided => message!("provider.clickhouse.incident.deadlock_avoided.followup"),
            Self::Timeout => message!("provider.clickhouse.incident.timeout.followup"),
            Self::DiskSpace => message!("provider.clickhouse.incident.diskspace.followup"),
            Self::Keeper => message!("provider.clickhouse.incident.keeper.followup"),
            Self::QueryLimit => message!("provider.clickhouse.incident.querylimit.followup"),
            Self::ReplicaUnavailable => message!("provider.clickhouse.incident.replicaunavailable.followup"),
            Self::NetworkFailure => message!("provider.clickhouse.incident.networkfailure.followup"),
            Self::ReadOnlyWrite => message!("provider.clickhouse.incident.readonlywrite.followup"),
            Self::RejectedQuery => message!("provider.clickhouse.incident.rejectedquery.followup"),
            Self::MutationFailure => message!("provider.clickhouse.incident.mutationfailure.followup"),
            Self::ReplicaReadOnly => message!("provider.clickhouse.incident.replicareadonly.followup"),
            Self::ReplicaSessionExpired => {
                message!("provider.clickhouse.incident.replicasessionexpired.followup")
            }
            Self::ReplicationRetry => message!("provider.clickhouse.incident.replicationretry.followup"),
            Self::DistributedSendBlocked => message!("provider.clickhouse.incident.distributed.followup"),
            Self::ReplicaDelay => message!("provider.clickhouse.incident.lag.followup"),
            Self::MaterializedViewFailure => message!("provider.clickhouse.incident.view_failure.followup"),
            Self::SlowMaterializedView => message!("provider.clickhouse.incident.view_slow.followup"),
            Self::AsyncInsertFailure => message!("provider.clickhouse.incident.asyncinsertfailure.followup"),
        }
    }
}
