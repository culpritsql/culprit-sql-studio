//! The troubles that a row of ClickHouse can show. A positive native verdict may produce a finding and an archived incident.
//! Queue size alone is context.
use super::{async_failures::AsyncInsertStatus, execution_pressure, pressure, worker_pool, *};
use culprit_check_kit::{declared_incident::DeclaredIncident, incident_limit::Extent};
use culprit_model::{
    NativeQueryIdentity, Severity,
    dialect::is_valid_quoted_identifier_content,
    finding::QueryPart,
    i18n::{Message, MessageValue},
    message,
    sql::redact_identifier_chain_for_grammar,
    workload::family::FamilyBasis,
};
use culprit_protocol::{
    derived_diagnosis::responsibility::StatementPart,
    recipes::{OwnCase, OwnTrigger},
};
use std::convert::Infallible;

mod failures;
mod tables;

/// What only ClickHouse says about a kind of incident.
pub struct InClickHouse {
    pub title: fn() -> Message,
    pub next_step: fn() -> Message,
    /// How bad the finding of the same row is.
    pub severity: Severity,
    pub own_work: ItsOwnWork,
}

/// Whether the query itself did what is reported here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItsOwnWork {
    Yes,
    /// It failed or had to wait, and something else can be the reason. Also if it isn't about a query.
    No,
}

/// Every row says how it is now, so none is about a moment.
pub type ClickHouseKind = DeclaredIncident<ClickHouseObservation, InClickHouse, Infallible>;

/// Declares the kinds of incidents that ClickHouse's rows show: the name that is saved, and its declaration beside the rule.
macro_rules! clickhouse_incidents {
    ($($kind:ident = $declared:path),+ $(,)?) => {
        #[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
        #[serde(rename_all = "kebab-case")]
        #[derive(culprit_model::EngineOwners)]
        #[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
        pub enum ClickHouseIncident {
            $($kind),+
        }

        impl ClickHouseIncident {
            pub const ALL: &'static [Self] = &[$(Self::$kind),+];
            /// What opens a case of each kind, and what the collector asks about it.
            pub const CASES: &'static [OwnCase] = &[$((stringify!($kind), $declared.reads())),+];

            pub fn declared(self) -> &'static ClickHouseKind {
                match self { $(Self::$kind => &$declared),+ }
            }

            pub fn own_trigger(self) -> OwnTrigger {
                match self { $(Self::$kind => (stringify!($kind), $declared.asks)),+ }
            }
        }
    };
}

clickhouse_incidents! {
    SustainedCpu = pressure::SUSTAINED_CPU,
    LowMemoryHeadroom = pressure::LOW_MEMORY_HEADROOM,
    GrowingMergeQueue = pressure::GROWING_MERGE_QUEUE,
    GlobalWorkerQueueDelay = worker_pool::GLOBAL_WORKER_QUEUE_DELAY,
    MemoryLimit = failures::MEMORY_LIMIT,
    PartsLimit = failures::PARTS_LIMIT,
    ConcurrencyLimit = failures::CONCURRENCY_LIMIT,
    TaskSchedulingFailure = failures::TASK_SCHEDULING_FAILURE,
    DeadlockAvoided = failures::DEADLOCK_AVOIDED,
    Timeout = failures::TIMEOUT,
    DiskSpace = failures::DISK_SPACE,
    Keeper = failures::KEEPER,
    RejectedQuery = failures::REJECTED_QUERY,
    QueryLimit = failures::QUERY_LIMIT,
    ReplicaUnavailable = failures::REPLICA_UNAVAILABLE,
    NetworkFailure = failures::NETWORK_FAILURE,
    ReadOnlyWrite = failures::READ_ONLY_WRITE,
    MutationFailure = tables::MUTATION_FAILURE,
    ReplicaReadOnly = tables::REPLICA_READ_ONLY,
    ReplicaSessionExpired = tables::REPLICA_SESSION_EXPIRED,
    ReplicationRetry = tables::REPLICATION_RETRY,
    DistributedSendBlocked = tables::DISTRIBUTED_SEND_BLOCKED,
    ReplicaDelay = tables::REPLICA_DELAY,
    AsyncInsertFailure = tables::ASYNC_INSERT_FAILURE,
    MaterializedViewFailure = tables::MATERIALIZED_VIEW_FAILURE,
    SlowMaterializedView = tables::SLOW_MATERIALIZED_VIEW,
    DistributedQueryRegression = tables::DISTRIBUTED_QUERY_REGRESSION,
    ExternalSort = execution_pressure::EXTERNAL_SORT,
    ExternalAggregation = execution_pressure::EXTERNAL_AGGREGATION,
    ExternalJoin = execution_pressure::EXTERNAL_JOIN,
    ExternalDistinct = execution_pressure::EXTERNAL_DISTINCT,
    ExternalSet = execution_pressure::EXTERNAL_SET,
    PackedPartWriterSpill = execution_pressure::PACKED_PART_WRITER_SPILL,
    MemoryOvercommitWait = execution_pressure::MEMORY_OVERCOMMIT_WAIT,
    WorkerQueueWait = execution_pressure::WORKER_QUEUE_WAIT,
    CpuSlotWait = execution_pressure::CPU_SLOT_WAIT,
    ThreadPoolLockWait = execution_pressure::THREAD_POOL_LOCK_WAIT,
    ReadWriteLockWait = execution_pressure::READ_WRITE_LOCK_WAIT,
}

impl ClickHouseIncident {
    /// What is known about the part of the query in it, with what the row of the incident says about its run.
    pub(crate) fn part_of_the_query(self, mentioned: Option<ClickHouseMention>) -> QueryPart {
        let did_it = match self.declared().words.own_work {
            ItsOwnWork::Yes => true,
            ItsOwnWork::No => mentioned.is_some_and(ClickHouseMention::blames_the_query),
        };
        if did_it { QueryPart::DidTheWork { basis: FamilyBasis::VerifiedDefinition } } else { QueryPart::HadTheTrouble }
    }

    /// Whether the log of finished queries has the statements that failed or spilled.
    pub fn has_execution_lookup(self) -> bool {
        !self.declared().asks.reads().is_empty()
    }
}

pub const CLICKHOUSE_INCIDENT_SOURCES: &[&str] = &[
    reads::failures::Failures::READ.source.name,
    reads::mutations::Mutations::READ.source.name,
    reads::view_events::ViewEvents::READ.source.name,
    reads::distributed_regressions::DistributedRegressions::READ.source.name,
    reads::execution_pressure::ExecutionPressure::READ.source.name,
    reads::replicas::Replicas::READ.source.name,
    reads::replication_queue::ReplicationQueue::READ.source.name,
    reads::distribution_queue::DistributionQueue::READ.source.name,
    reads::async_inserts::AsyncInserts::READ.source.name,
];

impl ClickHouseFailure {
    pub(crate) fn summary_message(&self) -> Message {
        // Only a code recognized by this owner's incident vocabulary can outlive the private row.
        let error = match failures::explained(&self.exception_name) {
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
            failures = counted.failures,
            runs = counted.runs
        );
        Message::append_paragraph(example, how_often)
    }
}

/// The system table already supplies one decoded name. Quote it as one component
/// when embedding it into prose, including names with literal dots or spaces.
pub(crate) fn table_argument(name: &str) -> MessageValue {
    written_name(name).map_or_else(|| MessageValue::private_engine_text(name), MessageValue::Text)
}

fn written_name(name: &str) -> Option<String> {
    let grammar = culprit_clickhouse_portable::PROFILE.grammar;
    is_valid_quoted_identifier_content(name).then(|| grammar.render_identifier(name).ok()).flatten()
}

impl ClickHouseReplica {
    /// What it reported. `source` is the replica that its oldest task comes from, if the capture has that task.
    pub(crate) fn summary_message(&self, source: Option<&str>) -> Message {
        let node = self.node.as_str();
        let table = relation_label(&self.database, &self.table);
        let (replica, tasks) = (self.replica_name.as_str(), self.queue_size);
        let lag = MessageValue::Duration(self.absolute_delay as f64 * 1000.);
        match source {
            None => message!(
                "provider.clickhouse.replica_summary",
                node = node,
                table = table,
                replica = replica,
                tasks = tasks,
                lag = lag
            ),
            Some(source) if source == replica => message!(
                "provider.clickhouse.replica_summary_own_work",
                node = node,
                table = table,
                replica = replica,
                tasks = tasks,
                lag = lag
            ),
            Some(source) => message!(
                "provider.clickhouse.replica_summary_from",
                node = node,
                table = table,
                replica = replica,
                tasks = tasks,
                lag = lag,
                source = MessageValue::name(source)
            ),
        }
    }
}

impl ClickHouseReplicationTask {
    /// The replica that the task comes from. Some kinds of tasks have none.
    pub(crate) fn source(&self) -> Option<&str> {
        self.source_replica.as_deref().filter(|source| !source.is_empty())
    }

    fn summary_message(&self, source: &str) -> Message {
        message!(
            "provider.clickhouse.task_summary",
            node = self.node.as_str(),
            table = relation_label(&self.database, &self.table),
            replica = self.replica_name.as_str(),
            task = self.node_name.as_str(),
            tries = self.num_tries,
            source = MessageValue::name(source)
        )
    }
}

/// Both names as a statement has to write them.
fn relation_label(database: &str, table: &str) -> MessageValue {
    match (written_name(database), written_name(table)) {
        (Some(database), Some(table)) => MessageValue::Text(format!("{database}.{table}")),
        _ => MessageValue::private_engine_text(format!("{database}.{table}")),
    }
}

/// A log has them in this form already.
fn logged_label(name: &str) -> MessageValue {
    match redact_identifier_chain_for_grammar(name, culprit_clickhouse_portable::PROFILE.grammar) {
        Some(written) if written == name => MessageValue::Text(written),
        _ => MessageValue::private_engine_text(name),
    }
}

impl ClickHouseViewEvent {
    fn summary_message(&self) -> Message {
        let request = self.initial_query_id.as_str();
        let duration = MessageValue::Duration(self.view_duration_ms as f64);
        let view = logged_label(&self.view_name);
        let destination = logged_label(&self.view_target);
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

/// The run of this ID that another log has seen at this time.
fn mention(node: &str, database: &str, query_id: &str, at_us: i64) -> ClickHouseRequestIdentity {
    ClickHouseRequestIdentity {
        node: node.into(),
        database: database.into(),
        query_id: query_id.into(),
        started_us: at_us,
        ended_us: at_us,
    }
}

impl ClickHouseObservation {
    /// The family of queries that this row is about. Each capture that has the family names it in the same way.
    pub(crate) fn query(&self) -> Option<NativeQueryIdentity> {
        let family = match self {
            Self::Failure(row) => &row.family,
            Self::DistributedRegression(row) => &row.family,
            Self::ExecutionPressure(row) => &row.family,
            Self::QueryFamily(row) => &row.family,
            Self::Execution(row) => &row.family,
            Self::SendingStop(row) => &row.family,
            Self::NodeStatement(row) | Self::RunningStatement(ClickHouseRunningStatement(row)) => &row.family,
            _ => return None,
        };
        let mut qualifiers = self.identity().qualifiers;
        qualifiers.retain(|name, _| ["node", "database"].contains(&name.as_str()));
        Some(NativeQueryIdentity { query_id: family.clone(), qualifiers })
    }

    /// What this row says about the run that it names, besides that it was there.
    pub(crate) fn says_about_its_run(&self) -> Option<ClickHouseMention> {
        match self {
            Self::DistributedRegression(row) => {
                (row.part_of_the_query() == Some(StatementPart::DidTheWork)).then_some(ClickHouseMention::ReadMoreRows)
            }
            Self::AsyncInsert(row) => Some(match row.outcome() {
                Some(AsyncInsertStatus::ParsingError) => ClickHouseMention::SentMalformedRows,
                _ => ClickHouseMention::Ran,
            }),
            Self::ViewEvent(_) => Some(ClickHouseMention::Ran),
            _ => None,
        }
    }

    pub fn execution_lookup(&self, target: &DatabaseIdentity) -> Option<ClickHouseInvestigation> {
        let (request, table, earlier_request) = match self {
            Self::Failure(failure) => {
                let table = match failure.tables.as_slice() {
                    [table] if failure.total_tables == 1 => {
                        plain_name(table).strip_prefix(&format!("{}.", target.database)).map(str::to_owned)
                    }
                    _ => None,
                };
                (failure.request(), table, None)
            }
            Self::DistributedRegression(regression) => (regression.request(), None, regression.earlier_request()),
            Self::ExecutionPressure(row) => (row.request.clone(), None, None),
            Self::AsyncInsert(row) => (mention(&row.node, &row.database, &row.query_id, row.queued_us), None, None),
            Self::ViewEvent(row) => {
                (mention(&row.node, &row.database, &row.initial_query_id, row.ended_us), None, None)
            }
            _ => return None,
        };
        let mentioned = self.says_about_its_run();
        let lookup = ClickHouseInvestigation { target: target.clone(), request, mentioned, table, earlier_request };
        let asked = [Some(&lookup.request), lookup.earlier_request.as_ref()];
        let can_be_asked = asked.into_iter().flatten().all(ClickHouseRequestIdentity::has_its_own_id);
        (lookup.is_valid() && can_be_asked).then_some(lookup)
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
            && names_table(&failure.tables, &minute.database, &minute.table)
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
                running = row.running_queries,
                merges = row.merges,
                mutations = row.mutations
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
                window = MessageValue::Duration(row.window().num_milliseconds() as f64),
                runs = row.recent_runs
            ),
            Self::ViewEvent(row) => row.summary_message(),
            Self::Replica(row) => row.summary_message(None),
            Self::ReplicationTask(row) => {
                row.source().map_or_else(|| self.table_summary(), |source| row.summary_message(source))
            }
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

    /// The trouble that this row shows, and how far it goes.
    fn shown(&self) -> Option<(ClickHouseIncident, Extent)> {
        if !self.is_valid() {
            return None;
        }
        ClickHouseIncident::ALL.iter().find_map(|kind| Some((*kind, (kind.declared().shown_by)(self)?)))
    }

    /// What this row adds to its trouble. Empty if it shows none.
    pub fn incident_extent(&self) -> Extent {
        self.shown().map(|(_, extent)| extent).unwrap_or_default()
    }

    pub fn incident(&self) -> Option<ClickHouseIncident> {
        self.shown().map(|(incident, _)| incident)
    }
}
