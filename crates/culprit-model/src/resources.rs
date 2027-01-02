//! Normalized snapshot resource measurements. Exact native observations remain beside these values.

mod connection_outcomes;
mod file_identity;
mod file_io;
mod unlisted_files;
pub use connection_outcomes::{
    ConnectionOutcomeAvailability, ConnectionOutcomeMetricKind, ConnectionOutcomeMetricSpec,
    ConnectionOutcomeObservation, ConnectionOutcomeProfile, ConnectionOutcomeProperties, native_connection_rate,
};
pub use file_identity::StorageIdentities;
pub use file_io::FileIoCounters;
pub use unlisted_files::UnlistedFiles;

use crate::ClientName;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    Counter, FileKind, MeasurementContext, cause::CauseSubject, format, identity::ScanReference, t, waits::SignalScope,
};

pub use crate::plan::deadlock::DeadlockReport;

/// What the native data-I/O utilization percentage accounts for. Its measurement scope and limit denominator
/// remain independent; an unknown deployment must not inherit conventional storage semantics.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DataIoAccounting {
    #[default]
    Unknown,
    /// Governed data-file I/O includes both reads and writes; it is independent of transaction-log throughput.
    DataFiles,
    /// Local SSD operations from the compute cache and temporary database, excluding remote page-server I/O.
    ComputeLocalSsd,
}
impl DataIoAccounting {
    /// A mixed population has no common accounting basis. The original samples remain independently available.
    pub fn common(values: impl IntoIterator<Item = Self>) -> Option<Self> {
        let mut values = values.into_iter();
        let first = values.next()?;
        values.all(|value| value == first).then_some(first)
    }

    pub fn label_message(self) -> crate::i18n::Message {
        match self {
            Self::Unknown => crate::message!("core.resource_io.unknown.label"),
            Self::DataFiles => crate::message!("core.resource_io.data_files.label"),
            Self::ComputeLocalSsd => crate::message!("core.resource_io.compute_local_ssd.label"),
        }
    }
    pub fn label(self) -> String {
        self.label_message().render()
    }

    pub fn meaning(self) -> String {
        self.meaning_message().render()
    }

    pub fn meaning_message(self) -> crate::i18n::Message {
        match self {
            Self::Unknown => crate::message!("core.resource_io.unknown.meaning"),
            Self::DataFiles => crate::message!("core.resource_io.data_files.meaning"),
            Self::ComputeLocalSsd => crate::message!("core.resource_io.compute_local_ssd.meaning"),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum ResourceUnit {
    Percent,
    Cores,
    Bytes,
    DatabaseTransactionUnits,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum ResourceStatistic {
    Mean,
    Maximum,
    Point,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum ResourceLimitBasis {
    DatabaseLimit,
    InstanceLimit,
    PoolLimit,
    Absolute,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ResourceMetricSample {
    /// Stable machine identifier, independent of translated labels or the destination schema.
    pub key: String,
    pub unit: ResourceUnit,
    pub scope: crate::MeasurementScope,
    pub statistic: ResourceStatistic,
    /// None when the native source does not establish an aggregation period.
    pub period_ms: Option<u32>,
    pub limit_basis: ResourceLimitBasis,
    /// A native NULL remains unknown, never a measured zero.
    pub value: Option<f64>,
}
/// Validate the complete original row, including a bounded lookahead row discarded during pagination.
pub fn valid_resource_measurement(at: &str, replica_id: Option<&str>, metrics: &[ResourceMetricSample]) -> bool {
    let mut keys = std::collections::HashSet::new();
    crate::parse_utc_instant(at).is_ok()
        && replica_id.is_none_or(|id| !id.is_empty() && id.len() <= 128 && id.chars().all(|ch| !ch.is_control()))
        && (1..=64).contains(&metrics.len())
        && metrics
            .iter()
            .all(|metric| metric.is_valid() && keys.insert((metric.key.as_str(), metric.scope, metric.statistic)))
}

impl ResourceMetricSample {
    /// A capacity denominator does not change which resource was measured. Broader or unresolved
    /// context can explain a symptom but cannot be charged to the subject of this collection.
    pub fn describes_subject(&self, scope: crate::MeasurementScope) -> bool {
        self.scope == scope
    }

    pub fn is_valid(&self) -> bool {
        !self.key.is_empty()
            && self.key.len() <= 128
            && self
                .key
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.'))
            && self.period_ms != Some(0)
            && self.value.is_none_or(|value| value.is_finite() && value >= 0.0)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ResourceMeasurement<Role> {
    pub data_io_accounting: DataIoAccounting,
    /// Native UTC timestamp. The collection window selects samples without prorating their values.
    pub at: String,
    /// Native replica identity only when the source binds this historical row to that member. A role code or
    /// the current reader's ReplicaID does not establish this relationship; a pool sample invents neither.
    pub replica_id: Option<String>,
    /// The source-reported role observed while reading this row, not proof of the role at its historical timestamp.
    /// Missing never supplies a primary, member identity or ownership.
    pub replica_role: Option<Role>,
    pub metrics: Vec<ResourceMetricSample>,
}
impl<Role> ResourceMeasurement<Role> {
    pub fn is_valid(&self) -> bool {
        valid_resource_measurement(&self.at, self.replica_id.as_deref(), &self.metrics)
    }

    fn chart_values(&self) -> [Option<f64>; 5] {
        [
            ("cpu", ResourceStatistic::Mean),
            ("data-io", ResourceStatistic::Mean),
            ("log-write", ResourceStatistic::Mean),
            ("memory", ResourceStatistic::Mean),
            ("workers", ResourceStatistic::Maximum),
        ]
        .map(|(key, statistic)| {
            self.metrics
                .iter()
                .find(|metric| {
                    metric.key == key
                        && metric.scope == crate::MeasurementScope::Database
                        && metric.unit == ResourceUnit::Percent
                        && metric.statistic == statistic
                        && metric.limit_basis == ResourceLimitBasis::DatabaseLimit
                })
                .and_then(|metric| metric.value)
        })
    }
}

/// The portable chart has no retained evidence. A native snapshot binds the optional
/// measurement by its original position and checks that every displayed value agrees.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ResourceSample<Measurement = ()> {
    pub measurement: Measurement,
    pub data_io_accounting: DataIoAccounting,
    pub at: String,
    pub cpu_pct: Option<f64>,
    pub data_io_pct: Option<f64>,
    pub log_write_pct: Option<f64>,
    pub memory_pct: Option<f64>,
    pub workers_pct: Option<f64>,
}

impl<Role> ResourceSample<Option<Box<ResourceMeasurement<Role>>>> {
    /// Chart dimensions use the canonical metric contract, not native names or a provider identity. Other native
    /// scopes and dimensions remain in the original measurement and cannot replace database utilization.
    pub fn from_measurement(measurement: ResourceMeasurement<Role>) -> Self {
        let [cpu_pct, data_io_pct, log_write_pct, memory_pct, workers_pct] = measurement.chart_values();
        Self {
            at: measurement.at.clone(),
            data_io_accounting: measurement.data_io_accounting,
            measurement: Some(Box::new(measurement)),
            cpu_pct,
            data_io_pct,
            log_write_pct,
            memory_pct,
            workers_pct,
        }
    }

    pub fn has_consistent_measurement(&self) -> bool {
        self.measurement.as_deref().is_none_or(|measurement| self.matches_measurement(measurement))
    }
}

impl<Measurement> ResourceSample<Measurement> {
    pub fn matches_measurement<Role>(&self, measurement: &ResourceMeasurement<Role>) -> bool {
        measurement.is_valid()
            && self.at == measurement.at
            && self.data_io_accounting == measurement.data_io_accounting
            && [self.cpu_pct, self.data_io_pct, self.log_write_pct, self.memory_pct, self.workers_pct]
                == measurement.chart_values()
    }

    pub fn map_measurement<T>(self, project: impl FnOnce(Measurement) -> T) -> ResourceSample<T> {
        ResourceSample {
            measurement: project(self.measurement),
            data_io_accounting: self.data_io_accounting,
            at: self.at,
            cpu_pct: self.cpu_pct,
            data_io_pct: self.data_io_pct,
            log_write_pct: self.log_write_pct,
            memory_pct: self.memory_pct,
            workers_pct: self.workers_pct,
        }
    }

    /// Only measured data-I/O values participate in the accounting population. Unknown is explicit; different
    /// known bases cannot be pooled into one utilization verdict.
    pub fn common_data_io_accounting(samples: &[Self]) -> Option<DataIoAccounting> {
        DataIoAccounting::common(
            samples
                .iter()
                .filter(|sample| {
                    sample.data_io_pct.is_some_and(|value| value.is_finite() && (0.0..=100.0).contains(&value))
                })
                .map(|sample| sample.data_io_accounting),
        )
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum SignalUnit {
    Percent,
    PerSecond,
    PerHour,
    Count,
    Bytes,
    Milliseconds,
    Seconds,
}

/// Engine-declared normalization metadata for one pressure signal key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignalRule {
    pub key: &'static str,
    /// Localized explanation replacing `signal.healthy` and forcing `SignalStatus::Info`.
    pub explain: Option<crate::i18n::CatalogKey<'static>>,
    /// Localized base label overriding `signal.label_message` before server-scope wrapping.
    pub label: Option<crate::i18n::CatalogKey<'static>>,
    /// A platform on which this source cannot identify the admitted measurement.
    pub unavailable_on: Option<crate::platform::Platform>,
    /// When `SignalScope::Now` and `value > 0.0`, grade as `Watch` with `health.queue_now`.
    pub watch_nonzero_now: bool,
}

impl SignalRule {
    pub const fn new(key: &'static str) -> Self {
        Self { key, explain: None, label: None, unavailable_on: None, watch_nonzero_now: false }
    }

    pub const fn explain(key: &'static str, explain: crate::i18n::CatalogKey<'static>) -> Self {
        Self { explain: Some(explain), ..Self::new(key) }
    }
}

/// Shared meanings are available only to the engine profiles that declare these readings.
#[cfg(feature = "native-profile")]
impl SignalRule {
    pub const DEADLOCKS: Self = Self::explain(signal_id::DEADLOCKS, crate::catalog_key!("health.explain.deadlocks"));
    pub const NEW_CONNECTIONS: Self =
        Self::explain(signal_id::NEW_CONNECTIONS, crate::catalog_key!("health.explain.new_connections"));
    pub const SESSION_LENGTH: Self =
        Self::explain(signal_id::SESSION_LENGTH, crate::catalog_key!("health.explain.session_length"));
    pub const SESSIONS_ABANDONED: Self =
        Self::explain(signal_id::SESSIONS_ABANDONED, crate::catalog_key!("health.explain.sessions_abandoned"));
    pub const OLDEST_TRANSACTION: Self = Self::new(signal_id::OLDEST_TRANSACTION);
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum SignalStatus {
    Good,
    Info,
    Watch,
    Bad,
}

/// Inclusive limits in the measurement's native unit. A bad reading also crosses the watch limit.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SignalThresholds {
    AtLeast { watch: f64, bad: f64 },
    AtMost { watch: f64, bad: f64 },
}

impl SignalThresholds {
    fn status(self, value: f64) -> SignalStatus {
        let (watch, bad) = match self {
            Self::AtLeast { watch, bad } => (value >= watch, value >= bad),
            Self::AtMost { watch, bad } => (value <= watch, value <= bad),
        };
        if bad {
            SignalStatus::Bad
        } else if watch {
            SignalStatus::Watch
        } else {
            SignalStatus::Good
        }
    }
}

/// Canonical pressure signal keys shared between engine collectors and check contracts.
pub mod signal_id {
    macro_rules! signal_keys {
        ($($name:ident = $key:literal;)+) => {
            $(pub const $name: &str = $key;)+

            /// Only built-in metric identifiers are suitable for ungranted publication.
            /// A plugin or capture can supply any string as its local key.
            pub fn is_declared(key: &str) -> bool {
                matches!(key, $($name)|+)
            }
        };
    }

    signal_keys! {
        MEMORY_GRANTS_PENDING = "memory-grants-pending";
        GRANT_WAIT_MS = "grant-wait-ms";
        ROW_LOCK_AVG = "row-lock-avg";
        ROW_LOCK_WAITS = "row-lock-waits";
        ROW_LOCK_TIME = "row-lock-time";
        METADATA_LOCK_TIME = "metadata-lock-time";
        CHECKPOINTS = "checkpoints";
        CHECKPOINTS_REQUESTED = "checkpoints-requested";
        COMPILES_PER_BATCH = "compiles-per-batch";
        RECOMPILES_PER_BATCH = "recompiles-per-batch";
        BATCH_REQUESTS = "batch-requests";
        DATABASE_COMPILES = "database-compiles";
        DATABASE_COMPILE_TIME = "database-compile-time";
        COMPILATION_WAITING = "compilation-waiting";
        CONNECTIONS = "connections";
        MAX_USED_CONNECTIONS = "max-used-connections";
        MAX_USED_CONNECTIONS_AGO = "max-used-connections-ago";
        NEW_CONNECTIONS = "new-connections";
        SESSION_LENGTH = "session-length";
        SESSIONS_ABANDONED = "sessions-abandoned";
        POOLED_REUSE = "pooled-reuse";
        THREAD_CACHE_MISSES = "thread-cache-misses";
        WORKERS_WAITING = "workers-waiting";
        THREADPOOL_WAITING = "threadpool-waiting";
        THREADPOOL_WAIT_MS = "threadpool-wait-ms";
        THREADPOOL_WAITS = "threadpool-waits";
        OLDEST_TRANSACTION = "oldest-transaction";
        VERSION_STORE = "version-store";
        PERSISTENT_VERSION_STORE = "persistent-version-store";
        HISTORY_LENGTH = "history-length";
        CACHE_HIT = "cache-hit";
        BUFFER_POOL_HIT = "buffer-pool-hit";
        BUFFER_POOL_READS = "buffer-pool-reads";
        TMP_DISK_TABLES = "tmp-disk-tables";
        TEMP_BYTES = "temp-bytes";
        PAGE_LIFE = "page-life";
        DATA_IO = "data-io";
        MEMORY_USE = "memory-use";
        SIGNAL_WAIT = "signal-wait";
        BUFFER_POOL_WAIT_FREE = "buffer-pool-wait-free";
        COMMITS = "commits";
        DEADLOCKS = "deadlocks";
        QUESTIONS = "questions";
        RECOMPILES = "recompiles";
        ROLLBACKS = "rollbacks";
        THREADS_RUNNING = "threads-running";
        WAL_BUFFERS_FULL = "wal-buffers-full";
        CPU_USE = "cpu-use";
        LOG_WRITE_USE = "log-write-use";
        WORKERS_USE = "workers-use";
    }
}

/// One health number, with the threshold stated in words so nobody has to know it by heart.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct Signal {
    /// Stable key, e.g. compiles-per-batch, cache-hit, checkpoints-requested.
    pub key: String,
    pub label: String,
    pub value: f64,
    pub unit: SignalUnit,
    pub scope: SignalScope,
    /// What healthy looks like, e.g. "under 10% is healthy". The source records it and analysis can override it.
    pub healthy: Option<crate::LocalizedText>,
    pub status: SignalStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub measurement_scope: Option<crate::MeasurementScope>,
    /// For a resource with a cap: how often it reached it. `None` for every other number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub limit: Option<LimitUse>,
    /// How many hours the server counted for this value, up to the scan. `None` where the source doesn't say it, for
    /// example because somebody may have reset the counter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub counted_hours: Option<f64>,
    /// The earliest moment from which the server can have counted this value, so that no rate over it is too high.
    /// `counted_hours` is the time that is sure instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub counted_from: Option<crate::CountedFrom>,
    pub label_message: crate::i18n::Message,
}

/// How often a capped resource ran at its limit.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct LimitUse {
    /// The percentage of the limit from which the resource counts as at it.
    pub from: f64,
    /// The share of the samples that reached it, from 0 to 1.
    pub share: f64,
}

impl Signal {
    /// The label with its recipe, for a view that repeats it.
    pub fn recorded_label(&self) -> crate::LocalizedText {
        crate::LocalizedText::from_render(self.label.clone(), self.label_message.clone())
    }

    /// An instantaneous queue depth counts requests in this database. Totals and
    /// observations shared with other databases cannot prove the queue is empty.
    pub fn current_database_queue(&self) -> Option<f64> {
        (self.scope == SignalScope::Now
            && self.measurement_scope == Some(crate::MeasurementScope::Database)
            && self.unit == SignalUnit::Count
            && self.value >= 0.0
            && self.value.fract() == 0.0)
            .then_some(self.value)
    }

    pub fn new(
        key: &str,
        label: impl Into<crate::i18n::Message>,
        value: f64,
        unit: SignalUnit,
        scope: SignalScope,
    ) -> Signal {
        let message = label.into();
        Signal {
            key: key.into(),
            label: message.render(),
            value,
            unit,
            scope,
            healthy: None,
            status: SignalStatus::Info,
            measurement_scope: None,
            limit: None,
            counted_hours: None,
            counted_from: None,
            label_message: message,
        }
    }

    /// A clock that ran backwards says nothing.
    pub fn counted_for(self, hours: Option<f64>) -> Self {
        Self { counted_hours: hours.filter(|hours| hours.is_finite() && *hours >= 0.0), ..self }
    }

    /// For a source that says exactly when its totals began: the longest time that they can have run is the sure one, too.
    pub fn counted_since(self, from: Option<crate::CountedFrom>, taken_at: &str) -> Self {
        let hours = from.as_ref().and_then(|from| from.hours_until(taken_at));
        Self { counted_from: from, ..self }.counted_for(hours)
    }

    /// The hours that the server can have counted this value at the most.
    pub fn hours_at_most(&self, taken_at: &str) -> Option<f64> {
        self.counted_from.as_ref()?.hours_until(taken_at)
    }

    /// Record the source's explanation without grading the value during acquisition.
    pub fn with_context(mut self, context: crate::i18n::Message) -> Self {
        self.healthy = Some(context.into());
        self
    }

    /// Restore the source wording before applying the current report's scope and finding rules.
    pub fn render_messages(&mut self) {
        self.label = self.label_message.render();
        if let Some(healthy) = &mut self.healthy {
            healthy.render();
        }
    }

    /// Record the healthy range for replay and grade the measured value at capture time.
    pub fn graded(mut self, healthy: crate::i18n::Message, thresholds: SignalThresholds) -> Signal {
        self.healthy = Some(healthy.into());
        self.render_messages();
        self.status = thresholds.status(self.value);
        self
    }
}

/// What holds cleanup back: an open transaction in a session, or (PostgreSQL) a replication slot or a prepared
/// transaction, which keep the VACUUM horizon where they started just as a session does.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum CleanupHolder {
    #[default]
    Session,
    ReplicationSlot,
    PreparedTransaction,
}

/// What an open transaction (or a slot, or a prepared transaction) is doing, as its provider establishes it: what
/// held-cleanup decides on, said from the catalog ([`OpenTransaction::state_words`]). `Reported` leaves the engine's own
/// word in [`OpenTransaction::state`].
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum TransactionActivity {
    /// As the engine says in `state` (PostgreSQL's pg_stat_activity.state: active, fastpath function call).
    #[default]
    Reported,
    /// Its session is idle with the transaction open (MySQL Sleep, SQL Server sleeping, PostgreSQL idle in
    /// transaction; `state` keeps PostgreSQL's own word).
    IdleInTransaction,
    /// Its session is running a statement (MySQL, SQL Server).
    Running,
    /// A SQL Server snapshot reader: it keeps row versions in the version store.
    Snapshot,
    /// A replication slot with a consumer attached.
    SlotActive,
    /// A replication slot without a consumer.
    SlotInactive,
    /// A prepared transaction waiting to be committed or rolled back.
    Prepared,
}

/// The open transaction that holds the scanned database's cleanup back: the one whose snapshot or changes keep old row
/// versions (or log) alive. Collectors report only a transaction that does hold it: one in this database with a
/// snapshot or changes of its own (SQL Server, PostgreSQL), or one with a read view on a server whose undo history is
/// shared by every database (InnoDB).
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Default, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct OpenTransaction {
    pub catalog_only: bool,
    /// The session id; for a replication slot its name, for a prepared transaction its global id.
    pub session: String,
    /// How long it has been open. Zero when the engine doesn't say (a replication slot).
    pub seconds: f64,
    /// A saved scan can still hold a password in it.
    #[serde(default, deserialize_with = "saved_program")]
    pub program: Option<ClientName>,
    /// What it's doing, as a fact: what held-cleanup decides on, and what [`OpenTransaction::state_words`] says.
    pub activity: TransactionActivity,
    /// The engine's own word for what it's doing (PostgreSQL's pg_stat_activity.state), shown as data; `None` where
    /// the activity says it all.
    pub state: Option<String>,
    /// Bytes of old versions held (SQL Server version store of this database).
    pub held_bytes: Option<f64>,
    /// What it is: a session, a replication slot or a prepared transaction.
    pub holder: CleanupHolder,
    /// Transactions started since its snapshot (PostgreSQL `age(backend_xmin)`): how far back it holds the horizon.
    pub xid_age: Option<f64>,
    /// It changed data in the scanned database and hasn't committed (SQL Server, MySQL): its locks stay held, and on
    /// SQL Server the log can't be reused past its first change.
    pub wrote: Option<bool>,
    /// The database its session is connected to, when that may not be the scanned one (MySQL: InnoDB's purge is the
    /// whole server's, so a transaction in another database holds this one's cleanup too).
    pub database: Option<String>,
}

impl OpenTransaction {
    /// What it's doing, in the reader's language: the activity said from the catalog, or the engine's own word where it
    /// gives one ("idle in transaction", "snapshot", "inactive slot").
    pub fn state_words(&self) -> Option<String> {
        let own = || self.state.clone();
        Some(match self.activity {
            TransactionActivity::Reported => return own(),
            TransactionActivity::IdleInTransaction => {
                own().unwrap_or_else(|| t!("model.transaction.state.idle_in_transaction"))
            }
            TransactionActivity::Running => t!("model.transaction.state.running"),
            TransactionActivity::Snapshot => t!("model.transaction.state.snapshot"),
            TransactionActivity::SlotActive => t!("model.transaction.state.slot_active"),
            TransactionActivity::SlotInactive => t!("model.transaction.state.slot_inactive"),
            TransactionActivity::Prepared => t!("model.transaction.state.prepared"),
        })
    }
}

/// Pressure signals from cheap counters, collected with every scan.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Default, crate::EngineOwners)]
#[ts(rename = "PortablePressure")]
#[engine_owners(api = crate)]
pub struct Pressure {
    pub signals: Vec<Signal>,
    pub oldest_transaction: Option<OpenTransaction>,
    /// Read and write latency per database file (or kind of I/O), since startup. Of many files, those that took longest.
    pub files: Vec<FileIo>,
    /// The other files that were read, added up. An average over all files needs them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<UnlistedFiles>>", optional)]
    pub unlisted_files: Vec<UnlistedFiles>,
    /// Replicas and replication slots, and how far behind they are.
    pub replicas: Vec<Replica>,
    /// Logical processors the server schedules work on (SQL Server `cpu_count`), when the engine says.
    pub cpus: Option<f64>,
    /// NUMA nodes those processors are split into (SQL Server), when the engine says.
    pub numa_nodes: Option<f64>,
    /// How long each limit was reached lately, from every capture that measured it. `None` if nobody added them up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub limits: Option<Vec<TimeAtLimit>>,
}

/// How long something was near its limit, of the seconds that somebody measured.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct TimeAtLimit {
    pub limit: CauseSubject,
    /// From the first measured second to the last one, with the gaps between them.
    pub span_seconds: f64,
    pub measured_seconds: f64,
    /// Close to the limit, with the seconds that reached it.
    pub near_seconds: f64,
    pub reached_seconds: f64,
    /// The highest share of the limit that one sample had, in percent.
    pub highest_percent: f64,
}

impl Pressure {
    /// The start that all totals since the server's start share. `None` if they differ or bring none.
    pub fn counted_from(&self) -> Option<&crate::CountedFrom> {
        let totals = self.signals.iter().filter(|signal| signal.scope == SignalScope::SinceStartup);
        crate::CountedFrom::shared(totals.map(|signal| signal.counted_from.as_ref()))
    }

    /// The order of duplicate observations cannot determine which value is authoritative.
    fn signal_index(&self, key: &crate::MetricKey) -> Option<usize> {
        let mut positions = self.signals.iter().enumerate().filter(|(_, s)| s.key == key.as_str());
        let (index, _) = positions.next()?;
        positions.next().is_none().then_some(index)
    }

    pub fn signal(&self, key: &crate::MetricKey) -> Option<&Signal> {
        self.signals.get(self.signal_index(key)?)
    }

    pub fn signal_mut(&mut self, key: &crate::MetricKey) -> Option<&mut Signal> {
        let index = self.signal_index(key)?;
        self.signals.get_mut(index)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum IoAccounting {
    /// Operations at the native storage interface. A measured delay does not establish a hardware fault.
    StorageOperation,
    /// Cache pages serviced; one storage request can account for multiple pages.
    CachePage,
    /// A remote page response, which can include page replay/catch-up and transfer time.
    PageServerResponse,
    /// Durable log-service writes on a native writer, rather than writes to a local log device.
    LogServiceWrite,
    /// Native bookkeeping does not describe an actual storage operation.
    Simulated,
    /// Replica accounting does not measure transaction-log hardening on that replica.
    ReplicaLogAccounting,
    /// Temporary log work that does not provide transaction commit durability.
    NonDurableLog,
    /// Counters exist, but their operation meaning has not been established.
    Unknown,
}

impl IoAccounting {
    pub const fn key(self) -> &'static str {
        match self {
            Self::StorageOperation => "storage-operation",
            Self::CachePage => "cache-page",
            Self::PageServerResponse => "page-server-response",
            Self::LogServiceWrite => "log-service-write",
            Self::Simulated => "simulated",
            Self::ReplicaLogAccounting => "replica-log-accounting",
            Self::NonDurableLog => "non-durable-log",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Hash, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct FileIoContext {
    pub read: IoAccounting,
    pub write: IoAccounting,
    /// A native replica identifier local to this source; neither a globally unique ID nor a counter reset epoch.
    pub replica_id: Option<String>,
}

impl FileIoContext {
    pub const STORAGE: Self =
        Self { read: IoAccounting::StorageOperation, write: IoAccounting::StorageOperation, replica_id: None };
    pub const UNKNOWN: Self = Self { read: IoAccounting::Unknown, write: IoAccounting::Unknown, replica_id: None };

    pub fn is_valid(&self) -> bool {
        matches!(
            self.read,
            IoAccounting::StorageOperation
                | IoAccounting::CachePage
                | IoAccounting::PageServerResponse
                | IoAccounting::ReplicaLogAccounting
                | IoAccounting::Unknown
        ) && matches!(
            self.write,
            IoAccounting::StorageOperation
                | IoAccounting::CachePage
                | IoAccounting::LogServiceWrite
                | IoAccounting::Simulated
                | IoAccounting::ReplicaLogAccounting
                | IoAccounting::NonDurableLog
                | IoAccounting::Unknown
        ) && self
            .replica_id
            .as_ref()
            .is_none_or(|id| !id.is_empty() && id.len() <= MAX_REPLICA_ID_BYTES && !id.chars().any(char::is_control))
    }
}

const MAX_REPLICA_ID_BYTES: usize = 256;

/// A source-qualified logical file size. Unknown metadata is represented by `None`, separately from zero.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum FileSize {
    NotApplicable,
    Bytes { bytes: Counter },
}

/// The file's configured maximum, not database capacity, free space or permission to grow automatically.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum FileSizeLimit {
    NoGrowth,
    /// No fixed maximum is configured for this file. Storage, database and platform limits still apply.
    Unlimited,
    Bytes {
        bytes: Counter,
    },
}

impl FileSizeLimit {
    pub fn is_valid(&self) -> bool {
        match self {
            Self::NoGrowth | Self::Unlimited => true,
            Self::Bytes { bytes } => bytes.get() > 0,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum FileScope {
    Database,
    Server,
}

impl From<FileScope> for crate::MeasurementScope {
    fn from(scope: FileScope) -> Self {
        match scope {
            FileScope::Database => Self::Database,
            FileScope::Server => Self::Server,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum FileWriteOperation {
    Write,
    Flush,
}

/// Reads and writes against one database file (or, on PostgreSQL, one kind of I/O), since the server started or
/// its statistics were reset. Latency is time per operation as the engine measured it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct FileIo {
    /// The file's logical name or path; on PostgreSQL the kind of object read ("tables and indexes").
    pub name: String,
    pub kind: FileKind,
    pub context: FileIoContext,
    /// The database the file belongs to, when the engine says (tempdb, the scanned database).
    pub database: Option<String>,
    pub reads: f64,
    /// Total time reads took; `None` when the engine doesn't time them (PostgreSQL without track_io_timing).
    pub read_ms: Option<f64>,
    /// Exact cumulative milliseconds introduced by native read I/O resource governance, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub queued_read_ms: Option<Counter>,
    pub read_bytes: Option<f64>,
    pub writes: f64,
    pub write_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub queued_write_ms: Option<Counter>,
    pub write_bytes: Option<f64>,
    /// Independent catalog gauges. They do not enter I/O deltas or establish available capacity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub logical_size: Option<FileSize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub maximum_size: Option<FileSizeLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub scope: Option<FileScope>,
    /// This source's own reset timestamp; another source's reset is not its measurement period.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub stats_reset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub write_operation: Option<FileWriteOperation>,
}

/// Origin of one measured allocation within its admitted storage read.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct StoragePointRef {
    pub source: String,
    pub key: String,
}

impl StoragePointRef {
    pub fn identifies(&self, source: &str, key: &str) -> bool {
        self.source == source && self.key == key
    }
}

/// Display quantities from an allocation sample. An attached origin keeps the exact native measurements authoritative.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct SpaceUsage {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub origin: Option<StoragePointRef>,
    pub parts: Vec<SpacePart>,
    pub name: String,
    pub kind: FileKind,
    pub scope: FileScope,
    pub total_bytes: f64,
    pub used_bytes: f64,
    pub growth_enabled: Option<bool>,
    pub limit_bytes: Option<f64>,
    pub reuse_wait: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct SpacePart {
    pub name: String,
    pub bytes: f64,
}

/// Identity of a measured storage source, without its display wording or counters.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Hash, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct FileReference {
    pub name: String,
    pub kind: FileKind,
    pub context: FileIoContext,
    pub database: Option<String>,
    pub scope: Option<FileScope>,
    pub stats_reset: Option<String>,
    pub write_operation: Option<FileWriteOperation>,
}

impl FileIo {
    pub fn reference(&self) -> FileReference {
        FileReference {
            name: self.name.clone(),
            kind: self.kind,
            context: self.context.clone(),
            database: self.database.clone(),
            scope: self.scope,
            stats_reset: self.stats_reset.clone(),
            write_operation: self.write_operation,
        }
    }
}

impl FileIo {
    pub fn has_recorded_details(&self) -> bool {
        self.queued_read_ms.is_some()
            || self.queued_write_ms.is_some()
            || self.logical_size.is_some()
            || self.maximum_size.is_some()
    }

    /// Independent native facts for this exact file; none are a current bottleneck or a derived capacity verdict.
    pub fn recorded_details(&self) -> Vec<String> {
        let mut details = Vec::new();
        for (direction, value) in [("read", &self.queued_read_ms), ("write", &self.queued_write_ms)] {
            if let Some(value) = value {
                details.push(t!(
                    "core.io.recorded.governance",
                    direction = direction,
                    milliseconds = format::digits(value.get().to_string())
                ));
            }
        }
        if let Some(size) = &self.logical_size {
            details.push(match size {
                FileSize::NotApplicable => t!("core.io.recorded.logical_not_applicable"),
                FileSize::Bytes { bytes } => {
                    t!("core.io.recorded.logical_bytes", bytes = format::digits(bytes.get().to_string()))
                }
            });
        }
        if let Some(limit) = &self.maximum_size {
            details.push(match limit {
                FileSizeLimit::NoGrowth => t!("core.io.recorded.maximum_no_growth"),
                FileSizeLimit::Unlimited => t!("core.io.recorded.maximum_unlimited"),
                FileSizeLimit::Bytes { bytes } => {
                    t!("core.io.recorded.maximum_bytes", bytes = format::digits(bytes.get().to_string()))
                }
            });
        }
        details
    }

    /// Which files the counters cover and since when, the date as people read it relative to the scan (`taken_at`), so
    /// the words stay the same whenever the report is read.
    pub fn coverage(&self, selected_database: &str, taken_at: &str) -> String {
        let database = self.database.as_deref().unwrap_or_default();
        let scope = match self.scope {
            Some(FileScope::Server) => "server",
            Some(FileScope::Database) if !database.is_empty() && database != selected_database => "named",
            Some(FileScope::Database) => "database",
            None => "unknown",
        };
        match self.stats_reset.as_deref() {
            // A date people read ("Oct 11", with the year when it isn't the scan's), never the raw timestamp.
            Some(at) => {
                t!(
                    "core.io.coverage.since",
                    scope = scope,
                    database = database,
                    at = format::friendly_date(at, taken_at)
                )
            }
            None => t!("core.io.coverage.unknown", scope = scope, database = database),
        }
    }

    pub fn avg_read_ms(&self) -> Option<f64> {
        self.read_ms
            .filter(|ms| {
                self.context.is_valid() && self.reads.is_finite() && self.reads > 0.0 && ms.is_finite() && *ms >= 0.0
            })
            .map(|ms| ms / self.reads)
    }

    pub fn avg_write_ms(&self) -> Option<f64> {
        self.write_ms
            .filter(|ms| {
                self.context.is_valid() && self.writes.is_finite() && self.writes > 0.0 && ms.is_finite() && *ms >= 0.0
            })
            .map(|ms| ms / self.writes)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum ReplicaRole {
    /// A copy this server sends changes to (PostgreSQL pg_stat_replication, SQL Server availability replicas).
    Replica,
    /// This server is the copy; the lag is its own (PostgreSQL standby, MySQL/MariaDB replica).
    ThisServer,
    /// A replication slot that keeps WAL for a consumer (PostgreSQL).
    Slot,
}

/// How a replica, this server or a slot stands, as its provider establishes it from the engine's own fields: what
/// replica-lag decides on, said from the catalog ([`Replica::state_words`]). `Reported` leaves the engine's own word in
/// [`Replica::state`].
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum ReplicaCondition {
    /// Running as the engine reports it: `state` holds its word (streaming, catchup, SYNCHRONIZED, a WAL receiver's
    /// status).
    #[default]
    Reported,
    /// Both MySQL replication threads run.
    Replicating,
    /// MySQL's I/O thread is off (`state` keeps the thread's own value: No, Connecting).
    ReceivingStopped,
    /// MySQL's SQL thread is off.
    ApplyingStopped,
    /// Replication stopped: both MySQL threads off with an error, a PostgreSQL WAL receiver that says it stopped, or
    /// SQL Server's NOT SYNCHRONIZING. `state` keeps the engine's word when it has one.
    Stopped,
    /// Both MySQL threads report No without a recorded error. Intent and promotion history remain unknown.
    ThreadsStopped,
    /// A PostgreSQL standby meant to stream (primary_conninfo set) without a WAL receiver.
    NotReceiving,
    /// A PostgreSQL standby without a WAL receiver that restores WAL from an archive.
    RestoringFromArchive,
    /// A PostgreSQL standby neither streaming nor set up to (whether it would is unknown).
    NotStreaming,
    /// A replication slot with a consumer attached.
    SlotActive,
    /// A replication slot without a consumer.
    SlotInactive,
}

impl ReplicaCondition {
    /// Whether replication has stopped: a thread off, a receiver missing or stopped, the engine's own stop.
    pub fn is_stopped(self) -> bool {
        matches!(self, Self::ReceivingStopped | Self::ApplyingStopped | Self::Stopped | Self::NotReceiving)
    }
}

/// How far a copy of the data is behind, as the engine reports it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct Replica {
    /// Replica, application or slot name (database text). A saved scan can still hold a password in it.
    #[serde(deserialize_with = "without_secrets")]
    pub name: String,
    pub role: ReplicaRole,
    /// How it stands, as a fact: what replica-lag decides on, and what [`Replica::state_words`] says.
    pub condition: ReplicaCondition,
    /// The engine's own word for what it's doing (streaming, catchup, SYNCHRONIZED, NOT SYNCHRONIZING, MySQL's I/O
    /// thread state), shown as data; `None` where the condition says it all.
    pub state: Option<String>,
    /// Synchronous or asynchronous, when known.
    pub sync: Option<String>,
    /// Native replication timing beyond an explicitly applicable configured delay. A last-replayed-commit age
    /// does not become replication latency merely because received WAL remains to be replayed.
    pub lag_seconds: Option<f64>,
    /// Bytes not yet applied (PostgreSQL replay lag, SQL Server redo queue) or kept for a slot.
    pub lag_bytes: Option<f64>,
    /// Bytes the primary hasn't sent yet (SQL Server log send queue).
    pub unsent_bytes: Option<f64>,
    /// The last replication error, as the engine reports it (database text).
    pub error: Option<String>,
    /// A delay it is configured to apply changes with, on purpose (MySQL SQL_Delay, PostgreSQL
    /// recovery_min_apply_delay); already taken out of `lag_seconds`.
    pub delay_seconds: Option<f64>,
    /// A logical consumer (a subscription, a CDC tool such as Debezium or Fivetran) rather than a copy of the server.
    pub logical: Option<bool>,
    /// How long a replication slot has been without a consumer (PostgreSQL 17+ `inactive_since`).
    pub inactive_seconds: Option<f64>,
    /// Whether a slot's WAL is still kept for it: reserved, extended, unreserved (about to be given up) or lost
    /// (PostgreSQL 13+).
    pub wal_status: Option<String>,
    /// WAL that can still be written before the slot is given up under max_slot_wal_keep_size; `None` when nothing
    /// caps what slots keep (PostgreSQL 13+ `safe_wal_size`).
    pub safe_wal_bytes: Option<f64>,
    /// The database a logical walsender or slot decodes (PostgreSQL); `None` for a physical one, which carries every
    /// database. Another database's consumer is that database's lag, though its slot keeps WAL for the whole server.
    pub database: Option<String>,
}

fn saved_program<'de, D: serde::Deserializer<'de>>(saved: D) -> Result<Option<ClientName>, D::Error> {
    Ok(Option::<ClientName>::deserialize(saved)?.map(|name| name.shown()))
}

fn without_secrets<'de, D: serde::Deserializer<'de>>(saved: D) -> Result<String, D::Error> {
    Ok(crate::without_secrets(&String::deserialize(saved)?).into_owned())
}

impl Replica {
    /// A replica, slot or this server by name, with nothing measured yet. PostgreSQL names a standby after the
    /// application that it reports.
    pub fn new(name: impl Into<String>, role: ReplicaRole) -> Replica {
        let name: String = name.into();
        Replica {
            name: crate::without_secrets(&name).into_owned(),
            role,
            condition: ReplicaCondition::Reported,
            state: None,
            sync: None,
            lag_seconds: None,
            lag_bytes: None,
            unsent_bytes: None,
            error: None,
            delay_seconds: None,
            logical: None,
            inactive_seconds: None,
            wal_status: None,
            safe_wal_bytes: None,
            database: None,
        }
    }

    /// How it stands, in the reader's language: the condition said from the catalog, with the engine's own word where
    /// it gives one ("not receiving", "receiving stopped (I/O thread: Connecting)", "streaming").
    pub fn state_words(&self) -> Option<String> {
        let own = || self.state.clone();
        Some(match self.condition {
            ReplicaCondition::Reported => return own(),
            ReplicaCondition::Stopped => own().unwrap_or_else(|| t!("model.replica.state.stopped")),
            ReplicaCondition::Replicating => t!("model.replica.state.replicating"),
            ReplicaCondition::ReceivingStopped => match own() {
                Some(thread) => t!("model.replica.state.receiving_stopped", thread = thread),
                None => t!("model.replica.state.receiving_stopped_unknown"),
            },
            ReplicaCondition::ApplyingStopped => t!("model.replica.state.applying_stopped"),
            ReplicaCondition::ThreadsStopped => t!("model.replica.state.stopped"),
            ReplicaCondition::NotReceiving => t!("model.replica.state.not_receiving"),
            ReplicaCondition::RestoringFromArchive => t!("model.replica.state.restoring_from_archive"),
            ReplicaCondition::NotStreaming => t!("model.replica.state.not_streaming"),
            ReplicaCondition::SlotActive => t!("model.replica.state.slot_active"),
            ReplicaCondition::SlotInactive => t!("model.replica.state.slot_inactive"),
        })
    }

    /// A logical consumer: a walsender or slot that decodes changes for a subscription or a CDC tool. Slots said so
    /// in `sync` (their type) before `logical` existed.
    pub fn is_logical(&self) -> bool {
        self.logical.unwrap_or(self.role == ReplicaRole::Slot && self.sync.as_deref() == Some("logical"))
    }
}

/// How big each table's data was at an earlier scan, to tell how fast it grows.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct SizeBaseline {
    /// When the earlier scan was taken (UTC, ISO 8601).
    pub taken_at: String,
    /// Bytes of each table's own rows (`schema.table`) then: its heap or clustered index, large values included.
    pub tables: BTreeMap<String, f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub reference: Option<ScanReference>,
}

impl SizeBaseline {
    /// Keep a baseline only when at least one table was measured.
    pub fn from_sizes(
        taken_at: &str,
        sizes: impl IntoIterator<Item = (String, f64)>,
        reference: ScanReference,
    ) -> Option<Self> {
        let tables: BTreeMap<_, _> =
            sizes.into_iter().map(|(table, bytes)| (table.to_ascii_lowercase(), bytes)).collect();
        (!tables.is_empty()).then(|| Self { taken_at: taken_at.into(), tables, reference: Some(reference) })
    }

    /// Bytes of `table` (`schema.table`) at the earlier scan.
    pub fn bytes(&self, table: &str) -> Option<f64> {
        self.tables.get(&table.to_ascii_lowercase()).copied()
    }
}

/// An earlier statement counter, bound to its original scan, database and measurement period.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CountBaseline {
    pub reference: ScanReference,
    pub measurement: MeasurementContext,
    pub count: Counter,
    pub restarted: bool,
}

impl CountBaseline {
    pub fn in_context(
        reference: ScanReference,
        then: Counter,
        now: Counter,
        before: &MeasurementContext,
        after: &MeasurementContext,
    ) -> Option<Self> {
        let baseline = Self { reference, measurement: before.clone(), count: then, restarted: false };
        match baseline.transition(now, after)? {
            crate::time::CounterTransition::Reset => Some(Self { restarted: true, ..baseline }),
            _ => Some(baseline),
        }
    }

    /// Check the original period on replay too. A reset does not tell how many entries left
    /// between the earlier observation and the reset.
    pub fn continued_delta(&self, now: Counter, after: &MeasurementContext) -> Option<u64> {
        if self.restarted || matches!(self.transition(now, after)?, crate::time::CounterTransition::Reset) {
            return None;
        }
        now.get().checked_sub(self.count.get())
    }

    fn transition(&self, now: Counter, after: &MeasurementContext) -> Option<crate::time::CounterTransition> {
        use crate::time::CounterTransition;
        if self.measurement.period.observed_at()? != self.reference.taken_at
            || self.reference.database.as_ref()? != &self.measurement.database
            || self.measurement.scope != crate::MeasurementScope::Database
        {
            return None;
        }
        match self.measurement.counter_transition(after) {
            CounterTransition::Reset => Some(CounterTransition::Reset),
            continued @ (CounterTransition::Continued | CounterTransition::Unmarked) if now >= self.count => {
                Some(continued)
            }
            _ => None,
        }
    }
}

/// Saved scan intent without provider selectors or observed coverage.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ScanRequestSummary {
    pub window_minutes: u32,
    pub top_queries: u32,
    pub plans: u32,
    pub population: PopulationIntent,
    pub collect_shared_resources: bool,
    pub collect_request_memory: bool,
    pub collect_native_failures: bool,
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    #[ts(as = "Option<std::collections::BTreeSet<crate::SourceId>>", optional)]
    pub optional_sources: std::collections::BTreeSet<crate::SourceId>,
}

impl ScanRequestSummary {
    pub fn requests_source(&self, source: &str) -> bool {
        self.optional_sources.contains(source)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum PopulationIntent {
    Default,
    Explicit,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_counter_delta_needs_its_original_database_clock_and_generation() {
        use crate::time::{MeasurementPeriod, MeasurementSource, ResetMarker};
        let database = crate::DatabaseIdentity::server(
            crate::EngineId::from_static("fixture"),
            "sample",
            "db.example",
            1234,
            None,
        );
        let at = "2026-03-01T10:00:00Z";
        let stamp = ScanReference { taken_at: at.into(), database: Some(database.clone()), id: None };
        let observed = |clock: &str, start: &str| MeasurementContext {
            database: database.clone(),
            source: MeasurementSource::Named("statements".into()),
            population: None,
            scope: crate::MeasurementScope::Database,
            period: MeasurementPeriod::Cumulative { observed_at: clock.into(), hours: None },
            reset: ResetMarker::At(start.into()),
        };
        let before = observed(at, "2026-03-01T00:00:00Z");
        let later = |start| observed("2026-03-01T11:00:00Z", start);
        let current = later("2026-03-01T00:00:01Z");
        let old = Counter::new(9_007_199_254_740_992);
        let now = Counter::new(old.get() + 1);
        let baseline =
            |count, after: &MeasurementContext| CountBaseline::in_context(stamp.clone(), old, count, &before, after);
        let prior = baseline(now, &current).unwrap();
        assert_eq!(prior.continued_delta(now, &current), Some(1));
        assert!(baseline(Counter::new(1), &current).is_none());
        for start in ["unknown", "2026-03-01T00:02:00Z", "2026-02-28T23:58:00Z"] {
            assert!(baseline(now, &later(start)).is_none());
        }
        let reset = later("2026-03-01T10:02:01Z");
        assert!(baseline(Counter::new(1), &reset).unwrap().restarted);
        assert!(prior.continued_delta(now, &reset).is_none());
        let mut detached = prior.clone();
        detached.reference.taken_at = "2026-03-01T09:00:00Z".into();
        assert!(detached.continued_delta(now, &current).is_none());
        let mut detached = prior;
        detached.reference.database = None;
        assert!(detached.continued_delta(now, &current).is_none());
    }

    #[test]
    fn size_baseline_keeps_measured_zeros_and_the_whole_row_footprint() {
        use crate::catalog::table_row_bytes;
        let taken_at = "2026-03-01T10:00:00Z";
        let source = ScanReference::dated(taken_at);
        assert!(SizeBaseline::from_sizes(taken_at, [], source.clone()).is_none());
        let readings = [
            ("sales.Orders", table_row_bytes(Some(7.0), Some(7.0), Some(3.0), Some(2.0))),
            ("sales.Mixed", table_row_bytes(Some(8.0), Some(7.0), None, Some(2.0))),
            ("sales.Unknown", table_row_bytes(None, None, Some(3.0), None)),
            ("sales.Empty", table_row_bytes(None, Some(0.0), Some(0.0), None)),
        ];
        let sizes = readings.into_iter().filter_map(|(name, bytes)| Some((name.into(), bytes?)));
        let baseline = SizeBaseline::from_sizes(taken_at, sizes, source.clone()).unwrap();
        assert_eq!(baseline.reference, Some(source));
        assert_eq!(baseline.bytes("Sales.ORDERS"), Some(12.0));
        assert_eq!(baseline.bytes("sales.Mixed"), Some(8.0));
        assert_eq!(baseline.bytes("sales.Unknown"), None);
        assert_eq!(baseline.bytes("sales.Empty"), Some(0.0));
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum OperationalCounterKind {
    ArchiveFailures,
    SubscriptionApplyErrors,
    SubscriptionSyncErrors,
    StandbyConflicts,
    RedoLogWaits,
    /// Cumulative failure events reported by a native statistics counter, not editable retained page-history rows.
    ChecksumFailures,
    ConnectionFailures,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
/// Native cumulative event counters. Mutable retained populations use their own typed historical reads.
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct OperationalCounter {
    pub kind: OperationalCounterKind,
    pub subject: String,
    pub scope: FileScope,
    pub count: f64,
    pub since: Option<String>,
    pub last_event_at: Option<String>,
    pub before: Option<crate::measurement::CounterReading>,
}

/// An admitted rate over its native reset and observation span.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ConnectionOutcomeRate {
    pub per_second: f64,
    pub seconds: f64,
    pub reset_at: String,
    pub observed_at: String,
}

/// Compiler working storage, independent of concurrent demand or cache size.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, Default, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CompilationMemory {
    pub average_kb: Option<f64>,
    pub last_kb: Option<f64>,
    pub maximum_kb: Option<f64>,
}

impl CompilationMemory {
    pub fn is_valid(&self) -> bool {
        [self.average_kb, self.last_kb, self.maximum_kb]
            .into_iter()
            .flatten()
            .all(|value| value.is_finite() && value >= 0.0)
    }

    pub fn is_measured(&self) -> bool {
        self.average_kb.is_some() || self.last_kb.is_some() || self.maximum_kb.is_some()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct SequenceCapacity {
    pub name: String,
    pub table: Option<String>,
    /// Decimal strings preserve BIGINT precision right up to exhaustion.
    pub current: String,
    pub increment: String,
    pub minimum: String,
    pub maximum: String,
    pub cycles: bool,
    /// A sequence may report the end of a reserved cache rather than the last value returned to a caller.
    pub allocated: bool,
}

/// Step counts from a native allocation point to its effective bound. They do not predict a failure time.
pub enum LowSequenceHeadroom {
    FewSteps(u16),
    SmallFraction(u128),
}

impl LowSequenceHeadroom {
    pub const FEW_STEPS_LIMIT: u16 = 10_000;

    /// A missing count on a boundary means no remaining steps.
    pub fn accepts_steps(steps: Option<std::num::NonZeroU16>) -> bool {
        steps.is_none_or(|steps| steps.get() <= Self::FEW_STEPS_LIMIT)
    }
}

impl SequenceCapacity {
    /// Keep a full signed 128-bit decimal, including a possible leading sign.
    pub fn is_valid_sample(&self) -> bool {
        const MAX_IDENTIFIER_BYTES: usize = 2048;
        const MAX_SIGNED_DECIMAL_BYTES: usize = 40;
        self.name.len() <= MAX_IDENTIFIER_BYTES
            && self.table.as_ref().is_none_or(|name| name.len() <= MAX_IDENTIFIER_BYTES)
            && [&self.current, &self.increment, &self.minimum, &self.maximum]
                .into_iter()
                .all(|value| value.len() <= MAX_SIGNED_DECIMAL_BYTES && value.parse::<i128>().is_ok())
    }

    pub fn low_headroom(&self) -> Option<LowSequenceHeadroom> {
        let (remaining, span) = self.remaining()?;
        if span == 0 {
            return None;
        }
        // A small absolute count is actionable only in the final tenth of the range.
        if remaining <= u128::from(LowSequenceHeadroom::FEW_STEPS_LIMIT) && remaining <= span / 10 {
            Some(LowSequenceHeadroom::FewSteps(remaining as u16))
        } else if remaining <= span / 100 {
            Some(LowSequenceHeadroom::SmallFraction(remaining))
        } else {
            None
        }
    }

    pub fn remaining(&self) -> Option<(u128, u128)> {
        let (now, step, min, max) = (
            self.current.parse::<i128>().ok()?,
            self.increment.parse::<i128>().ok()?,
            self.minimum.parse::<i128>().ok()?,
            self.maximum.parse::<i128>().ok()?,
        );
        if self.cycles || step == 0 || min > max {
            return None;
        }
        let remaining = if step > 0 {
            if now > max { 0 } else { max.abs_diff(now) }
        } else if now < min {
            0
        } else {
            now.abs_diff(min)
        };
        Some((remaining / step.unsigned_abs(), max.abs_diff(min) / step.unsigned_abs()))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum CleanupHorizon {
    Data,
    /// Non-shared catalogs of the selected database.
    Catalog,
    /// Catalogs shared across databases; database-filtered session views cannot establish this boundary.
    SharedCatalog,
}

/// So much log that a replica hasn't applied is worth attention.
pub const REPLICA_BEHIND_BYTES: u64 = 1_024 * 1_024 * 1_024;
/// Transaction distance warranting investigation of an observed cleanup retainer.
pub const CLEANUP_SLOT_ATTENTION_XIDS: u64 = 1_000_000;
/// Age warranting investigation of an observed cleanup retainer.
pub const CLEANUP_ATTENTION_AGE_SECONDS: u64 = 30 * 60;

#[cfg(test)]
mod signal_tests {
    use super::*;

    #[test]
    fn signal_limits_include_both_boundaries_in_each_direction() {
        let increasing = SignalThresholds::AtLeast { watch: 10.0, bad: 25.0 };
        let decreasing = SignalThresholds::AtMost { watch: 99.0, bad: 95.0 };
        for (limits, values) in
            [(increasing, [9.5, 10.0, 24.0, 25.0, 31.0]), (decreasing, [99.5, 99.0, 97.0, 95.0, 90.0])]
        {
            let statuses = values.map(|value| {
                Signal::new("ratio", "Ratio", value, SignalUnit::Percent, SignalScope::SinceStartup)
                    .graded("Measured range".into(), limits)
                    .status
            });
            assert_eq!(
                statuses,
                [SignalStatus::Good, SignalStatus::Watch, SignalStatus::Watch, SignalStatus::Bad, SignalStatus::Bad]
            );
        }
    }

    #[test]
    fn saved_replicas_require_the_observed_condition() {
        let replica = Replica::new("one", ReplicaRole::Replica);
        let mut saved = serde_json::to_value(&replica).unwrap();
        assert_eq!(serde_json::from_value::<Replica>(saved.clone()).unwrap().condition, replica.condition);
        saved["name"] = "App=orders;Pwd=pa55".into();
        assert_eq!(serde_json::from_value::<Replica>(saved.clone()).unwrap().name, "App=orders;Pwd=…");
        saved.as_object_mut().unwrap().remove("condition");
        assert!(serde_json::from_value::<Replica>(saved).is_err());
    }

    #[test]
    fn a_saved_transaction_is_read_without_the_password_in_its_program() {
        let mut saved = serde_json::to_value(OpenTransaction::default()).unwrap();
        assert_eq!(serde_json::from_value::<OpenTransaction>(saved.clone()).unwrap().program, None);
        saved["program"] = "App=orders;Pwd=pa55".into();
        let read: OpenTransaction = serde_json::from_value(saved).unwrap();
        assert_eq!(read.program.as_deref(), Some("App=orders;Pwd=…"));
    }

    /// What was counted for an unknown time has no rate. Nobody may see one that a wrong clock made up.
    #[test]
    fn a_total_counted_for_as_long_as_the_server_says_unless_its_clock_ran_backwards() {
        let total = || Signal::new("reads", "Reads", 7.0, SignalUnit::Count, SignalScope::SinceStartup);
        for hours in [0.0, 3.5] {
            assert_eq!(total().counted_for(Some(hours)).counted_hours, Some(hours));
        }
        for never in [-1.0, f64::INFINITY, f64::NAN] {
            assert_eq!(total().counted_for(Some(never)).counted_hours, None, "{never}");
        }
        let from = crate::UtcInstant::parse("2026-08-01T04:00:00Z").unwrap();
        let from = crate::CountedFrom { at: from, proof: crate::CounterStart::ServerStart };
        let since = |taken_at: &str| {
            let total = total().counted_since(Some(from.clone()), taken_at);
            (total.counted_hours, total.hours_at_most(taken_at))
        };
        assert_eq!(since("2026-08-01T05:30:00Z"), (Some(1.5), Some(1.5)));
        assert_eq!(since("2026-08-01T04:00:00Z"), (Some(0.0), Some(0.0)));
        assert_eq!(since("2026-08-01T03:59:00Z"), (None, None));
    }

    /// The view says once since when all of its totals count, and only if that's true of each of them.
    #[test]
    fn the_totals_share_a_start_whatever_the_other_signals_say() {
        let from = |at: &str| {
            let at = crate::UtcInstant::parse(at).unwrap();
            Some(crate::CountedFrom { at, proof: crate::CounterStart::ServerStart })
        };
        let (first, second) = (from("2026-08-01T00:00:00Z"), from("2026-08-02T00:00:00Z"));
        let signal = |scope: SignalScope, counted_from: &Option<crate::CountedFrom>| Signal {
            counted_from: counted_from.clone(),
            ..Signal::new("reads", "Reads", 7.0, SignalUnit::Count, scope)
        };
        let shared = |signals: Vec<Signal>| Pressure { signals, ..Default::default() }.counted_from().cloned();
        let total = |from: &Option<crate::CountedFrom>| signal(SignalScope::SinceStartup, from);
        assert_eq!(shared(vec![signal(SignalScope::Now, &None), total(&first), total(&first)]), first);
        assert_eq!(shared(vec![total(&first), total(&second)]), None);
        assert_eq!(shared(vec![total(&first), total(&None)]), None);
        assert_eq!(shared(vec![signal(SignalScope::Now, &first)]), None, "no total has a start");
    }

    #[test]
    fn pressure_signal_looks_up_by_typed_metric_key() {
        let mut pressure = Pressure::default();
        pressure.signals.push(Signal::new(
            signal_id::CACHE_HIT,
            crate::i18n::Message::from("Cache hit"),
            99.2,
            SignalUnit::Percent,
            SignalScope::SinceStartup,
        ));
        let hit = crate::MetricKey::parse(signal_id::CACHE_HIT).unwrap();
        let miss = crate::MetricKey::parse(signal_id::CONNECTIONS).unwrap();
        assert_eq!(pressure.signal(&hit).map(|s| s.value), Some(99.2));
        assert!(pressure.signal(&miss).is_none());
    }

    #[test]
    fn unknown_memory_is_distinct_from_zero_and_invalid_native_values_are_rejected() {
        let mut memory = CompilationMemory::default();
        assert!(memory.is_valid());
        assert!(!memory.is_measured());
        memory.last_kb = Some(0.0);
        assert!(memory.is_valid() && memory.is_measured());
        for invalid in [-1.0, f64::INFINITY, f64::NAN] {
            memory.average_kb = Some(invalid);
            assert!(!memory.is_valid());
        }
    }

    fn log(context: FileIoContext) -> FileIo {
        FileIo {
            name: "native-log".into(),
            kind: crate::FileKind::Log,
            context,
            database: Some("shop".into()),
            reads: 0.0,
            read_ms: Some(0.0),
            read_bytes: Some(0.0),
            writes: 1000.0,
            write_ms: Some(30000.0),
            write_bytes: Some(8192000.0),
            scope: Some(FileScope::Database),
            stats_reset: Some("2026-11-13T00:00:00Z".into()),
            queued_read_ms: None,
            queued_write_ms: None,
            logical_size: None,
            maximum_size: None,
            write_operation: None,
        }
    }

    #[test]
    fn native_accounting_keys_and_direction_validation_are_explicit() {
        for value in [
            IoAccounting::StorageOperation,
            IoAccounting::CachePage,
            IoAccounting::PageServerResponse,
            IoAccounting::LogServiceWrite,
            IoAccounting::Simulated,
            IoAccounting::ReplicaLogAccounting,
            IoAccounting::NonDurableLog,
            IoAccounting::Unknown,
        ] {
            assert_eq!(serde_json::to_value(value).unwrap(), value.key());
        }
        for read in [IoAccounting::LogServiceWrite, IoAccounting::Simulated, IoAccounting::NonDurableLog] {
            assert!(!FileIoContext { read, ..FileIoContext::STORAGE }.is_valid());
        }
        assert!(!FileIoContext { write: IoAccounting::PageServerResponse, ..FileIoContext::STORAGE }.is_valid());
        for id in ["", "replica\nforged", &"r".repeat(257)] {
            assert!(!FileIoContext { replica_id: Some(id.into()), ..FileIoContext::STORAGE }.is_valid());
        }
        assert!(FileIoContext { replica_id: Some("native-replica:17".into()), ..FileIoContext::STORAGE }.is_valid());
    }

    #[test]
    fn logs_from_different_accounting_domains_or_replicas_have_their_own_identity() {
        let physical = log(FileIoContext::STORAGE);
        let contexts = [
            FileIoContext { write: IoAccounting::LogServiceWrite, ..FileIoContext::UNKNOWN },
            FileIoContext { write: IoAccounting::Simulated, ..FileIoContext::STORAGE },
            FileIoContext { replica_id: Some("replica-a".into()), ..FileIoContext::STORAGE },
            FileIoContext::UNKNOWN,
        ];
        for context in contexts {
            let other = log(context);
            let identities = StorageIdentities::new("shop");
            assert_ne!(identities.key(&physical.reference()).unwrap(), identities.key(&other.reference()).unwrap());
        }
    }

    #[test]
    fn source_reference_identity_excludes_counters_but_keeps_native_period_and_replica() {
        let original = log(FileIoContext::STORAGE);
        let identities = StorageIdentities::new("shop");
        let mut later = original.clone();
        later.writes = 5000.0;
        later.write_ms = Some(30001.0);
        assert_eq!(identities.key(&original.reference()).unwrap(), identities.key(&later.reference()).unwrap());
        later.stats_reset = None;
        assert_ne!(identities.key(&original.reference()).unwrap(), identities.key(&later.reference()).unwrap());
        let mut changed = serde_json::to_value(original).unwrap();
        changed.as_object_mut().unwrap().remove("context");
        assert!(
            serde_json::from_value::<FileIo>(changed).is_err(),
            "unknown old semantics are not upgraded to storage"
        );
    }

    #[test]
    #[cfg(feature = "locales")]
    fn file_coverage_uses_its_own_period_and_localizes_independently_of_engine() {
        let mut file = log(FileIoContext::STORAGE);
        file.stats_reset = None;
        assert_eq!(file.coverage("culprit_demo", "2026-10-11T12:00:00Z"), "shop, over an unknown statistics period");
        assert_eq!(file.coverage("shop", "2026-10-11T12:00:00Z"), "this database, over an unknown statistics period");
        let translated = crate::i18n::scope("fr", || file.coverage("culprit_demo", "2026-10-11T12:00:00Z"));
        assert_ne!(translated, file.coverage("culprit_demo", "2026-10-11T12:00:00Z"));
    }

    #[test]
    fn decimal38_and_descending_steps_keep_their_exact_remaining_range() {
        let mut s = SequenceCapacity {
            name: "items.id".into(),
            table: None,
            current: "99999999999999999999999999999999999998".into(),
            increment: "1".into(),
            minimum: "-99999999999999999999999999999999999999".into(),
            maximum: "99999999999999999999999999999999999999".into(),
            cycles: false,
            allocated: true,
        };
        assert_eq!(s.remaining().unwrap().0, 1);
        s.current = "-99999999999999999999999999999999999997".into();
        s.increment = "-2".into();
        assert_eq!(s.remaining().unwrap().0, 1);
    }

    #[test]
    fn capacity_steps_requires_matching_database_scoped_catalog_key_and_few_steps_headroom() {
        use std::collections::BTreeMap;

        use crate::{
            MeasurementScope, NativeIdentity,
            catalog::{NativeCatalogCounters, NativeCatalogDefinition},
            native_counters::NativeCounterSet,
        };

        let identity = NativeIdentity::new("seq-1");
        let catalog = NativeCatalogDefinition {
            identity: identity.clone(),
            object_type: "sequence".into(),
            properties: BTreeMap::from([("name".into(), "public.orders_id".into())]),
            definition: None,
            predicate: None,
            digests: Default::default(),
        };
        let key = catalog.key().unwrap();
        let mut point = NativeCatalogCounters {
            catalog,
            counters: NativeCounterSet {
                identity,
                scope: MeasurementScope::Database,
                counters: vec![],
                properties: BTreeMap::from([("native_source".into(), "pg_sequences".into())]),
                ratios: vec![],
                ratio_gaps: vec![],
            },
        };
        let few = SequenceCapacity {
            name: "public.orders_id".into(),
            table: None,
            current: "99".into(),
            increment: "1".into(),
            minimum: "-100".into(),
            maximum: "100".into(),
            cycles: false,
            allocated: false,
        };
        assert_eq!(super::capacity_steps(&key, &point, &few), Some(1));
        assert_eq!(super::capacity_steps("wrong-key", &point, &few), None);
        // It is over only if the same row says so.
        let enough = super::SequenceCapacity { maximum: "1000000".into(), ..few.clone() };
        let cycles = super::SequenceCapacity { cycles: true, ..few.clone() };
        let unreadable = super::SequenceCapacity { current: "?".into(), ..few.clone() };
        for (sequence, is_fine) in [(&few, false), (&enough, true), (&cycles, true), (&unreadable, false)] {
            assert_eq!(super::has_capacity(&key, &point, sequence), is_fine, "{sequence:?}");
            assert!(!super::has_capacity("wrong-key", &point, sequence), "{sequence:?}");
        }
        point.counters.scope = MeasurementScope::Server;
        assert_eq!(super::capacity_steps(&key, &point, &few), None);
    }
}

/// Whether this is the row of a sequence in the database that was read.
fn is_its_own_row(row_key: &str, point: &crate::catalog::NativeCatalogCounters) -> bool {
    point.is_valid()
        && point.catalog.key().is_ok_and(|key| key == row_key)
        && point.counters.scope == crate::MeasurementScope::Database
}

/// Whether the row shows that the sequence has enough numbers, or that it begins again after the last one.
pub fn has_capacity(row_key: &str, point: &crate::catalog::NativeCatalogCounters, sequence: &SequenceCapacity) -> bool {
    is_its_own_row(row_key, point)
        && (sequence.cycles && sequence.is_valid_sample()
            || sequence.remaining().is_some() && capacity_steps(row_key, point, sequence).is_none())
}

/// Exact capacity incidents share the scan policy and require a database-scoped, identity-bound native row.
pub fn capacity_steps(
    row_key: &str,
    point: &crate::catalog::NativeCatalogCounters,
    sequence: &SequenceCapacity,
) -> Option<u16> {
    if !is_its_own_row(row_key, point) {
        return None;
    }
    match sequence.low_headroom()? {
        LowSequenceHeadroom::FewSteps(steps) => Some(steps),
        LowSequenceHeadroom::SmallFraction(_) => None,
    }
}
