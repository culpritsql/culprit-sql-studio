use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// How far back a set of numbers reaches. The UI states it next to every figure.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum WaitScope {
    /// The scan's window (Query Store intervals).
    Window,
    /// Running totals since the server started (or its statistics were reset).
    SinceStartup,
    /// Sampled observations, taken live or retained independently in an activity-history buffer.
    Sampled,
    /// Statement timing totals (PostgreSQL's per-statement I/O timing), since statistics were reset.
    Statements,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum SignalScope {
    /// Measured when the scan ran.
    Now,
    /// Averaged since the server started or its statistics were reset (see `Pressure::uptime_hours`).
    SinceStartup,
    /// Recorded cumulative counters or their ratios, without an established observation lifetime.
    Cumulative,
    /// Over a short sample.
    Sampled,
    /// Over the last hour (Azure SQL Database keeps its own resource figures for about that long).
    LastHour,
    /// Compilation totals for the query entries Query Store still retains; not the runtime window or server uptime.
    QueryHistory,
    /// Measurements in the selected scan window, where the source has enough history to cover it.
    Window,
}

/// How to apply a server setting: the SQL that does it (`sp_configure`, `ALTER SYSTEM` and a reload, `SET PERSIST`,
/// `PRAGMA`) and a sentence on where and how. A managed service changes settings in its own control instead; the checks'
/// `setting_change` says so before asking the engine.
#[derive(Clone, Debug, PartialEq)]
pub struct SettingChange {
    /// One sentence: where and how to set it.
    pub how: String,
    /// The statements, on servers where they work.
    pub sql: Option<String>,
}

/// Whether a finite last boundary establishes a finite overall partition range.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum PartitionTail {
    FromCatalog,
    Unbounded,
    Unsupported,
    Unknown,
}

/// What a collected constraint issue means to the engine, independently of SQL grammar.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ConstraintValidation {
    /// SQL Server's trusted constraints may inform optimization.
    OptimizerTrust,
    /// PostgreSQL CHECK constraints may inform constraint exclusion when its settings permit it.
    CheckExclusion,
    /// YSQL records deferred validation without establishing a planner consequence.
    Deferred,
    /// This provider does not collect constraint validation issues.
    Unsupported,
}

/// Which native evidence can establish cleanup retention, independently of SQL grammar or engine identity.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum CleanupEvidence {
    LoggedAndVersionedTransactions,
    TransactionHorizons,
    SharedUndoReadViews,
    FileLock,
    Unavailable,
}

/// What a reported table write counts when estimating secondary-index upkeep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexWriteAccounting {
    Statements,
    NonHotRows,
    Changes,
}

/// How a source groups different texts in its native statement history.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum QueryFamilyGrouping {
    CachedStatements,
    NormalizedValueLists,
}

/// How an operator can capture the next lock holder after a transient wait.
pub struct LockHistory {
    pub capture: LockCapture,
    pub label: &'static str,
}

pub enum LockCapture {
    LogLockWaits,
    SlowQueryLog,
    Existing(&'static str),
}

#[derive(Clone, Copy)]
pub struct UuidStorage {
    pub data_type: &'static str,
    pub cost_context: &'static str,
}

/// Built-in multi-engine check families supported by an engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckSupport {
    pub deadlocks: bool,
    pub over_indexed: bool,
    pub index_usage_or_filtered: bool,
    pub scan_heavy: bool,
    pub btree_duplicate_or_fk: bool,
    pub stale_stats: bool,
    pub config: bool,
    pub server_posture: bool,
    pub network_and_backup_posture: bool,
    pub operational_signals: bool,
    pub chatty_query: bool,
    pub query_plans_or_regression: bool,
    pub failing_query: bool,
    pub large_rows_or_log_or_planning: bool,
    pub untrusted_or_query_family: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CounterResetBasis {
    ServerRestart,
    CompareWithServerStart,
    AlwaysResetTimestamp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SequenceAllocationAdvice {
    CounterSequence(String),
    BatchInserts(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReferencedKeyLockKind {
    KeyShare,
    Shared,
    InspectQuery { wording: &'static str },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageWaitComparison {
    None,
    Checkpoint,
    LogAndStorage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnstableQueryGuidance {
    pub verify_log_key: &'static str,
    pub storage_wait_key: &'static str,
    pub referenced_lock: ReferencedKeyLockKind,
    pub query_store_waits_only: bool,
    pub can_log_slow_waits: bool,
    pub storage_comparison: StorageWaitComparison,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionChurnDetail {
    None,
    Static(&'static str),
    SessionLength { explanation: &'static str },
    PooledReuse { fallback: &'static str },
    ThreadCacheMisses { fallback: &'static str },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionChurnFix {
    Static(&'static str),
    ThreadCache { raise: &'static str, kept: &'static str, fallback: &'static str },
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ConnectionChurnSpec {
    pub min_per_second: f64,
    pub check_long_session_length: bool,
    pub check_high_pooled_reuse: bool,
    pub check_thread_cache: bool,
    pub detail: ConnectionChurnDetail,
    pub fix: ConnectionChurnFix,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplicaLagKind {
    None,
    WalSlots,
    BinlogRelay,
    TransactionLogRedo,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageFileGrouping {
    DatabaseFiles,
    ClusterFiles,
    NamedFiles,
}

/// Online/non-blocking index DDL mechanism supported by an engine's SQL grammar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnlineIndexDdlKind {
    None,
    Concurrently,
    OnlineOn,
    InplaceLockNone,
}
