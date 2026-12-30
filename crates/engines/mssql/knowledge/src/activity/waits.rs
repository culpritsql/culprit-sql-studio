//! SQL Server native wait names and their resource and activity meanings.
use super::WaitSample;
pub use crate::request_work::workers::mssql_lock_wait_type as is_lock_wait_type;
use culprit_model::waits::{LogRateGovernanceReason as Reason, WaitClass, WaitMechanism, WaitStat};
use culprit_protocol::activity::ActivityWaitClass;
use culprit_protocol::wait_semantics::{WaitCounterObservation, counters::WaitCounterRead};
use std::collections::{BTreeMap, HashMap};

/// https://learn.microsoft.com/troubleshoot/sql/database-engine/performance/troubleshoot-query-async-network-io
pub const CLIENT_RESULT_OUTPUT_WAIT: &str = "ASYNC_NETWORK_IO";
pub(crate) const SYNC_STATS_WAIT: &str = "WAIT_ON_SYNC_STATISTICS_REFRESH";

pub const RULES: culprit_protocol::wait_semantics::WaitRules = culprit_protocol::wait_semantics::WaitRules {
    client_output: &[CLIENT_RESULT_OUTPUT_WAIT],
    mechanism_for: log_rate_mechanism,
    class_for: classify_wait_name,
    commit_stage_for: crate::commit_evidence::wait_stage,
    commit_counter_for: crate::commit_evidence::counter_kind,
};

pub fn mechanism(native_type: &str) -> Option<WaitMechanism> {
    RULES.mechanism(native_type)
}

fn log_rate_mechanism(native_type: &str) -> Option<WaitMechanism> {
    // Native role mapping, not translated role_desc. Keep DESTAGE (long-term log storage) separate from
    // LOCALDESTAGE (log service). https://learn.microsoft.com/sql/relational-databases/system-functions/sys-dm-hs-database-log-rate
    let reason = match native_type {
        "RBIO_RG_STORAGE" => Reason::PageServerLogApply,
        "RBIO_RG_REPLICA" => Reason::ReplicaLogApply,
        "RBIO_RG_LOCALDESTAGE" => Reason::LogServiceDestage,
        "RBIO_RG_DESTAGE" => Reason::LogStorageDestage,
        "RBIO_RG_GEOREPLICA" => Reason::GeoReplicaLogApply,
        "RBIO_RG_STORAGE_CHECKPOINT" => Reason::PageServerCheckpoint,
        "RBIO_RG_MIGRATION_TARGET" => Reason::MigrationTargetLogApply,
        _ => return None,
    };
    Some(WaitMechanism::LogRateGovernance(reason))
}

pub fn native_class(native_type: &str) -> Option<WaitClass> {
    RULES.class(native_type)
}

fn classify_wait_name(native_type: &str) -> Option<WaitClass> {
    let upper = native_type.to_ascii_uppercase();
    Some(match upper.as_str() {
        "ASYNC_IO_COMPLETION" | "IO_COMPLETION" => WaitClass::Io,
        "WRITELOG" => WaitClass::Log,
        "THREADPOOL" => WaitClass::Workers,
        "SOS_SCHEDULER_YIELD" => WaitClass::Cpu,
        "RESOURCE_SEMAPHORE_QUERY_COMPILE" | SYNC_STATS_WAIT => WaitClass::Compilation,
        "CMEMTHREAD" => WaitClass::Memory,
        CLIENT_RESULT_OUTPUT_WAIT => WaitClass::Network,
        wait if is_lock_wait_type(wait) => WaitClass::Lock,
        wait if wait.starts_with("PAGEIOLATCH") || wait.starts_with("BACKUPIO") => WaitClass::Io,
        wait if wait.starts_with("PAGELATCH") || wait.starts_with("LATCH_") => WaitClass::Latch,
        // Query Store files the first ones under "Log Rate Governor". A wait has one name, wherever it was read. Microsoft lists
        // the others beside them, and Query Store only counts them among all waits for replication.
        // https://learn.microsoft.com/azure/azure-sql/database/resource-limits-logical-server#transaction-log-rate-governance
        wait if wait.contains("LOG_RATE_GOVERNOR") || wait.starts_with("HADR_THROTTLE_LOG_RATE_") => {
            WaitClass::LogGovernance
        }
        wait if wait.starts_with("LOGBUFFER") || wait.starts_with("HADR_SYNC_COMMIT") => WaitClass::Log,
        // Resource Governor uses an idle consumer to enforce the pool's CPU cap.
        "RESOURCE_GOVERNOR" | "RESOURCE_GOVERNOR_IDLE" => WaitClass::Cpu,
        "BPSORT" | "HTBUILD" | "HTBUILD_AGG" | "HTBUILD_JOIN" | "HTDELETE" | "HTDELETE_AGG" | "HTDELETE_JOIN"
        | "HTMEMO" | "HTREINIT" | "HTREPARTITION" => WaitClass::Parallelism,
        wait if ["CXPACKET", "CXCONSUMER", "CXSYNC", "EXCHANGE", "BMP"]
            .iter()
            .any(|prefix| wait.starts_with(prefix)) =>
        {
            WaitClass::Parallelism
        }
        // Covers worker reservation and compilation synchronization, not memory-grant queuing.
        "RESOURCE_SEMAPHORE_MUTEX" => return None,
        wait if wait.starts_with("RESOURCE_SEMAPHORE") => WaitClass::Memory,
        wait if wait.starts_with("NET_") => WaitClass::Network,
        _ => return None,
    })
}

/// Waits that accumulate while SQL Server is idle or doing background work; they say nothing about query performance.
pub const BENIGN_WAITS: &[&str] = &[
    "BROKER_EVENTHANDLER",
    "BROKER_RECEIVE_WAITFOR",
    "BROKER_TASK_STOP",
    "BROKER_TO_FLUSH",
    "BROKER_TRANSMITTER",
    "CHECKPOINT_QUEUE",
    "CHKPT",
    "CLR_AUTO_EVENT",
    "CLR_MANUAL_EVENT",
    "CLR_SEMAPHORE",
    "DBMIRROR_DBM_EVENT",
    "DBMIRROR_EVENTS_QUEUE",
    "DBMIRROR_WORKER_QUEUE",
    "DBMIRRORING_CMD",
    "DIRTY_PAGE_POLL",
    "DISPATCHER_QUEUE_SEMAPHORE",
    "EXECSYNC",
    "FSAGENT",
    "FT_IFTS_SCHEDULER_IDLE_WAIT",
    "FT_IFTSHC_MUTEX",
    "HADR_CLUSAPI_CALL",
    "HADR_FILESTREAM_IOMGR_IOCOMPLETION",
    "HADR_LOGCAPTURE_WAIT",
    "HADR_NOTIFICATION_DEQUEUE",
    "HADR_TIMER_TASK",
    "HADR_WORK_QUEUE",
    "KSOURCE_WAKEUP",
    "LAZYWRITER_SLEEP",
    "LOGMGR_QUEUE",
    "MEMORY_ALLOCATION_EXT",
    "ONDEMAND_TASK_QUEUE",
    "PARALLEL_REDO_DRAIN_WORKER",
    "PARALLEL_REDO_LOG_CACHE",
    "PARALLEL_REDO_TRAN_LIST",
    "PARALLEL_REDO_WORKER_SYNC",
    "PARALLEL_REDO_WORKER_WAIT_WORK",
    "PREEMPTIVE_OS_FLUSHFILEBUFFERS",
    "PREEMPTIVE_XE_GETTARGETSTATE",
    "PVS_PREALLOCATE",
    "PWAIT_ALL_COMPONENTS_INITIALIZED",
    "PWAIT_DIRECTLOGCONSUMER_GETNEXT",
    "PWAIT_EXTENSIBILITY_CLEANUP_TASK",
    "QDS_PERSIST_TASK_MAIN_LOOP_SLEEP",
    "QDS_ASYNC_QUEUE",
    "QDS_CLEANUP_STALE_QUERIES_TASK_MAIN_LOOP_SLEEP",
    "QDS_SHUTDOWN_QUEUE",
    "REDO_THREAD_PENDING_WORK",
    "REQUEST_FOR_DEADLOCK_SEARCH",
    "RESOURCE_QUEUE",
    "SERVER_IDLE_CHECK",
    "SLEEP_BPOOL_FLUSH",
    "SLEEP_DBSTARTUP",
    "SLEEP_DCOMSTARTUP",
    "SLEEP_MASTERDBREADY",
    "SLEEP_MASTERMDREADY",
    "SLEEP_MASTERUPGRADED",
    "SLEEP_MSDBSTARTUP",
    "SLEEP_SYSTEMTASK",
    "SLEEP_TASK",
    "SLEEP_TEMPDBSTARTUP",
    "SNI_HTTP_ACCEPT",
    "SOS_WORK_DISPATCHER",
    "SP_SERVER_DIAGNOSTICS_SLEEP",
    "SQLTRACE_BUFFER_FLUSH",
    "SQLTRACE_INCREMENTAL_FLUSH_SLEEP",
    "SQLTRACE_WAIT_ENTRIES",
    "UCS_SESSION_REGISTRATION",
    "VDI_CLIENT_OTHER",
    "WAIT_FOR_RESULTS",
    "WAITFOR",
    "WAITFOR_TASKSHUTDOWN",
    "WAIT_XTP_RECOVERY",
    "WAIT_XTP_HOST_WAIT",
    "WAIT_XTP_OFFLINE_CKPT_NEW_LOG",
    "WAIT_XTP_CKPT_CLOSE",
    "XE_DISPATCHER_JOIN",
    "XE_DISPATCHER_WAIT",
    "XE_TIMER_EVENT",
    "XE_LIVE_TARGET_TVF",
    "SOS_SCHEDULER_YIELD_IDLE",
    "BROKER_FORWARDER",
    "HADR_DATABASE_FLOW_CONTROL_IDLE",
];

pub fn wait_type_category(wait_type: &str) -> &'static str {
    native_class(wait_type).unwrap_or(WaitClass::Other).category()
}

/// Native execution-grant admission only; compiler gateways and allocator waits have different owners.
pub fn is_execution_grant_wait(native: &str) -> bool {
    native == "RESOURCE_SEMAPHORE"
}

pub const COMPILATION_ADMISSION_WAIT: &str = "RESOURCE_SEMAPHORE_QUERY_COMPILE";

/// A request in one of these waits for nobody: its own statement asked for the pause. Microsoft documents the first two.
/// The others are for its internal use, and what they are for is known from their names and from the procedures that have
/// them: the health check that a cluster repeats, and a client that watches an event session.
/// <https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-wait-stats-transact-sql>
const OWN_PAUSES: [&str; 4] =
    ["WAITFOR", "BROKER_RECEIVE_WAITFOR", "SP_SERVER_DIAGNOSTICS_SLEEP", "XE_LIVE_TARGET_TVF"];

pub fn activity_wait_class(native: &str) -> Option<ActivityWaitClass> {
    if is_execution_grant_wait(native) {
        Some(ActivityWaitClass::ExecutionGrant)
    } else if native == "THREADPOOL" {
        Some(ActivityWaitClass::WorkerQueue)
    } else if native == COMPILATION_ADMISSION_WAIT {
        Some(ActivityWaitClass::CompilationAdmission)
    } else if native_class(native) == Some(WaitClass::LogGovernance) {
        Some(ActivityWaitClass::LogRateGovernance)
    } else if OWN_PAUSES.contains(&native) {
        Some(ActivityWaitClass::OwnPause)
    } else {
        None
    }
}

pub type WaitTotals = HashMap<String, (f64, f64, f64)>;
pub fn totals(rows: &[WaitSample]) -> WaitTotals {
    rows.iter()
        .filter(|row| relevant(&row.name) && row.wait_time_ms.get() > 0)
        .map(|row| {
            (
                row.name.clone(),
                (
                    row.wait_time_ms.get() as f64,
                    row.signal_wait_time_ms.get() as f64,
                    row.waiting_tasks_count.get() as f64,
                ),
            )
        })
        .collect()
}
/// A regression anywhere in a complete native snapshot invalidates the whole short sample.
/// A reset that catches up between reads remains unknowable: exported observations keep Unknown reset evidence.
pub fn deltas(before: &[WaitSample], after: &[WaitSample]) -> culprit_model::Result<WaitTotals> {
    let changed = || culprit_protocol::CollectionStop::SourceChanged.error();
    let mut baseline = HashMap::with_capacity(before.len());
    for row in before {
        if baseline.insert(row.name.as_str(), row).is_some() {
            return Err(changed());
        }
    }
    let mut totals = WaitTotals::new();
    let mut observed = std::collections::HashSet::with_capacity(after.len());
    for row in after {
        if !observed.insert(row.name.as_str()) {
            return Err(changed());
        }
        let previous = match baseline.remove(row.name.as_str()) {
            Some(previous) if previous.scope == row.scope => previous.counts(),
            Some(_) => return Err(changed()),
            // A complete, nonzero-only native scan omits a type whose counters were all zero.
            None => Default::default(),
        };
        let increase = row.counts().increase_from(previous).ok_or_else(changed)?;
        if increase.wait_ms > 0 && relevant(&row.name) {
            totals.insert(
                row.name.clone(),
                (increase.wait_ms as f64, increase.signal_wait_ms as f64, increase.waiting_tasks as f64),
            );
        }
    }
    if !baseline.is_empty() {
        return Err(changed());
    }
    Ok(totals)
}

pub fn relevant(wait: &str) -> bool {
    !BENIGN_WAITS.contains(&wait) && !wait.starts_with("SLEEP_")
}

/// Retained native counters remain individually addressable. Live summaries use the
/// same wait relevance and category rules, but combine rows by category.
pub fn database_waits(read: &WaitCounterRead<'_>) -> culprit_model::Result<Vec<culprit_model::waits::NamedWait>> {
    let mut ranked = Vec::new();
    for row in read.observations() {
        if row.source != crate::read_sources::activity::WAITS.id {
            return Err(culprit_protocol::CollectionStop::InvalidPage.error());
        }
        if row.scope != culprit_model::MeasurementScope::Database || !relevant(&row.wait_type) {
            continue;
        }
        let counts = row.checked_counts().ok_or_else(|| culprit_protocol::CollectionStop::InvalidPage.error())?;
        if counts.wait_ms > 0 {
            ranked.push((row, counts));
        }
    }
    // Preserve native millisecond order above the exact range of a display number.
    ranked.sort_unstable_by_key(|(row, counts)| (std::cmp::Reverse(counts.wait_ms), row.wait_type.as_str()));
    Ok(ranked
        .into_iter()
        .map(|(row, counts)| WaitStat {
            mechanism: row.mechanism,
            category: wait_type_category(&row.wait_type).into(),
            wait_type: Some(row.wait_type.clone()),
            wait_ms: Some(counts.wait_ms as f64),
            tasks: Some(counts.waiting_tasks as f64),
        })
        .collect())
}

/// Only a measured database wait can establish this database's synchronous refresh delay.
pub fn supports_synchronous_refresh(row: &WaitCounterObservation) -> bool {
    row.source == crate::read_sources::activity::WAITS.id
        && row.scope == culprit_model::MeasurementScope::Database
        && row.wait_type == SYNC_STATS_WAIT
        && row.checked_counts().is_some_and(|counts| counts.wait_ms > 0)
}

#[derive(Default)]
struct CategoryTotals {
    wait_ms: f64,
    tasks: f64,
    top_wait: String,
    top_wait_ms: f64,
}
impl CategoryTotals {
    fn record(&mut self, wait_type: &str, wait_ms: f64, tasks: f64) {
        self.wait_ms += wait_ms;
        self.tasks += tasks;
        if wait_ms > self.top_wait_ms
            || (wait_ms == self.top_wait_ms && (self.top_wait.is_empty() || wait_type < self.top_wait.as_str()))
        {
            self.top_wait = wait_type.to_owned();
            self.top_wait_ms = wait_ms;
        }
    }
}

pub fn categories(totals: &WaitTotals) -> Vec<WaitStat> {
    let mut categories: BTreeMap<(WaitClass, Option<WaitMechanism>), CategoryTotals> = BTreeMap::new();
    for (wait_type, (ms, _, tasks)) in totals {
        let entry =
            categories.entry((native_class(wait_type).unwrap_or(WaitClass::Other), mechanism(wait_type))).or_default();
        entry.record(wait_type, *ms, *tasks);
    }
    let mut categories: Vec<_> = categories.into_iter().collect();
    categories.sort_by(|((left, _), a), ((right, _), b)| {
        b.wait_ms.total_cmp(&a.wait_ms).then_with(|| left.category().cmp(right.category()))
    });
    categories
        .into_iter()
        .map(|((category, mechanism), totals)| WaitStat {
            mechanism,
            category: Some(category),
            wait_type: Some(totals.top_wait),
            wait_ms: Some(totals.wait_ms),
            tasks: Some(totals.tasks),
        })
        .collect()
}

/// Live wait summary grouped by SQL Server wait category and mechanism.
#[derive(Clone, Debug, PartialEq)]
pub struct CurrentWait {
    pub mechanism: Option<WaitMechanism>,
    pub category: &'static str,
    pub wait_type: String,
    pub wait_ms: f64,
    pub tasks: f64,
}

/// Aggregate active SQL Server session waits, dropping benign background waits and sorting by duration descending.
pub(super) fn current_waits(sessions: &[culprit_protocol::Session]) -> Vec<CurrentWait> {
    let mut by: BTreeMap<(&'static str, Option<WaitMechanism>), (f64, f64, String)> = BTreeMap::new();
    for session in sessions {
        let Some(wait) = session.wait.as_deref() else {
            continue;
        };
        if BENIGN_WAITS.contains(&wait) {
            continue;
        }
        let Some(wait_ms) = session.wait_ms else { continue };
        let entry = by.entry((wait_type_category(wait), mechanism(wait))).or_default();
        entry.0 += wait_ms;
        entry.1 += 1.0;
        if entry.2.is_empty() {
            entry.2 = wait.to_string();
        }
    }
    let mut out: Vec<CurrentWait> = by
        .into_iter()
        .map(|((category, mechanism), (wait_ms, tasks, wait_type))| CurrentWait {
            mechanism,
            category,
            wait_type,
            wait_ms,
            tasks,
        })
        .collect();
    let measured = |wait: &CurrentWait| (wait.wait_ms.is_finite() && wait.wait_ms >= 0.0).then_some(wait.wait_ms);
    out.sort_by(|a, b| culprit_model::waits::compare_wait_duration(measured(b), measured(a)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::Session;

    fn session_with_wait(wait: Option<&str>, wait_ms: Option<f64>) -> Session {
        Session {
            id: "51".into(),
            user: None,
            application: None,
            host: None,
            database: Some("shop".into()),
            state: "suspended".into(),
            command: None,
            waiting_on_lock: None,
            wait: wait.map(str::to_owned),
            wait_ms,
            wait_resources: None,
            blocked_by: None,
            elapsed_ms: None,
            transaction_ms: None,
            cpu_ms: None,
            reads: None,
            sql: None,
            maintenance: None,
            sql_context: None,
            code: None,
            sql_unavailable: None,
            activity_key: None,
            action_target: None,
            resource_usage: None,
            progress_eligible: None,
            blocking_status: None,
        }
    }

    #[test]
    fn a_pause_of_its_own_says_nothing_about_performance_either() {
        for wait in OWN_PAUSES {
            assert!(!relevant(wait), "{wait}");
        }
    }

    #[test]
    fn current_waits_filters_benign_waits_groups_by_category_and_mechanism_and_sorts_by_duration() {
        let sessions = vec![
            session_with_wait(Some("WAITFOR"), Some(9_000.0)),
            session_with_wait(Some("LCK_M_X"), Some(120.0)),
            session_with_wait(Some("LCK_M_S"), Some(80.0)),
            session_with_wait(Some(CLIENT_RESULT_OUTPUT_WAIT), Some(500.0)),
            session_with_wait(Some("PAGEIOLATCH_SH"), None),
        ];
        let waits = current_waits(&sessions);
        assert_eq!(waits.len(), 2);
        assert_eq!(waits[0].category, WaitClass::Network.category());
        assert_eq!(waits[0].mechanism, Some(WaitMechanism::ClientResultOutput));
        assert_eq!(waits[0].wait_type, CLIENT_RESULT_OUTPUT_WAIT);
        assert_eq!(waits[0].wait_ms, 500.0);
        assert_eq!(waits[0].tasks, 1.0);
        assert_eq!(waits[1].category, WaitClass::Lock.category());
        assert_eq!(waits[1].mechanism, None);
        assert_eq!(waits[1].wait_type, "LCK_M_X");
        assert_eq!(waits[1].wait_ms, 200.0);
        assert_eq!(waits[1].tasks, 2.0);
    }

    #[test]
    fn native_class_excludes_semaphore_mutex_from_memory_and_classifies_bpsort_as_parallelism() {
        assert_eq!(native_class("RESOURCE_SEMAPHORE_MUTEX"), None);
        assert_eq!(native_class("resource_semaphore_mutex"), None);
        assert_eq!(wait_type_category("RESOURCE_SEMAPHORE_MUTEX"), "Other");
        assert_eq!(native_class("RESOURCE_SEMAPHORE"), Some(WaitClass::Memory));
        assert_eq!(native_class("RESOURCE_SEMAPHORE_SMALL_QUERY"), Some(WaitClass::Memory));
        assert_eq!(native_class("RESOURCE_SEMAPHORE_QUERY_COMPILE"), Some(WaitClass::Compilation));
        assert_eq!(native_class("BPSORT"), Some(WaitClass::Parallelism));
        assert_eq!(native_class("bpsort"), Some(WaitClass::Parallelism));
        assert_eq!(wait_type_category("BPSORT"), "Parallelism");
    }

    #[test]
    fn only_time_spent_waiting_in_the_database_proves_a_synchronous_refresh() {
        let refresh = |scope, wait_ms: u64| WaitCounterObservation {
            mechanism: None,
            source: crate::read_sources::activity::WAITS.id.into(),
            wait_type: SYNC_STATS_WAIT.into(),
            scope,
            reset: culprit_model::ResetMarker::Unknown,
            waiting_tasks_count: culprit_model::Counter::new(1),
            wait_time_ms: culprit_model::Counter::new(wait_ms),
            signal_wait_time_ms: culprit_model::Counter::new(0),
            max_wait_time_ms: culprit_model::Counter::new(wait_ms),
        };
        let database = culprit_model::MeasurementScope::Database;
        assert!(supports_synchronous_refresh(&refresh(database, 1)));
        assert!(!supports_synchronous_refresh(&refresh(database, 0)));
        assert!(!supports_synchronous_refresh(&refresh(culprit_model::MeasurementScope::Server, 1)));
    }
}
