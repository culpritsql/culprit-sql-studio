//! SQL Server native wait names and their resource and activity meanings.
pub use crate::request_work::workers::mssql_lock_wait_type as is_lock_wait_type;
use culprit_model::waits::{LogRateGovernanceReason as Reason, WaitClass, WaitMechanism};
use culprit_protocol::activity::ActivityWaitClass;

/// https://learn.microsoft.com/troubleshoot/sql/database-engine/performance/troubleshoot-query-async-network-io
pub const CLIENT_RESULT_OUTPUT_WAIT: &str = "ASYNC_NETWORK_IO";

pub fn mechanism(native_type: &str) -> Option<WaitMechanism> {
    if native_type == CLIENT_RESULT_OUTPUT_WAIT {
        return Some(WaitMechanism::ClientResultOutput);
    }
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
    if let Some(mechanism) = mechanism(native_type) {
        return Some(mechanism.class());
    }
    let upper = native_type.to_ascii_uppercase();
    Some(match upper.as_str() {
        "ASYNC_IO_COMPLETION" | "IO_COMPLETION" => WaitClass::Io,
        "WRITELOG" => WaitClass::Log,
        "THREADPOOL" => WaitClass::Workers,
        "SOS_SCHEDULER_YIELD" => WaitClass::Cpu,
        // Only the exact compiler wait takes precedence over the memory semaphore family.
        "RESOURCE_SEMAPHORE_QUERY_COMPILE" | "WAIT_ON_SYNC_STATISTICS_REFRESH" => WaitClass::Compilation,
        "CMEMTHREAD" => WaitClass::Memory,
        CLIENT_RESULT_OUTPUT_WAIT => WaitClass::Network,
        wait if is_lock_wait_type(wait) => WaitClass::Lock,
        wait if wait.starts_with("PAGEIOLATCH") || wait.starts_with("BACKUPIO") => WaitClass::Io,
        wait if wait.starts_with("PAGELATCH") || wait.starts_with("LATCH_") => WaitClass::Latch,
        wait if wait.contains("LOG_RATE_GOVERNOR")
            || wait.starts_with("LOGBUFFER")
            || wait.starts_with("HADR_SYNC_COMMIT") =>
        {
            WaitClass::Log
        }
        // Resource Governor uses an idle consumer to enforce the pool's CPU cap.
        "RESOURCE_GOVERNOR" | "RESOURCE_GOVERNOR_IDLE" => WaitClass::Cpu,
        "HTBUILD" | "HTBUILD_AGG" | "HTBUILD_JOIN" | "HTDELETE" | "HTDELETE_AGG" | "HTDELETE_JOIN" | "HTMEMO"
        | "HTREINIT" | "HTREPARTITION" => WaitClass::Parallelism,
        wait if ["CXPACKET", "CXCONSUMER", "CXSYNC", "EXCHANGE", "BMP"]
            .iter()
            .any(|prefix| wait.starts_with(prefix)) =>
        {
            WaitClass::Parallelism
        }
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

pub fn activity_wait_class(native: &str) -> Option<ActivityWaitClass> {
    if is_execution_grant_wait(native) {
        Some(ActivityWaitClass::ExecutionGrant)
    } else if native == "THREADPOOL" {
        Some(ActivityWaitClass::WorkerQueue)
    } else if native == COMPILATION_ADMISSION_WAIT {
        Some(ActivityWaitClass::CompilationAdmission)
    } else if native == "LOG_RATE_GOVERNOR" || matches!(mechanism(native), Some(WaitMechanism::LogRateGovernance(_))) {
        Some(ActivityWaitClass::LogRateGovernance)
    } else {
        None
    }
}
