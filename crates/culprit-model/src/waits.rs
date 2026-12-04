use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{EngineId, resources::Signal};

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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct WaitStat {
    pub mechanism: Option<WaitMechanism>,
    /// A source's unclassified wait remains unknown, even when it has a measured duration.
    pub category: Option<WaitClass>,
    pub wait_type: Option<String>,
    /// Cumulative recorded waiting. A task count alone supplies no measured duration.
    pub wait_ms: Option<f64>,
    pub tasks: Option<f64>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum WaitClass {
    Cpu,
    Workers,
    Rpc,
    Storage,
    Io,
    Rows,
    Lock,
    Latch,
    Log,
    LogGovernance,
    Network,
    Parallelism,
    Memory,
    Compilation,
    Other,
}
impl WaitClass {
    pub const ALL: &[Self] = &[
        Self::Cpu,
        Self::Workers,
        Self::Rpc,
        Self::Storage,
        Self::Io,
        Self::Rows,
        Self::Lock,
        Self::Latch,
        Self::Log,
        Self::LogGovernance,
        Self::Network,
        Self::Parallelism,
        Self::Memory,
        Self::Compilation,
        Self::Other,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Workers => "workers",
            Self::Rpc => "rpc",
            Self::Storage => "storage",
            Self::Io => "io",
            Self::Rows => "rows",
            Self::Lock => "lock",
            Self::Latch => "latch",
            Self::Log => "log",
            Self::LogGovernance => "log-governance",
            Self::Network => "network",
            Self::Parallelism => "parallelism",
            Self::Memory => "memory",
            Self::Compilation => "compilation",
            Self::Other => "other",
        }
    }

    /// Stable machine categories consumed by the existing pure analysis; native names remain separate facts.
    pub fn category(self) -> &'static str {
        match self {
            Self::Cpu => "CPU",
            Self::Workers => "Workers",
            Self::Rpc => "RPC",
            Self::Storage => "Storage",
            Self::Io => "IO",
            Self::Rows => "Rows",
            Self::Lock => "Lock",
            Self::Latch => "Latch",
            Self::Log => "Log",
            Self::LogGovernance => "Log Governance",
            Self::Network => "Network",
            Self::Parallelism => "Parallelism",
            Self::Memory => "Memory",
            Self::Compilation => "Compilation",
            Self::Other => "Other",
        }
    }
}

/// A source-native reason for log-rate governance. These historical waits do not identify a current component,
/// its pending bytes, a particular request, or the cause of an application's current delay.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum LogRateGovernanceReason {
    PageServerLogApply,
    ReplicaLogApply,
    LogServiceDestage,
    LogStorageDestage,
    GeoReplicaLogApply,
    PageServerCheckpoint,
    MigrationTargetLogApply,
}
impl LogRateGovernanceReason {
    pub const ALL: &[Self] = &[
        Self::PageServerLogApply,
        Self::ReplicaLogApply,
        Self::LogServiceDestage,
        Self::LogStorageDestage,
        Self::GeoReplicaLogApply,
        Self::PageServerCheckpoint,
        Self::MigrationTargetLogApply,
    ];

    pub fn label(self) -> String {
        match self {
            Self::PageServerLogApply => crate::t!("core.waits.log_governance.page_server_apply"),
            Self::ReplicaLogApply => crate::t!("core.waits.log_governance.replica_apply"),
            Self::LogServiceDestage => crate::t!("core.waits.log_governance.log_service_destage"),
            Self::LogStorageDestage => crate::t!("core.waits.log_governance.log_storage_destage"),
            Self::GeoReplicaLogApply => crate::t!("core.waits.log_governance.geo_replica_apply"),
            Self::PageServerCheckpoint => crate::t!("core.waits.log_governance.page_server_checkpoint"),
            Self::MigrationTargetLogApply => crate::t!("core.waits.log_governance.migration_target_apply"),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(tag = "kind", content = "reason", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum WaitMechanism {
    LogRateGovernance(LogRateGovernanceReason),
    /// A native wait for result transfer to the client. It does not identify a client or transport fault.
    ClientResultOutput,
}
impl WaitMechanism {
    pub fn class(self) -> WaitClass {
        match self {
            Self::LogRateGovernance(_) => WaitClass::LogGovernance,
            Self::ClientResultOutput => WaitClass::Network,
        }
    }

    pub fn label(self) -> String {
        match self {
            Self::LogRateGovernance(reason) => reason.label(),
            Self::ClientResultOutput => crate::t!("core.waits.client_result_output"),
        }
    }
}

/// Qualification of query wait classes, independent of their positive observed totals. A source can measure only
/// some classes; an enabled, completely read I/O source does not establish zero lock waiting.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct QueryWaitCoverage {
    pub classes: Vec<WaitClass>,
    pub complete: bool,
}
impl QueryWaitCoverage {
    pub fn is_valid(&self) -> bool {
        self.classes.iter().collect::<std::collections::BTreeSet<_>>().len() == self.classes.len()
    }
    pub fn measures(&self, class: WaitClass) -> bool {
        self.complete && self.is_valid() && self.classes.contains(&class)
    }
}

/// One query's part in a wait category.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct WaitQuery {
    pub id: String,
    /// The statement on one line, shortened.
    pub text: String,
    /// Accumulated recorded category time; parallel worker timers can exceed query elapsed time.
    pub wait_ms: f64,
    /// Recorded category time divided by executions, not an elapsed run duration or a maximum.
    /// Absent when the execution count is unknown, nonpositive or cannot produce a finite average.
    pub mean_recorded_ms: Option<f64>,
    pub executions: f64,
    pub rows_per_run: Option<f64>,
}

/// An independently typed native mechanism subtotal. The containing report owns its original measurement period;
/// a historical counter does not identify a current named component or a current application incident.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct WaitMechanismSummary {
    pub mechanism: WaitMechanism,
    pub label: String,
    pub native_types: Vec<String>,
    pub wait_ms: f64,
}

/// One category of waiting, explained in plain words.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct WaitCategory {
    pub mechanisms: Vec<WaitMechanismSummary>,
    /// Stable analytical key from [`WaitClass::key`].
    pub key: String,
    /// What a person calls it, e.g. "Sending results".
    pub label: String,
    pub wait_ms: f64,
    pub share: f64,
    /// The engine's own name for the biggest part, e.g. ASYNC_NETWORK_IO, ClientWrite.
    pub top_wait: Option<String>,
    /// What this kind of waiting means, in one or two sentences.
    pub meaning: String,
    /// What the numbers say about this database, e.g. "3 of these queries return 50K+ rows per call".
    pub detail: Option<String>,
    /// The queries behind it, biggest first. Empty when the engine doesn't attribute this category to statements.
    pub queries: Vec<WaitQuery>,
    /// Why `queries` is empty, when it is.
    pub attribution: Option<String>,
}

/// Recorded waits or sampled activity, with the source's own period. Activity observations have no measured
/// millisecond total; their weights must not be interpreted as query elapsed time or CPU utilization.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct WaitsReport {
    pub engine: EngineId,
    pub scope: WaitScope,
    // Where the numbers come from and how far back they reach, e.g. "Query Store, last 7 days".
    pub source: String,
    pub total_ms: Option<f64>,
    pub categories: Vec<WaitCategory>,
    // What the engine can't tell, and what would unlock more.
    pub notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub activity: Option<ActivityReport>,
}

/// Metadata for independently retained activity samples. First/last observations do not prove continuous coverage.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ActivityPeriod {
    pub source: crate::LocalizedText,
    pub requested_start: String,
    pub requested_end: String,
    pub first_sample: Option<String>,
    pub last_sample: Option<String>,
    pub scope: crate::workload::CounterScope,
    pub nodes: Vec<String>,
    pub observations: f64,
    pub weighted_observations: f64,
    pub partial: bool,
    pub notes: Vec<crate::LocalizedText>,
}

/// Aggregated native task observations, kept apart from measured wait durations and statement lifetime totals.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ActivityHistory {
    pub period: ActivityPeriod,
    pub events: Vec<ActivityEvent>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ActivityEvent {
    pub category: String,
    pub component: String,
    pub wait_event: String,
    pub query_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub node: Option<String>,
    pub observations: f64,
    pub weighted_observations: f64,
}

/// Sample shares, never shares of a statement's elapsed time. Queries may span several concurrent native components.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ActivityReport {
    pub period: ActivityPeriod,
    pub categories: Vec<ActivityCategory>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ActivityCategory {
    pub key: String,
    pub label: String,
    pub observations: f64,
    pub weighted_observations: f64,
    pub share: f64,
    pub events: Vec<ActivityEvent>,
    pub queries: Vec<ActivityQuery>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ActivityQuery {
    pub id: String,
    pub text: Option<String>,
    pub observations: f64,
    pub weighted_observations: f64,
    pub share_of_category: f64,
}

/// A short "right now" sample: the difference between two readings, or sessions sampled every second.
#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct WaitSample {
    pub engine: EngineId,
    pub taken_at: String,
    pub seconds: f64,
    /// How it was measured, e.g. "difference of two readings of sys.dm_os_wait_stats 30 s apart".
    pub method: String,
    pub total_ms: f64,
    /// Category, top wait, time waited during the sample, and (when sampled) how many observations.
    pub categories: Vec<WaitStat>,
    /// Rates over the sample (batches/s, compiles/s, commits/s…).
    pub signals: Vec<Signal>,
    /// Sessions doing work on average during the sample, when the engine samples sessions.
    pub active_sessions: Option<f64>,
    pub notes: Vec<String>,
}

pub trait RecordedWait {
    fn class(&self) -> Option<WaitClass>;
    fn duration_ms(&self) -> Option<f64>;
}

impl RecordedWait for WaitStat {
    fn class(&self) -> Option<WaitClass> {
        self.category
    }

    fn duration_ms(&self) -> Option<f64> {
        self.wait_ms
    }
}

impl<P, C, V, W: RecordedWait, T> crate::workload::QueryStat<P, C, V, W, T> {
    fn waits_for(&self, class: WaitClass) -> impl Iterator<Item = &W> {
        self.waits.iter().filter(move |wait| wait.class() == Some(class))
    }
    fn native_lock_timer(&self, class: WaitClass) -> Option<f64> {
        (class == WaitClass::Lock).then(|| self.spread.as_ref().and_then(|spread| spread.lock_ms)).flatten()
    }
    /// Known positive/zero rows can be inspected even when the source is partial. This is an observed subtotal,
    /// never proof that an absent class was zero.
    pub fn observed_wait_ms(&self, class: WaitClass) -> Option<f64> {
        let mut waits = self.waits_for(class);
        let Some(first) = waits.next() else {
            return self.native_lock_timer(class).filter(|ms| ms.is_finite() && *ms >= 0.0);
        };
        let first = add_wait_ms(0.0, first)?;
        waits.try_fold(first, add_wait_ms)
    }
    /// A complete, qualified class can establish zero. A native timer may measure only a subset of that class.
    /// Invalid or partial observations
    /// cannot be interpreted as a zero, including when their displayed vector contains other wait classes.
    pub fn measured_wait_ms(&self, class: WaitClass) -> Option<f64> {
        if !self.waits_coverage.as_ref()?.measures(class) {
            return None;
        }
        if self.waits_for(class).next().is_none() && self.native_lock_timer(class).is_none() {
            Some(0.0)
        } else {
            self.observed_wait_ms(class)
        }
    }

    /// Withdrawing invalid measurements must also withdraw their qualification; otherwise an erased value could
    /// become a fabricated measured zero on the next read.
    pub fn invalidate_wait_class(&mut self, class: WaitClass) {
        self.waits.retain(|wait| wait.class() != Some(class));
        if let Some(coverage) = &mut self.waits_coverage {
            coverage.classes.retain(|covered| *covered != class);
        }
        if class == WaitClass::Lock
            && let Some(spread) = &mut self.spread
        {
            spread.lock_ms = None;
        }
    }
}

fn add_wait_ms(total: f64, wait: &impl RecordedWait) -> Option<f64> {
    let measured = wait.duration_ms()?;
    let next = total + measured;
    (measured.is_finite() && measured >= 0.0 && next.is_finite()).then_some(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_and_measured_zero_have_distinct_wire_values() {
        let mut wait = WaitStat {
            mechanism: None,
            category: None,
            wait_type: Some("reported event".into()),
            wait_ms: None,
            tasks: Some(3.0),
        };
        let unknown = serde_json::to_value(&wait).unwrap();
        assert!(unknown.get("wait_ms").unwrap().is_null());
        assert!(unknown.get("category").unwrap().is_null());
        assert_eq!(serde_json::from_value::<WaitStat>(unknown).unwrap(), wait);

        wait.category = Some(WaitClass::Io);
        wait.wait_ms = Some(0.0);
        let zero = serde_json::to_value(&wait).unwrap();
        assert_eq!(zero["wait_ms"].as_f64(), Some(0.0));
        assert_eq!(zero["category"].as_str(), Some("io"));
        assert_eq!(serde_json::from_value::<WaitStat>(zero).unwrap(), wait);
    }
}
