//! Closed native scheduler descriptor and borrowed point; shared native-field admission owns representation.
use std::cmp::Reverse;

use super::{
    MSSQL_SCHEDULER_OBJECT,
    native_fields::{MssqlNativeField, MssqlNativeFieldKind, MssqlNativeFieldRoster, MssqlNativeFieldValue},
};
use crate::{
    dataset::IncidentFamily,
    recorded_troubles::{RecordedCase, RecordedKind, RecordedWords},
};
use culprit_check_kit::incident_limit::{Extent, IncidentLimit, WaitLimit};
use culprit_model::{
    Result, message,
    native_counters::{CounterNature, CounterUnit, NativeCounterSet},
};
use culprit_protocol::{
    diagnostic_revision::{AfterRestart, IncidentRecovery},
    recipes::{Asks, First, Opener},
};
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub const MAX_MSSQL_SCHEDULERS: usize = 4096;
const fn spinlock(name: &'static str, unit: CounterUnit, nature: CounterNature) -> MssqlNativeField {
    MssqlNativeField {
        name,
        kind: MssqlNativeFieldKind::UnqualifiedCounter { unit, nature, required_global_trace_flag: 8134 },
        required_column: false,
        introduced_in: Some(17),
    }
}
use CounterNature::{Cumulative, Gauge, Unknown};
use CounterUnit::{Count, Milliseconds};
use MssqlNativeFieldKind::{BooleanProperty, Identity, IntegerProperty, TextProperty};

// Unknown internal progress/load semantics remain unknown. Neither unsupported quantum_length_us nor
// total_cpu_idle_capped_ms is acquired. Native catalog availability governs optional fields.
pub const MSSQL_SCHEDULER_FIELDS: &[MssqlNativeField] = &[
    MssqlNativeField { name: "scheduler_id", kind: Identity, required_column: true, introduced_in: None },
    MssqlNativeField { name: "parent_node_id", kind: IntegerProperty, required_column: true, introduced_in: None },
    MssqlNativeField { name: "cpu_id", kind: IntegerProperty, required_column: true, introduced_in: None },
    MssqlNativeField { name: "status", kind: TextProperty, required_column: true, introduced_in: None },
    MssqlNativeField { name: "is_online", kind: BooleanProperty, required_column: true, introduced_in: None },
    MssqlNativeField { name: "is_idle", kind: BooleanProperty, required_column: true, introduced_in: None },
    MssqlNativeField {
        name: "failed_to_create_worker",
        kind: BooleanProperty,
        required_column: false,
        introduced_in: None,
    },
    MssqlNativeField::counter("current_tasks_count", Count, Gauge),
    MssqlNativeField::counter("runnable_tasks_count", Count, Gauge),
    MssqlNativeField::counter("current_workers_count", Count, Gauge),
    MssqlNativeField::counter("active_workers_count", Count, Gauge),
    MssqlNativeField::counter("work_queue_count", Count, Gauge),
    MssqlNativeField::counter("pending_disk_io_count", Count, Gauge),
    MssqlNativeField::counter("preemptive_switches_count", Count, Cumulative),
    MssqlNativeField::counter("context_switches_count", Count, Cumulative),
    MssqlNativeField::counter("idle_switches_count", Count, Cumulative),
    MssqlNativeField::counter("load_factor", CounterUnit::Unknown, Gauge),
    MssqlNativeField::counter("yield_count", CounterUnit::Unknown, Unknown),
    MssqlNativeField::counter("last_timer_activity", CounterUnit::Unknown, Gauge),
    MssqlNativeField::counter("total_cpu_usage_ms", Milliseconds, Cumulative),
    MssqlNativeField::counter("total_scheduler_delay_ms", Milliseconds, Cumulative),
    MssqlNativeField::counter("ideal_workers_limit", Count, Gauge),
    // SQL Server 2022+, selected only when the original native metadata exposes these columns.
    MssqlNativeField::counter_since("queued_disk_io_count", Count, Gauge, 16),
    MssqlNativeField::counter_since("total_enqueued_tasks", Count, Cumulative, 16),
    // SQL Server 2025+. These include internal SQLOS work, not query execution counts or CPU demand.
    MssqlNativeField::counter_since("total_signal_time", Milliseconds, Cumulative, 17),
    MssqlNativeField::counter_since("total_waits_completed", Count, Cumulative, 17),
    MssqlNativeField::counter_since("total_completed_tasks", Count, Cumulative, 17),
    // https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-schedulers-transact-sql
    // Collection requires global TF 8134. This reader neither observes its state nor enables it; raw native
    // scalars live in diagnostic properties, outside NativeCounterSample, including when their value is zero.
    spinlock("spinlock_wait_time_ms", Milliseconds, Cumulative),
    spinlock("spinlock_max_wait_time_ms", Milliseconds, Gauge),
    spinlock("spinlock_wait_count", Count, Cumulative),
];

pub fn scheduler_candidate(sample: &NativeCounterSet) -> bool {
    sample.identity.qualifiers.get("native_object").map(String::as_str) == Some(MSSQL_SCHEDULER_OBJECT)
        || sample.counters.iter().any(|counter| counter.native_object == MSSQL_SCHEDULER_OBJECT)
}
pub struct MssqlSchedulerPoint<'a>(MssqlNativeFieldRoster<'a>);
impl<'a> MssqlSchedulerPoint<'a> {
    pub fn from_sample(sample: &'a NativeCounterSet) -> Result<Self> {
        Ok(Self(MssqlNativeFieldRoster::from_sample(sample, MSSQL_SCHEDULER_OBJECT, MSSQL_SCHEDULER_FIELDS)?))
    }
    pub fn scheduler_id(&self) -> &'a str {
        self.0.native_id()
    }
    pub fn sample(&self) -> &'a NativeCounterSet {
        self.0.sample()
    }
    pub fn field(&self, field: &MssqlNativeField) -> Result<MssqlNativeFieldValue<'a>> {
        self.0.field(field)
    }
    /// First the scheduler at which most tasks wait for a worker, then the one at which most wait for the processor.
    pub fn urgency(&self) -> Reverse<(Option<u64>, Option<u64>)> {
        let waiting = waiting_for_a_worker(self.sample()).and_then(|queue| queue.count);
        Reverse((waiting, self.0.counted("runnable_tasks_count")))
    }
}

/// Tasks wait because no worker is free. Nothing in it says whose work has the workers.
pub struct WorkerQueue;

impl RecordedCase for WorkerQueue {
    /// How many wait, which the queues of a server and the counters of a scheduler show in different ways.
    type Seen = Extent;
    const KIND: RecordedKind<Self> = RecordedKind {
        opened_by: &[
            Opener::Read("mssql.operational", First::Anywhere("Nobody has looked yet at which rows a cut list keeps.")),
            Opener::Read(
                "mssql.shared-operational",
                First::Anywhere("Nobody has looked yet at which rows a cut list keeps."),
            ),
            Opener::Read(
                "mssql.pool-operational",
                First::Anywhere("Nobody has looked yet at which rows a cut list keeps."),
            ),
        ],
        asks: Asks::Reads(&["mssql.worker-starvation"]),
        limit: IncidentLimit::Wait(WaitLimit::WAIT),
        responsible: culprit_check_kit::who::WORKERS,
        // The queue ends with the process.
        over: IncidentRecovery::CompleteScope(AfterRestart::Over),
        shown_by: |waiting| (waiting.count? > 0).then(|| waiting.clone()),
        words: RecordedWords::ItsReport { title: Some(|| message!("view.worker_starvation.question")) },
    };
    const FAMILY: Option<IncidentFamily> = Some(IncidentFamily::WorkerQueues);

    fn is_valid(&self) -> bool {
        true
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        None
    }

    /// A scheduler has only a part of the server's queue.
    fn group_namespace(&self) -> Option<&'static str> {
        Some("mssql-worker-queue-v1")
    }
}

/// How many tasks wait for a worker at this scheduler. `None` if it takes no requests, because it is hidden or offline.
/// The count is `None` if the row doesn't give one that can be trusted. All schedulers of a read together are the queue of
/// the server. The view doesn't say how long anybody has waited.
pub fn waiting_for_a_worker(sample: &NativeCounterSet) -> Option<Extent> {
    let Ok(point) = MssqlSchedulerPoint::from_sample(sample) else { return Some(Extent::default()) };
    let is =
        |name, expected| matches!(point.0.named(name), Some(MssqlNativeFieldValue::Observed(seen)) if seen == expected);
    let takes_requests = is("status", "VISIBLE ONLINE") && is("is_online", "1");
    takes_requests.then(|| Extent { count: point.0.counted("work_queue_count"), ..Extent::default() })
}

#[cfg(test)]
mod tests;
