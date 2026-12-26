//! Connected-instance optional-read safety. Queues/flags are native point facts, not Azure utilization,
//! database pressure grades, owner attribution or source-cost approval. The caller owns identity and shutdown.
use crate::resources::load_check::{self, Limit, Reading};
use crate::row::{NativeRow as Rec, Val};
use culprit_model::{
    Error,
    LimitedResource::{self, Cpu, DataReads, LogWrites, MemoryGrants, ServerMemory, Workers},
    MeasuredLoad,
    MeasurementScope::Server,
    error::PressureReading,
    time::canonical_time,
};
use culprit_protocol::{CollectionStop, recipes::ReadUse};

mod observation;
mod sql;
pub use sql::instance_pressure_sql;

// Conservative optional-read policy, not native utilization percentages or storage-latency definitions.
const RUNNABLE_TASKS_PER_SCHEDULER: u64 = 1;
const OS_PENDING_IO_PRESSURE: u64 = 32;
const IO_RELATED_WAIT_PRESSURE_MS: u64 = 1000;

/// Native current-instance facts only. Nulls and bounded-prefix counts remain explicit; none of these values
/// proves database attribution. Optional memory detail never supplies missing admission flags.
#[derive(Debug)]
pub struct InstancePressurePoint {
    pub observed_at: String,
    pub schedulers: SchedulerPressurePoint,
    pub memory: InstanceMemoryPoint,
    pub grant_rows: u64,
    pub grant_waiters: u64,
    pub pending_io: PendingIoPressurePoint,
    pub io_waits: IoWaitPressurePoint,
}
#[derive(Debug)]
pub struct SchedulerPressurePoint {
    /// Full native scheduler prefix, before visible-online classification.
    pub population_rows: u64,
    pub observed_rows: u64,
    pub unknown_values: u64,
    pub runnable_tasks: Option<u64>,
    pub worker_queue: Option<u64>,
    pub failed_worker_creations: Option<u64>,
}
#[derive(Debug)]
pub struct InstanceMemoryPoint {
    pub process_rows: u64,
    pub system_rows: u64,
    pub unknown_process_flags: u64,
    pub unknown_system_flags: u64,
    pub process_physical_low: Option<bool>,
    pub process_virtual_low: Option<bool>,
    pub system_low: Option<bool>,
    pub physical_used_kib: Option<u64>,
    pub virtual_committed_kib: Option<u64>,
    pub virtual_available_kib: Option<u64>,
    pub system_total_kib: Option<u64>,
    pub system_available_kib: Option<u64>,
}
#[derive(Debug)]
pub struct PendingIoPressurePoint {
    pub observed_rows: u64,
    pub unknown_flags: u64,
    pub os_pending: Option<u64>,
    pub completion_pending: Option<u64>,
}
#[derive(Debug)]
pub struct IoWaitPressurePoint {
    /// The native tasks with an I/O-related or unknown wait, up to the bound.
    pub population_rows: u64,
    pub unknown_types: u64,
    pub observed_rows: u64,
    pub unknown_durations: u64,
    /// The documented current task wait includes signal wait, not just storage service time.
    pub longest_wait_ms: Option<u64>,
}
impl InstancePressurePoint {
    pub fn decode(row: &Rec) -> Result<Self, CollectionStop> {
        let unavailable = CollectionStop::PressureUnavailable;
        let Some(Val::Text(at)) = value(row, "observed_at") else {
            return Err(unavailable);
        };
        let observed_at = canonical_time(at).map_err(|_| unavailable)?;
        let schedulers = SchedulerPressurePoint {
            population_rows: counter(row, "scheduler_population_rows")?,
            observed_rows: counter(row, "scheduler_rows")?,
            unknown_values: counter(row, "scheduler_invalid")?,
            runnable_tasks: optional_counter(row, "runnable_tasks")?,
            worker_queue: optional_counter(row, "worker_queue")?,
            failed_worker_creations: optional_counter(row, "failed_worker_creations")?,
        };
        let memory = InstanceMemoryPoint {
            process_rows: counter(row, "process_memory_rows")?,
            system_rows: counter(row, "system_memory_rows")?,
            unknown_process_flags: counter(row, "process_memory_invalid")?,
            unknown_system_flags: counter(row, "system_memory_invalid")?,
            process_physical_low: flag(row, "process_physical_low")?,
            process_virtual_low: flag(row, "process_virtual_low")?,
            system_low: flag(row, "system_memory_low")?,
            physical_used_kib: optional_counter(row, "process_physical_used_kib")?,
            virtual_committed_kib: optional_counter(row, "process_virtual_committed_kib")?,
            virtual_available_kib: optional_counter(row, "process_virtual_available_kib")?,
            system_total_kib: optional_counter(row, "system_total_kib")?,
            system_available_kib: optional_counter(row, "system_available_kib")?,
        };
        let pending_io = PendingIoPressurePoint {
            observed_rows: counter(row, "pending_io_rows")?,
            unknown_flags: counter(row, "pending_io_invalid")?,
            os_pending: optional_counter(row, "os_pending_io")?,
            completion_pending: optional_counter(row, "completion_pending_io")?,
        };
        let io_waits = IoWaitPressurePoint {
            population_rows: counter(row, "io_waiter_population_rows")?,
            unknown_types: counter(row, "io_waiter_unknown_types")?,
            observed_rows: counter(row, "io_waiter_rows")?,
            unknown_durations: counter(row, "io_waiter_unknown_durations")?,
            longest_wait_ms: optional_counter(row, "longest_io_related_wait_ms")?,
        };
        let grant_rows = counter(row, "grant_rows")?;
        let grant_waiters = counter(row, "grant_waiters")?;
        let point = Self { observed_at, schedulers, memory, grant_rows, grant_waiters, pending_io, io_waits };
        point.observation().map_err(|_| unavailable)?;
        Ok(point)
    }
    pub fn is_complete(&self) -> bool {
        self.observation().is_ok_and(|point| point.has_complete_population())
    }
    /// The loads that have room, if a read that uses this may go on. The point comes straight from the server, so its
    /// sample is always new.
    pub fn admit(&self, uses: ReadUse) -> Result<Vec<MeasuredLoad>, Error> {
        if !self.is_complete() {
            return Err(PressureReading::without_sample(Server, Some(0)).refusal());
        }
        load_check::admit(uses, &self.readings(), 0).map_err(PressureReading::refusal)
    }
    /// A pending I/O can be for the data as well as for the log, and so can a wait for one. So both are taken for full.
    fn readings(&self) -> Vec<Reading> {
        let runnable_limit = self.schedulers.observed_rows.saturating_mul(RUNNABLE_TASKS_PER_SCHEDULER);
        let flag = |low: Option<bool>| low.map(u64::from);
        let at = |limit: u64| Limit::At(limit as f64);
        let numbers: [(&'static str, &[LimitedResource], _, _); 9] = [
            ("runnable_tasks", &[Cpu], self.schedulers.runnable_tasks, at(runnable_limit)),
            ("worker_queue", &[Workers], self.schedulers.worker_queue, at(1)),
            ("failed_worker_creations", &[Workers], self.schedulers.failed_worker_creations, at(1)),
            // A large grant that others wait for makes the server say this of its process.
            ("process_physical_low", &[MemoryGrants], flag(self.memory.process_physical_low), Limit::Reported),
            ("process_virtual_low", &[ServerMemory], flag(self.memory.process_virtual_low), Limit::Reported),
            ("system_memory_low", &[ServerMemory], flag(self.memory.system_low), Limit::Reported),
            ("grant_waiters", &[MemoryGrants], Some(self.grant_waiters), at(1)),
            ("os_pending_io", &[DataReads, LogWrites], self.pending_io.os_pending, at(OS_PENDING_IO_PRESSURE)),
            (
                "longest_io_related_wait_ms",
                &[DataReads, LogWrites],
                // Without such a wait there is no longest one.
                self.io_waits.longest_wait_ms.or(Some(0)),
                at(IO_RELATED_WAIT_PRESSURE_MS),
            ),
        ];
        let readings = numbers.into_iter().flat_map(|(metric, resources, value, limit)| {
            resources.iter().map(move |resource| Reading {
                load: MeasuredLoad { scope: Server, resource: *resource },
                metric,
                value: value.map(|value| value as f64),
                limit,
            })
        });
        readings.collect()
    }
}
fn value<'a>(row: &'a Rec, name: &str) -> Option<&'a Val> {
    let mut matching = row.columns().filter(|(key, _)| *key == name);
    let first = matching.next().map(|(_, value)| value);
    if matching.next().is_some() { None } else { first }
}
fn counter(row: &Rec, name: &str) -> Result<u64, CollectionStop> {
    match value(row, name) {
        Some(Val::Int(value)) if *value >= 0 => Ok(*value as u64),
        _ => Err(CollectionStop::PressureUnavailable),
    }
}
fn optional_counter(row: &Rec, name: &str) -> Result<Option<u64>, CollectionStop> {
    match value(row, name) {
        Some(Val::Null) => Ok(None),
        _ => counter(row, name).map(Some),
    }
}
fn flag(row: &Rec, name: &str) -> Result<Option<bool>, CollectionStop> {
    match optional_counter(row, name)? {
        Some(0) => Ok(Some(false)),
        Some(1) => Ok(Some(true)),
        None => Ok(None),
        _ => Err(CollectionStop::PressureUnavailable),
    }
}
