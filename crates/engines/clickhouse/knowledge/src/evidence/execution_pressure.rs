//! Each observation binds one native counter to one completed coordinator execution.
use super::*;
use crate::{questions::RECORDED_EXECUTION, who};
use culprit_check_kit::{
    evidence::SPILL_MATTERS_BYTES,
    incident_limit::{Extent, IncidentLimit},
};
use culprit_model::{
    Severity,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    derived_diagnosis::responsibility::Responsibility,
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
};

pub use crate::reads::source_id::CLICKHOUSE_EXECUTION_PRESSURE as CLICKHOUSE_PRESSURE_SOURCE;
pub const MIN_PRESSURE_EXECUTION_MS: u64 = 1000;
const MIN_WAIT_MS: u64 = 1000;

// Keep each ClickHouse counter's native spelling, unit and diagnosis in a single catalog.
macro_rules! pressure_events {
    ($($event:ident => ($incident:ident, $unit:ident)),+ $(,)?) => {
        #[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
                #[derive(culprit_model::EngineOwners)]
                #[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
        pub enum ClickHousePressureEvent { $($event),+ }

        impl ClickHousePressureEvent {
            pub const ALL: &[Self] = &[$(Self::$event),+];

            pub fn native_name(self) -> &'static str {
                match self { $(Self::$event => stringify!($event)),+ }
            }
            fn unit(self) -> PressureUnit {
                match self { $(Self::$event => PressureUnit::$unit),+ }
            }
            fn incident(self) -> ClickHouseIncident {
                match self { $(Self::$event => ClickHouseIncident::$incident),+ }
            }
        }
    };
}
pressure_events! {
    ExternalSortCompressedBytes => (ExternalSort, Bytes),
    ExternalAggregationCompressedBytes => (ExternalAggregation, Bytes),
    ExternalJoinCompressedBytes => (ExternalJoin, Bytes),
    ExternalDistinctCompressedBytes => (ExternalDistinct, Bytes),
    ExternalSetCompressedBytes => (ExternalSet, Bytes),
    ExternalPackedPartWriterCompressedBytes => (PackedPartWriterSpill, Bytes),
    MemoryOvercommitWaitTimeMicroseconds => (MemoryOvercommitWait, Microseconds),
    GlobalThreadPoolJobWaitTimeMicroseconds => (WorkerQueueWait, Microseconds),
    ConcurrencyControlWaitMicroseconds => (CpuSlotWait, Microseconds),
    GlobalThreadPoolLockWaitMicroseconds => (ThreadPoolLockWait, Microseconds),
    RWLockReadersWaitMilliseconds => (ReadWriteLockWait, Milliseconds),
    RWLockWritersWaitMilliseconds => (ReadWriteLockWait, Milliseconds),
}
/// One query that has more work than usual is nothing. The log doesn't say how many runs there were, so a share can't be
/// asked for.
const fn execution(
    responsible: Responsibility,
    after_restart: AfterRestart,
    own_work: ItsOwnWork,
    shown_by: fn(&ClickHouseObservation) -> Option<Extent>,
    title: fn() -> Message,
    next_step: fn() -> Message,
) -> ClickHouseKind {
    ClickHouseKind {
        of: TroubleOf::Database,
        opened_by: crate::questions::OPERATIONAL,
        asks: RECORDED_EXECUTION,
        limit: IncidentLimit::SAME_EVENT,
        responsible,
        names: &[],
        over: IncidentRecovery::Listed(after_restart),
        shown_by,
        words: InClickHouse { title, next_step, severity: Severity::Medium, own_work },
    }
}

/// The query, the data or a setting is the reason, and all of them are the same after a restart.
const fn spilled(
    shown_by: fn(&ClickHouseObservation) -> Option<Extent>,
    title: fn() -> Message,
    next_step: fn() -> Message,
) -> ClickHouseKind {
    execution(
        culprit_check_kit::who::MEASURED_STATEMENT,
        AfterRestart::GoesOn,
        ItsOwnWork::Yes,
        shown_by,
        title,
        next_step,
    )
}

/// What the query waited for ends with the process.
const fn waited(
    shown_by: fn(&ClickHouseObservation) -> Option<Extent>,
    title: fn() -> Message,
    next_step: fn() -> Message,
) -> ClickHouseKind {
    execution(who::WAITING_QUERY, AfterRestart::Over, ItsOwnWork::No, shown_by, title, next_step)
}

pub const EXTERNAL_SORT: ClickHouseKind = spilled(
    |row| shows(row, ClickHouseIncident::ExternalSort),
    || message!("provider.clickhouse.execution_pressure.sort.title"),
    || message!("provider.clickhouse.execution_pressure.sort.followup"),
);

pub const EXTERNAL_AGGREGATION: ClickHouseKind = spilled(
    |row| shows(row, ClickHouseIncident::ExternalAggregation),
    || message!("provider.clickhouse.execution_pressure.aggregation.title"),
    || message!("provider.clickhouse.execution_pressure.aggregation.followup"),
);

pub const EXTERNAL_JOIN: ClickHouseKind = spilled(
    |row| shows(row, ClickHouseIncident::ExternalJoin),
    || message!("provider.clickhouse.execution_pressure.join.title"),
    || message!("provider.clickhouse.execution_pressure.join.followup"),
);

pub const EXTERNAL_DISTINCT: ClickHouseKind = spilled(
    |row| shows(row, ClickHouseIncident::ExternalDistinct),
    || message!("provider.clickhouse.execution_pressure.distinct.title"),
    || message!("provider.clickhouse.execution_pressure.distinct.followup"),
);

pub const EXTERNAL_SET: ClickHouseKind = spilled(
    |row| shows(row, ClickHouseIncident::ExternalSet),
    || message!("provider.clickhouse.execution_pressure.set.title"),
    || message!("provider.clickhouse.execution_pressure.set.followup"),
);

pub const PACKED_PART_WRITER_SPILL: ClickHouseKind = spilled(
    |row| shows(row, ClickHouseIncident::PackedPartWriterSpill),
    || message!("provider.clickhouse.execution_pressure.packed_part.title"),
    || message!("provider.clickhouse.execution_pressure.packed_part.followup"),
);

pub const MEMORY_OVERCOMMIT_WAIT: ClickHouseKind = waited(
    |row| shows(row, ClickHouseIncident::MemoryOvercommitWait),
    || message!("provider.clickhouse.execution_pressure.memory_wait.title"),
    || message!("provider.clickhouse.execution_pressure.memory_wait.followup"),
);

pub const WORKER_QUEUE_WAIT: ClickHouseKind = waited(
    |row| shows(row, ClickHouseIncident::WorkerQueueWait),
    || message!("provider.clickhouse.execution_pressure.worker.title"),
    || message!("provider.clickhouse.execution_pressure.worker.followup"),
);

pub const CPU_SLOT_WAIT: ClickHouseKind = waited(
    |row| shows(row, ClickHouseIncident::CpuSlotWait),
    || message!("provider.clickhouse.execution_pressure.cpu_slot.title"),
    || message!("provider.clickhouse.execution_pressure.cpu_slot.followup"),
);

pub const THREAD_POOL_LOCK_WAIT: ClickHouseKind = waited(
    |row| shows(row, ClickHouseIncident::ThreadPoolLockWait),
    || message!("provider.clickhouse.execution_pressure.pool_lock.title"),
    || message!("provider.clickhouse.execution_pressure.pool_lock.followup"),
);

pub const READ_WRITE_LOCK_WAIT: ClickHouseKind = waited(
    |row| shows(row, ClickHouseIncident::ReadWriteLockWait),
    || message!("provider.clickhouse.execution_pressure.rwlock.title"),
    || message!("provider.clickhouse.execution_pressure.rwlock.followup"),
);

fn shows(row: &ClickHouseObservation, incident: ClickHouseIncident) -> Option<Extent> {
    let ClickHouseObservation::ExecutionPressure(row) = row else { return None };
    (row.event.incident() == incident).then(|| Extent::times(1))
}

impl ClickHousePressureEvent {
    pub fn minimum(self) -> u64 {
        match self.unit() {
            PressureUnit::Bytes => SPILL_MATTERS_BYTES,
            PressureUnit::Milliseconds => MIN_WAIT_MS,
            PressureUnit::Microseconds => MIN_WAIT_MS * 1000,
        }
    }
}
enum PressureUnit {
    Bytes,
    Milliseconds,
    Microseconds,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseExecutionPressure {
    pub request: ClickHouseRequestIdentity,
    pub family: String,
    pub query_duration_ms: u64,
    pub event: ClickHousePressureEvent,
    pub value: u64,
}
impl ClickHouseExecutionPressure {
    pub(super) fn is_valid(&self) -> bool {
        self.request.is_valid()
            && self.family.parse::<u64>().is_ok_and(|f| f.to_string() == self.family)
            && self.query_duration_ms >= MIN_PRESSURE_EXECUTION_MS
            && self.value >= self.event.minimum()
    }
    pub(super) fn summary_message(&self) -> Message {
        let value = match self.event.unit() {
            PressureUnit::Bytes => MessageValue::Bytes(self.value as f64),
            PressureUnit::Milliseconds => MessageValue::Duration(self.value as f64),
            PressureUnit::Microseconds => MessageValue::Duration(self.value as f64 / 1000.0),
        };
        culprit_model::message!(
            "provider.clickhouse.execution_pressure.summary",
            request = self.request.query_id.as_str(),
            node = self.request.node.as_str(),
            duration = MessageValue::Duration(self.query_duration_ms as f64),
            event = self.event.native_name(),
            value = value
        )
    }
}
