//! Each observation binds one native counter to one completed coordinator execution.
use super::*;

pub const CLICKHOUSE_PRESSURE_SOURCE: &str = "system.query_log.execution-pressure";
pub const CLICKHOUSE_PRESSURE_WINDOW_MINUTES: i64 = 15;
pub const MIN_PRESSURE_EXECUTION_MS: u64 = 1000;
const MIN_SPILL_BYTES: u64 = 64 * 1024 * 1024;
const MIN_WAIT_MS: u64 = 1000;

// Keep each ClickHouse counter's native spelling, unit and diagnosis in a single catalog.
macro_rules! pressure_events {
    ($($event:ident => ($incident:ident, $unit:ident)),+ $(,)?) => {
        #[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
        #[ts(export)]
        #[derive(crate::EngineOwners)]
        pub enum ClickHousePressureEvent { $($event),+ }

        impl ClickHousePressureEvent {
            pub const ALL: &[Self] = &[$(Self::$event),+];

            pub fn native_name(self) -> &'static str {
                match self { $(Self::$event => stringify!($event)),+ }
            }
            fn unit(self) -> PressureUnit {
                match self { $(Self::$event => PressureUnit::$unit),+ }
            }
            pub(super) fn incident(self) -> ClickHouseIncident {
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
impl ClickHousePressureEvent {
    pub fn minimum(self) -> u64 {
        match self.unit() {
            PressureUnit::Bytes => MIN_SPILL_BYTES,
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
#[ts(export)]
#[derive(crate::EngineOwners)]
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
    pub(super) fn summary(&self) -> String {
        let value = match self.event.unit() {
            PressureUnit::Bytes => crate::format::bytes(self.value as f64),
            PressureUnit::Milliseconds => crate::format::duration(self.value as f64),
            PressureUnit::Microseconds => crate::format::duration(self.value as f64 / 1000.0),
        };
        crate::t!(
            "provider.clickhouse.execution_pressure.summary",
            request = &self.request.query_id,
            node = &self.request.node,
            duration = crate::format::duration(self.query_duration_ms as f64),
            event = self.event.native_name(),
            value = value
        )
    }
}
