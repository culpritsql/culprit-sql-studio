//! Each observation binds one native counter to one completed coordinator execution.
use super::*;
use culprit_model::i18n::{Message, MessageValue};

pub use crate::reads::source_id::CLICKHOUSE_EXECUTION_PRESSURE as CLICKHOUSE_PRESSURE_SOURCE;
pub const CLICKHOUSE_PRESSURE_WINDOW_MINUTES: i64 = 15;
pub const MIN_PRESSURE_EXECUTION_MS: u64 = 1000;
const MIN_SPILL_BYTES: u64 = 64 * 1024 * 1024;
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
            request = MessageValue::private_engine_text(&self.request.query_id),
            node = MessageValue::private_engine_text(&self.request.node),
            duration = MessageValue::Duration(self.query_duration_ms as f64),
            event = self.event.native_name(),
            value = value
        )
    }
}
