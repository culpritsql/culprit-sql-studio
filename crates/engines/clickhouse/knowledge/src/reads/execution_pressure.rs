//! The executions that waited for the server, or wrote to disk because memory ran out.
use super::{
    Reach, RecipeKind,
    declaration::{
        HEALTH, MEASURED, Question, ReadBy, Recipe, RowTime, Servers, Statement, SystemRead, SystemRow, Turn,
    },
};
use crate::evidence::{
    CLICKHOUSE_RECENT_WINDOW, ClickHousePressureEvent, ClickHouseRequestIdentity, MIN_PRESSURE_EXECUTION_MS,
};
use culprit_model::{NativeIdentity, catalog_key, redact::HiddenValues};
use culprit_protocol::declared_reads::Texts;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct ExecutionPressure;

impl SystemRead for ExecutionPressure {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.query_log.execution-pressure",
            words: Some(catalog_key!("provider.clickhouse.source.execution_pressure")),
            delivers: &[],
            right: "SELECT ON system.query_log",
            sql: &[include_str!("sql/execution_pressure.sql")],
            max_rows: 128,
            reach: Reach::log(10_000_000),
        },
        version: 1,
        asked_for: &[RecipeKind::Operational],
        servers: Servers::Every,
        approval: MEASURED,
        turn: Turn::InOrder,
        asks: |asked| Question::about(asked.window.at_most(CLICKHOUSE_RECENT_WINDOW)),
        binds: |_, _| {
            let events = ClickHousePressureEvent::ALL.iter();
            let minima = events.clone().map(|event| event.minimum().to_string());
            Ok(vec![
                ("pressure_events", events.map(|event| event.native_name()).collect::<Vec<_>>().join(",")),
                ("pressure_minima", minima.collect::<Vec<_>>().join(",")),
                ("min_duration_ms", MIN_PRESSURE_EXECUTION_MS.to_string()),
            ])
        },
    };
    type Sent = ClickHouseExecutionPressure;
    const READ_BY: ReadBy = HEALTH;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"request":{"node":"node","database":"demo","query_id":"query-1","started_us":1767322900000000,
            "ended_us":1767322902000000},"family":"42","query_duration_ms":2000,"event":"ExternalSortCompressedBytes",
            "value":104857600},
        {"request":{"node":"node","database":"demo","query_id":"query-1","started_us":1767322900000000,
            "ended_us":1767322902000000},"family":"42","query_duration_ms":2000,
            "event":"ConcurrencyControlWaitMicroseconds","value":1500000}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "event": "ExternalSortCompressedBytes", "value": 104857600 })
    }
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

impl SystemRow for ClickHouseExecutionPressure {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::Before(|row, from| {
        culprit_model::parse_utc_instant(from).is_ok_and(|clock| {
            let upper = clock.timestamp_micros();
            let lower = upper.saturating_sub(CLICKHOUSE_RECENT_WINDOW.num_microseconds().unwrap_or_default());
            (lower..upper).contains(&row.request.ended_us)
        })
    });
    const SHOWN: &'static [&'static str] = &[];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |row| vec![&mut row.request.query_id];

    fn identity(&self) -> NativeIdentity {
        self.request.identity().qualified("profile_event", self.event.native_name())
    }

    fn is_valid(&self) -> bool {
        self.request.is_valid()
            && self.family.parse::<u64>().is_ok_and(|f| f.to_string() == self.family)
            && self.query_duration_ms >= MIN_PRESSURE_EXECUTION_MS
            && self.value >= self.event.minimum()
    }

    fn hide(&mut self, _: &mut HiddenValues) {
        self.request.redact_for_sharing();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{
        ClickHouseIncident, ClickHouseObservation, ItsOwnWork,
        tests::{database, failed_insert},
    };

    #[test]
    fn pressure_requires_material_native_work_and_preserves_the_exact_execution_and_wait_mode() {
        use ClickHouseIncident as Incident;
        use ClickHousePressureEvent as Event;
        let failure = failed_insert();
        let request = failure.request();
        let target = database(&request);
        let mut subjects = std::collections::BTreeSet::new();
        let cases = [
            (Event::ExternalAggregationCompressedBytes, Incident::ExternalAggregation, 64 << 20),
            (Event::ExternalSortCompressedBytes, Incident::ExternalSort, 64 << 20),
            (Event::ExternalJoinCompressedBytes, Incident::ExternalJoin, 64 << 20),
            (Event::ExternalDistinctCompressedBytes, Incident::ExternalDistinct, 64 << 20),
            (Event::ExternalSetCompressedBytes, Incident::ExternalSet, 64 << 20),
            (Event::ExternalPackedPartWriterCompressedBytes, Incident::PackedPartWriterSpill, 64 << 20),
            (Event::MemoryOvercommitWaitTimeMicroseconds, Incident::MemoryOvercommitWait, 1_000_000),
            (Event::ConcurrencyControlWaitMicroseconds, Incident::CpuSlotWait, 1_000_000),
            (Event::GlobalThreadPoolJobWaitTimeMicroseconds, Incident::WorkerQueueWait, 1_000_000),
            (Event::GlobalThreadPoolLockWaitMicroseconds, Incident::ThreadPoolLockWait, 1_000_000),
            (Event::RWLockReadersWaitMilliseconds, Incident::ReadWriteLockWait, 1000),
            (Event::RWLockWritersWaitMilliseconds, Incident::ReadWriteLockWait, 1000),
        ];
        assert_eq!(cases.len(), Event::ALL.len());
        for (event, incident, value) in cases {
            assert_eq!(serde_json::to_value(event).unwrap(), event.native_name());
            let row = ClickHouseExecutionPressure {
                request: request.clone(),
                family: "42".into(),
                query_duration_ms: 1000,
                event,
                value,
            };
            let point = ClickHouseObservation::ExecutionPressure(row.clone());
            assert_eq!(point.incident(), Some(incident));
            let expected = if value == 64 << 20 { ItsOwnWork::Yes } else { ItsOwnWork::No };
            assert_eq!(incident.declared().words.own_work, expected, "{event:?}: what it wrote, or how it waited");
            assert!(incident.has_execution_lookup());
            let lookup = point.execution_lookup(&target).unwrap();
            assert_eq!(lookup.request, request);
            assert!(lookup.table.is_none());
            assert!(subjects.insert(point.incident_subject().unwrap()));
            assert!(point.summary().contains(event.native_name()));
            for below in [
                ClickHouseExecutionPressure { value: value - 1, ..row.clone() },
                ClickHouseExecutionPressure { query_duration_ms: 999, ..row.clone() },
            ] {
                assert_eq!(ClickHouseObservation::ExecutionPressure(below).incident(), None);
            }
            let mut next = row;
            next.request.query_id.push_str("-next");
            let next = ClickHouseObservation::ExecutionPressure(next);
            assert_eq!(next.incident_subject(), point.incident_subject());
            assert_ne!(next.identity(), point.identity());
        }
    }
}
