use super::*;
use crate::operational::{CounterReadContext, decode_values};
use culprit_model::{MetricKey, resources::signal_id};
use culprit_protocol::CollectionTarget;

fn setting(name: &str, value: &str) -> Setting {
    Setting { name: name.into(), value: value.into(), default_value: None, scope: "server".into() }
}

fn server() -> CollectionTarget {
    CollectionTarget::Shared(crate::instance::endpoint("192.0.2.1", "5432", "42").unwrap())
}

fn counted(source: &str, scope: MeasurementScope, values: &[(&str, u64)]) -> CounterRow {
    let counters = values.iter().map(|(name, value)| {
        let mut sample = NativeCounterSample::gauge(name, *value, CounterUnit::Count, scope, source, name);
        sample.nature = culprit_model::native_counters::CounterNature::Cumulative;
        sample
    });
    CounterRow(
        ObservedSourceId::new(source),
        NativeCounterSet {
            identity: NativeIdentity::new(source),
            scope,
            properties: Default::default(),
            counters: counters.collect(),
            ratios: vec![],
            ratio_gaps: vec![],
        },
    )
}

#[test]
fn the_deadlock_count_keeps_the_session_row_and_its_wait_logging_setting() {
    for (value, expected) in [("on", true), ("off", false)] {
        let sessions = counted(SESSIONS_SOURCE, MeasurementScope::Database, &[("deadlocks", 9)]);
        let sources = vec![
            StateSourceCoverage::collected(DATABASE_AGE.into(), 1),
            StateSourceCoverage::collected(SESSIONS_SOURCE.into(), 1),
        ];
        let settings = [setting(LOG_LOCK_WAITS, value)];
        let parts = saved(shop(), &[database("shop", 7), sessions], sources, &settings).unwrap();
        assert_eq!(states(&parts), [(MULTIXACTS.name, SourceState::Collected), (DEADLOCKS, SourceState::Collected)]);
        let counted = parts.deadlocks.unwrap();
        assert_eq!(counted.row, 1);
        assert_eq!(counted.report.counted, Some(9.0));
        assert_eq!(counted.report.lock_waits_logged, Some(expected));
    }
}

#[test]
fn checkpoint_totals_and_requested_share_come_from_the_supported_view() {
    for (source, timed, requested) in [
        ("pg_stat_bgwriter", "checkpoints_timed", "checkpoints_req"),
        ("pg_stat_checkpointer", "num_timed", "num_requested"),
    ] {
        let row = counted(source, MeasurementScope::Server, &[(timed, 3), (requested, 1)]);
        let sources = vec![StateSourceCoverage::collected(source.into(), 1)];
        let parts = saved(server(), &[row], sources, &[]).unwrap();
        assert_eq!(states(&parts), [(CHECKPOINTS.name, SourceState::Collected)]);
        let pressure = parts.pressure.unwrap();
        assert!(pressure.files.is_empty());
        let value = |key| pressure.signal(&MetricKey::from_static(key)).unwrap().value;
        assert_eq!(value(signal_id::CHECKPOINTS), 4.0);
        assert_eq!(value(signal_id::CHECKPOINTS_REQUESTED), 25.0);
    }
}

fn io(write_ms: u32) -> CounterRow {
    let context = CounterReadContext {
        database_oid: "5",
        started_at: "2026-01-01T00:00:00Z",
        block_bytes: 8192,
        version: 160_000,
    };
    let values = serde_json::json!({
        "backend_type":"client backend", "object":"relation", "context":"normal", "op_bytes":8192,
        "reads":2, "read_time":4.0, "writes":3, "extends":1, "write_time":write_ms, "extend_time":0,
    });
    CounterRow(ObservedSourceId::new(IO_SOURCE), decode_values(IO_SOURCE, values, context).unwrap())
}

#[test]
fn file_pressure_survives_without_checkpoints_but_unmeasured_latency_stays_unknown() {
    for (timing, duration, observed_ms) in [("on", 8, Some(8.0)), ("off", 8, None), ("on", 0, None)] {
        let rows = [io(duration)];
        let sources = vec![StateSourceCoverage::collected(IO_SOURCE.into(), 1)];
        let settings = [setting("track_io_timing", timing)];
        let parts = saved(server(), &rows, sources, &settings).unwrap();
        assert_eq!(states(&parts), [(FILE_LATENCY.name, SourceState::Collected)]);
        let pressure = parts.pressure.unwrap();
        assert!(pressure.signals.is_empty());
        let [file] = pressure.files.as_slice() else { panic!("expected one file group") };
        assert_eq!((file.reads, file.writes), (2.0, 4.0));
        assert_eq!(file.write_ms, observed_ms);
    }
}
