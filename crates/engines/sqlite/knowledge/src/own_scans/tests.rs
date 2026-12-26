use super::*;
use culprit_model::{
    CaptureIdentity, MeasurementScope, NativeIdentity,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    resources::SequenceCapacity,
};
use culprit_protocol::{ObservedSample, ObservedSourceId};

struct Gauge(ObservedSourceId, NativeCounterSet);

impl SavedRow for Gauge {
    fn sample(&self) -> ObservedSample<'_> {
        ObservedSample::plain(&self.0, &self.1.identity.id, self.1.scope)
    }
    fn counters(&self) -> Option<&NativeCounterSet> {
        Some(&self.1)
    }
    fn sequence(&self) -> Option<&SequenceCapacity> {
        None
    }
}

fn gauge(id: &str, name: &str, source: &str, field: &str, value: u64, unit: CounterUnit) -> Gauge {
    let scope = MeasurementScope::Database;
    let set = NativeCounterSet {
        identity: NativeIdentity::new(id),
        scope,
        counters: vec![NativeCounterSample::gauge(name, value, unit, scope, source, field)],
        ratios: vec![],
        ratio_gaps: vec![],
        properties: Default::default(),
    };
    Gauge(ObservedSourceId::new(FILE_SOURCE), set)
}

fn log(bytes: u64) -> Gauge {
    gauge("wal-file", "wal-file-bytes", "wal-file", "bytes", bytes, CounterUnit::Bytes)
}

fn pages() -> Gauge {
    gauge("page_count", "page_count", FILE_SOURCE, "page_count", 3, CounterUnit::Count)
}

fn scan(rows: &[Gauge], complete: bool) -> Result<ScanParts<SqliteFact, Infallible>> {
    let identity = CaptureIdentity { observation_id: "fixture".into(), revision: None };
    file_health(&SavedCapture {
        identity: &identity,
        source: &(),
        scope: None,
        settings: &[],
        statements: None,
        before: None,
        rows: rows.iter().enumerate().collect(),
        complete,
    })
}

#[test]
fn a_saved_capture_says_how_large_the_log_is_and_which_row_a_finding_rests_on() {
    for (complete, state) in [(true, SourceState::Collected), (false, SourceState::Partial)] {
        let parts = scan(&[pages(), log(4096)], complete).unwrap();
        let ScanSources::AsReadAnd(outcomes) = &parts.sources else { panic!("the checks know the log by its name") };
        let [wal] = outcomes.as_slice() else { panic!("{outcomes:?}") };
        assert_eq!((wal.source.as_str(), wal.state), (WAL_SOURCE.name, state));
        let [SqliteFact::FileHealth(health)] = parts.facts.as_slice() else { panic!("{:?}", parts.facts) };
        assert_eq!(health.wal_bytes, Some(4096.0));
        assert_eq!(parts.about_the_database, [1]);
    }
}

#[test]
fn a_file_without_a_log_says_nothing_about_one_and_two_logs_are_refused() {
    let without = scan(&[pages()], true).unwrap();
    assert!(matches!(without.sources, ScanSources::AsRead) && without.facts.is_empty());
    assert!(without.about_the_database.is_empty());
    assert!(scan(&[log(1), log(2)], true).is_err());
}
