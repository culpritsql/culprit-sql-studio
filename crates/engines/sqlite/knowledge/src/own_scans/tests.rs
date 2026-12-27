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

#[test]
fn only_query_plans_report_no_saved_plans() {
    let live = <SqliteFact as SavedScans<(), Gauge>>::only_live;
    assert_eq!(live(Capability::QueryPlans), Some(OnlyLive::NoSavedPlans));
    assert_eq!(live(Capability::TerminalQueryLog), None);
}

#[test]
fn the_log_check_distinguishes_a_missing_file_measurement_from_zero_bytes() {
    use culprit_check_kit::own_checks::{OwnChecks, OwnFacts};
    let check = SqliteFact::CHECKS.iter().find(|check| check.declaration.id == SqliteCheck::SqliteWal.name()).unwrap();
    let observed = check.observed.unwrap();
    let measured = |rows: &[Gauge]| {
        let read = scan(rows, true).unwrap();
        observed(&OwnFacts { observed: read.facts.iter().collect(), recorded: None, failures: vec![] })
    };
    assert!(!measured(&[pages()]));
    assert!(measured(&[pages(), log(0)]));
    assert!(measured(&[pages(), log(4096)]));
}

#[test]
fn a_saved_file_measurement_needs_its_own_dataset_and_database_scope() {
    use crate::{own_rows::tests::saved, reads::FileDataset};
    use culprit_protocol::own_rows::{OwnRows, RowFits, RowView, RowsOf, SharedBody, StoredRow};

    struct Envelope {
        scope: MeasurementScope,
        gauge: Gauge,
    }
    impl StoredRow for Envelope {
        fn sample(&self) -> ObservedSample<'_> {
            ObservedSample { scope: self.scope, ..self.gauge.sample() }
        }
        fn is_valid(&self) -> bool {
            self.sample().is_valid() && self.gauge.1.is_valid()
        }
        fn shared_body(&self) -> Option<SharedBody<'_>> {
            Some(SharedBody::Counters(&self.gauge.1))
        }
    }

    let observed = |dataset, scope| {
        let row = Envelope { scope, gauge: log(50) };
        let view = RowView { row: &row, own: None };
        SqliteFact::row_fits(&saved(dataset), RowsOf::Dataset(dataset.recorded()), view).unwrap()
    };
    assert_eq!(observed(FileDataset::Operational, MeasurementScope::Database), RowFits::Yes);
    assert_eq!(observed(FileDataset::Operational, MeasurementScope::Server), RowFits::No);
    assert_eq!(observed(FileDataset::Settings, MeasurementScope::Database), RowFits::No);
}
