use super::*;
use culprit_model::{
    catalog::{CatalogEvidence, NativeCatalogDefinition},
    native_counters::NativeCounterSample,
};

const FAILED: &str = "2020-01-01T11:00:00Z";
const LATER: &str = "2020-01-01T11:05:00Z";
const WAL: &str = "000000010000000000000007";

fn archive(source: &str, scope: MeasurementScope, archived_at: Option<&str>) -> NativeCounterSet {
    let count = "failed_count";
    let mut sample = NativeCounterSample::gauge(count, 1, CounterUnit::Count, scope, source, count);
    sample.nature = CounterNature::Cumulative;
    let mut properties =
        BTreeMap::from([("last_failed_time".into(), FAILED.into()), ("last_failed_wal".into(), WAL.into())]);
    if let Some(at) = archived_at {
        properties.insert("last_archived_time".into(), at.into());
    }
    NativeCounterSet {
        identity: NativeIdentity::new(source).qualified("postmaster_started_at", "2020-01-01T10:00:00Z"),
        scope,
        properties,
        counters: vec![sample],
        ratios: vec![],
        ratio_gaps: vec![],
    }
}

fn failure(source: &str, counters: &NativeCounterSet) -> Option<PostgresDiagnosticIncident> {
    recorded_failure(FailurePopulation::Archiver, source, counters, "2020-01-01T12:00:00Z")
}

#[test]
fn only_a_later_archive_recovers_the_failure_of_a_wal_file() {
    for at in [None, Some("2020-01-01T10:59:59Z"), Some(FAILED)] {
        let reading = archive(ARCHIVER_SOURCE, MeasurementScope::Server, at);
        assert!(!archives_again(ARCHIVER_SOURCE, &reading));
        let Some(PostgresDiagnosticIncident::ArchiveFailure(ArchiveFailure { at, wal })) =
            failure(ARCHIVER_SOURCE, &reading)
        else {
            panic!("the failed archive should still be open");
        };
        assert_eq!(at, UtcInstant::parse(FAILED).unwrap());
        assert_eq!(wal, WAL);
    }
    let mut recovered = archive(ARCHIVER_SOURCE, MeasurementScope::Server, Some(LATER));
    assert!(archives_again(ARCHIVER_SOURCE, &recovered));
    assert!(failure(ARCHIVER_SOURCE, &recovered).is_none());
    recovered.properties.remove("last_failed_time");
    assert!(archives_again(ARCHIVER_SOURCE, &recovered));
}

#[test]
fn archive_failure_and_recovery_require_the_same_instance_archiver_source() {
    for (source, scope) in [(ARCHIVER_SOURCE, MeasurementScope::Database), (SESSIONS_SOURCE, MeasurementScope::Server)]
    {
        let failed = archive(source, scope, None);
        let recovered = archive(source, scope, Some(LATER));
        assert!(failure(source, &failed).is_none());
        assert!(!archives_again(source, &recovered));
    }
    let other = archive(SESSIONS_SOURCE, MeasurementScope::Server, Some(LATER));
    assert!(!archives_again(ARCHIVER_SOURCE, &other));
}

#[test]
fn a_sequence_requires_explicit_cycle_semantics_before_claiming_it_can_run_out() {
    let sequence = NativeCatalogDefinition {
        identity: NativeIdentity::new("41").qualified("database_oid", "7"),
        object_type: SEQUENCE_OBJECT.into(),
        properties: [
            ("name", "orders_id_seq"),
            ("step", "1"),
            ("min_value", "1"),
            ("max_value", "100"),
            ("current_value", "99"),
        ]
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .into(),
        definition: None,
        predicate: None,
        digests: Default::default(),
    };
    let CatalogEvidence::Counters(mut point) = sequence.measured(MeasurementScope::Database, vec![]) else { panic!() };
    assert!(qualified_sequence(SEQUENCES_SOURCE, &point).is_none());
    for (flag, expected) in [("t", Some(true)), ("false", Some(false)), ("unknown", None)] {
        point.catalog.properties.insert("cycle".into(), flag.into());
        assert_eq!(qualified_sequence(SEQUENCES_SOURCE, &point).map(|s| s.cycles), expected);
    }
}
