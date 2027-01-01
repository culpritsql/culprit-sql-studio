use super::*;
use culprit_check_kit::statement_work::{is_own_work, mostly_waited};
use culprit_model::{
    NativeQueryIdentity, ResetMarker, UtcInstant,
    plan::PayloadUnavailable,
    runtime_measurement::{MeasurementValue, RuntimeMetricUnit},
    workload::{StatementOrigin, share::WorkMeasure},
};
use std::collections::BTreeMap;

fn sample(totals: Vec<StatementCounter>) -> StatementCounterSample {
    let qualifiers = [("schema".into(), "shop".into()), ("first_seen_us".into(), "1577836800000000".into())].into();
    StatementCounterSample {
        member: None,
        scope: MeasurementScope::Database,
        identity: NativeQueryIdentity { query_id: "0123456789abcdef0123456789abcdef".into(), qualifiers },
        observed_at: UtcInstant::parse("2030-05-06T11:00:00Z").unwrap(),
        reset: ResetMarker::Unknown,
        totals,
        distributions: vec![],
    }
}

fn native_counter(name: &str, unit: RuntimeMetricUnit, value: u64) -> StatementCounter {
    StatementCounter { key: RuntimeMetricKey::Native(name.into()), unit, total: MeasurementValue::count(value) }
}

#[test]
fn a_digest_belongs_to_its_default_database() {
    let known = sample(vec![]);
    assert_eq!(CountedDigests::owner(&known).unwrap(), "shop");
    let changed = |change: fn(&mut StatementCounterSample)| {
        let mut other = known.clone();
        change(&mut other);
        CountedDigests::owner(&other).is_err()
    };
    assert!(changed(|other| other.scope = MeasurementScope::Server));
    assert!(changed(|other| other.identity.query_id = "42".into()), "that is no digest");
    assert!(changed(|other| _ = other.identity.qualifiers.remove("schema")));
}

#[test]
fn a_digest_says_how_long_it_waited_for_locks_and_how_many_rows_it_read_and_changed() {
    let known = [
        native_counter(LOCK_TIME_METRIC, RuntimeMetricUnit::Picoseconds, 36_000_000_000_000_001),
        native_counter(ROWS_EXAMINED_KEY, RuntimeMetricUnit::Count, 700),
        native_counter(reading::ROWS_AFFECTED_KEY, RuntimeMetricUnit::Count, 30),
    ];
    let ten_hours = 36_000_000.0;
    let recorded = CountedDigests::recorded_waits(&known).unwrap();
    assert_eq!((recorded.known_ms, recorded.unassigned_ms), ([(WaitClass::Lock, ten_hours)].into(), 0.0));
    let wait = CountedDigests::wait(&known).unwrap();
    assert_eq!((wait.category, wait.wait_ms), (Some(WaitClass::Lock), Some(ten_hours)));
    assert_eq!(
        (CountedDigests::rows_examined(&known), CountedDigests::rows_changed(&known)),
        (Some(700.0), Some(30.0))
    );

    let no_wait = [native_counter(LOCK_TIME_METRIC, RuntimeMetricUnit::Picoseconds, 0)];
    assert!(CountedDigests::wait(&no_wait).is_none(), "a report lists no wait of zero");
    assert_eq!(CountedDigests::recorded_waits(&no_wait).unwrap().known_ms, [(WaitClass::Lock, 0.0)].into());
    assert!(CountedDigests::recorded_waits(&[]).is_none() && CountedDigests::rows_examined(&[]).is_none());
}

/// It can need more time than all others, and still somebody else had the lock for most of it.
#[test]
fn a_statement_that_mostly_waited_for_locks_had_the_trouble_and_didnt_make_it() {
    let did_the_work = |waited_ms: u64| {
        let counted = [native_counter(LOCK_TIME_METRIC, RuntimeMetricUnit::Picoseconds, waited_ms * 1_000_000_000)];
        let waits = CountedDigests::recorded_waits(&counted).unwrap();
        is_own_work(WorkMeasure::Elapsed, mostly_waited(60_000.0, waits.known_ms))
    };
    assert!(did_the_work(30_000));
    assert!(!did_the_work(30_001));
}

#[test]
fn a_digest_is_an_applications_unless_it_reads_only_the_tables_of_the_server() {
    let (identity, context) = (sample(vec![]).identity, BTreeMap::new());
    let is_application = |sql: &DefinitionPayload, origin| {
        CountedDigests::is_application(&Definition { position: 0, identity: &identity, origin, sql, context: &context })
    };
    let text = |sql: &str| DefinitionPayload::from_redacted_text(sql.into());
    let (orders, digests) = (text("SELECT * FROM `orders`"), text("SELECT * FROM `performance_schema` . `threads`"));
    assert!(is_application(&orders, StatementOrigin::Unknown));
    assert!(!is_application(&orders, StatementOrigin::EngineInternal));
    assert!(!is_application(&digests, StatementOrigin::Unknown));
    // MySQL 9.7 counts the preparing and the forgetting of a statement too.
    for word in ["PREPARE", "DEALLOCATE"] {
        let about = |statement: &str| text(&format!("{word} {statement}"));
        assert!(is_application(&about("SELECT * FROM `orders`"), StatementOrigin::Unknown));
        let monitoring = about("SELECT * FROM `performance_schema` . `threads`");
        assert!(!is_application(&monitoring, StatementOrigin::Unknown), "{word}");
    }
    let without_text = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
    assert!(!is_application(&without_text, StatementOrigin::Unknown), "nobody knows what it read");
}
