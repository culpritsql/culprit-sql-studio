use super::*;
use culprit_check_kit::statement_changes::CounterEpoch;
use culprit_model::{
    MeasurementScope, ResetMarker, UtcInstant,
    native_counters::MeasurementValue,
    runtime_measurement::{RuntimeMetricKey, RuntimeMetricUnit},
};
use culprit_protocol::StatementCounterSample;

fn named(query: &str, qualifiers: &[(&str, &str)]) -> NativeQueryIdentity {
    let qualifiers = qualifiers.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned()));
    NativeQueryIdentity { query_id: query.into(), qualifiers: qualifiers.collect() }
}

#[test]
fn an_entry_is_a_statement_of_a_user_on_its_own_or_within_another_one() {
    let entry = |identity: &NativeQueryIdentity| Work::entry(identity).ok();
    let own = named("-7", &[("userid", "10"), ("toplevel", "true")]);
    let nested = named("-7", &[("userid", "10"), ("toplevel", "false")]);
    let unsaid = named("-7", &[("userid", "10")]);
    let other = named("-7", &[("userid", "11"), ("toplevel", "true")]);
    let entries = [&own, &nested, &unsaid, &other].map(|identity| entry(identity).unwrap());
    for (at, one) in entries.iter().enumerate() {
        assert!(entries[at + 1..].iter().all(|another| another != one), "{one:?}");
    }
    let restarted = named("-7", &[("userid", "10"), ("toplevel", "true"), ("stats_since", "2026-10-11T12:00:00Z")]);
    assert_eq!(entry(&restarted), entry(&own), "it's still the same entry, and its start says the rest");
    assert_eq!([&own, &nested, &unsaid, &other].map(Work::is_nested), [false, true, false, false]);
    for broken in [
        named("seven", &[("userid", "10")]),
        named("-7", &[]),
        named("-7", &[("userid", "postgres")]),
        named("-7", &[("userid", "10"), ("toplevel", "yes")]),
    ] {
        assert_eq!(entry(&broken), None, "{broken:?}");
    }
}

#[test]
fn a_read_lists_600_statements_and_each_kind_of_work_besides_time_has_20_places_of_them() {
    assert_eq!(LIMITS.places, [520, 20, 20, 20, 20]);
    assert_eq!(LIMITS.every_statement_after, Duration::from_secs(7_200));
}

#[test]
fn a_full_table_of_statements_takes_less_than_4_mb_and_more_than_8_are_not_kept() {
    let start = "2026-10-01T00:00:00.123456Z";
    let count = |name: String| StatementCounter {
        key: RuntimeMetricKey::Native(format!("fixture.{name}")),
        unit: RuntimeMetricUnit::Count,
        total: MeasurementValue::count(1),
    };
    let work = || Work { time: vec![("time", RuntimeMetricKey::Duration)], others: Default::default() };
    let remembered = |statements: u32| {
        let rows = (0..statements).map(|id| StatementCounterSample {
            member: None,
            identity: named(&id.to_string(), &[("userid", "10"), ("toplevel", "true"), ("stats_since", start)]),
            scope: MeasurementScope::Database,
            observed_at: UtcInstant::parse("2026-10-11T12:00:00Z").unwrap(),
            reset: ResetMarker::At(start.into()),
            totals: (0..40).map(|at| count(at.to_string())).collect(),
            distributions: vec![],
        });
        let epoch = CounterEpoch { reset: ResetMarker::At("2026-10-01T00:00:00Z".into()), removals: None };
        let mut read = StatementRead::new(work(), MeasurementScope::Database, None, None);
        read.records(epoch, rows.collect(), true).unwrap();
        read.remembered().map(|memory| memory.bytes())
    };
    let bytes = remembered(5_000).expect("a full table fits into the limit");
    assert!((3 << 20..4 << 20).contains(&bytes), "{bytes}");
    assert_eq!(remembered(15_000), None);
}
