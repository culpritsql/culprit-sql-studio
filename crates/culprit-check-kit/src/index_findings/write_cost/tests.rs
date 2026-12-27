//! The number and the sentence of a write cost cover one period.
use super::*;

/// The write cost on one table after ten days of server uptime.
fn measured(writes: f64, say_per_day: bool) -> IndexWriteCost {
    let period = CounterPeriod { start: key!("support.since.restart"), days: Some(10.0) };
    let (days, may_have_reset) = (Some(10.0), !say_per_day);
    let window = CounterWindow { period, days, say_per_day, may_have_reset, named_by_engine: false };
    let mut primary = crate::index_remedy::test_index("pk_invoice", &["id"], None);
    (primary.is_primary_key, primary.writes) = (true, Some(writes));
    IndexWriteCost::measure(
        "dbo",
        "invoice",
        window,
        say_per_day,
        None,
        std::iter::once(&primary),
        "2026-10-11T12:00:00Z",
    )
    .unwrap()
}

#[test]
fn writes_have_a_daily_number_only_where_the_sentence_says_a_day() {
    for (say_per_day, expected) in [(true, Some(120.0)), (false, None)] {
        let cost = measured(1_200.0, say_per_day);
        let WriteCostObservation::Writes { total, days, measured_per_day } = cost.observation else {
            panic!("the table was written to")
        };
        assert_eq!((total, days, measured_per_day), (1_200.0, 10.0, say_per_day));
        assert_eq!(cost.daily, expected);
    }
}

#[test]
fn no_writes_are_none_a_day_only_when_the_counters_did_not_start_over() {
    let quiet = measured(0.0, true);
    assert!(matches!(quiet.observation, WriteCostObservation::NoWrites));
    assert_eq!(quiet.daily, Some(0.0));
    let unsure = measured(0.0, false);
    assert!(matches!(unsure.observation, WriteCostObservation::PossiblyReset));
    assert_eq!(unsure.daily, None);
}
