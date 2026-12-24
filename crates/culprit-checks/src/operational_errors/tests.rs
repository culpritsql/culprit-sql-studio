use super::*;
use culprit_model::measurement::CounterReading;

const NOW: &str = "2026-10-11T12:00:00Z";

/// A counter at `count`, and what it read before.
fn counter(count: f64, before: Option<(&str, f64)>) -> OperationalCounter {
    OperationalCounter {
        kind: Kind::ArchiveFailures,
        subject: "orders".into(),
        scope: FileScope::Database,
        count,
        since: None,
        last_event_at: None,
        before: before.map(|(at, count)| CounterReading { at: at.into(), count, reference: None }),
    }
}

/// What a scan of the last hour compares: nothing to report, or the new events when it knows them.
fn new_events(count: f64, before: Option<(&str, f64)>) -> Option<Option<f64>> {
    let cases = select_counters([counter(count, before)].iter(), NOW, 60);
    cases.first().map(|case| case.recent.as_ref().map(|(_, new)| *new))
}

#[test]
fn only_a_counter_that_counted_something_is_told() {
    assert_eq!(new_events(1.0, None), Some(None));
    for nothing in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        assert_eq!(new_events(nothing, None), None, "{nothing}");
    }
}

/// An earlier reading counts from an hour and a quarter before the scan. One that shows no new event must be
/// nearly as old as the period.
#[test]
fn an_earlier_reading_must_fit_the_period() {
    assert_eq!(new_events(9.0, Some(("2026-10-11T11:00:00Z", 4.0))), Some(Some(5.0)));
    assert_eq!(new_events(9.0, Some(("2026-10-11T10:45:00Z", 4.0))), Some(Some(5.0)));
    assert_eq!(new_events(9.0, Some(("2026-10-11T10:44:59Z", 4.0))), Some(None), "too long ago");
    assert_eq!(new_events(9.0, Some((NOW, 4.0))), Some(None), "not earlier");
    assert_eq!(new_events(9.0, Some(("2026-10-11T11:59:59Z", 4.0))), Some(Some(5.0)));
    assert_eq!(new_events(9.0, Some(("2026-10-11T11:00:00Z", 10.0))), Some(None), "it restarted since");

    assert_eq!(new_events(9.0, Some(("2026-10-11T11:12:00Z", 9.0))), None, "quiet for most of the hour");
    assert_eq!(new_events(9.0, Some(("2026-10-11T11:12:01Z", 9.0))), Some(None), "too short to call it quiet");
}

/// Corrupt pages stay a problem of today. Every other old count is history, and says so.
#[test]
fn an_old_count_is_history_unless_pages_are_corrupt() {
    let told = |kind, scope, before| {
        let counter = OperationalCounter { kind, scope, ..counter(9.0, before) };
        let words = words(&select_counters([counter].iter(), NOW, 60).remove(0));
        let said = [
            t!("check.operational_errors.summary.shared"),
            t!("check.operational_errors.summary.corruption"),
            t!("check.operational_errors.summary.history"),
            t!("check.operational_errors.summary.new"),
        ];
        said.iter().map(|text| words.summary.contains(text)).collect::<Vec<_>>()
    };
    let (own, server) = (FileScope::Database, FileScope::Server);
    let before = Some(("2026-10-11T11:00:00Z", 4.0));
    assert_eq!(told(Kind::ArchiveFailures, own, None), [false, false, true, false]);
    assert_eq!(told(Kind::ArchiveFailures, own, before), [false, false, false, true]);
    assert_eq!(told(Kind::ArchiveFailures, server, before), [true, false, false, false]);
    assert_eq!(told(Kind::ChecksumFailures, own, before), [false, true, false, false]);
    assert_eq!(told(Kind::ChecksumFailures, server, None), [true, false, false, false]);
}
