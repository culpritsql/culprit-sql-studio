use super::*;
use culprit_model::{DatabaseIdentity, TelemetryInterval};
use culprit_protocol::{CollectionBudget, SourcePartition};

fn at(time: &str) -> DateTime<Utc> {
    parse_time(&format!("2026-12-01T{time}Z")).unwrap()
}

/// A scan that asked for intervals at `until` and got the two that ended last by `end`. The older one is next.
fn scan(until: &str, end: &str, length: TimeDelta) -> Scan {
    let end = at(end);
    let interval = |back: i32| TelemetryInterval {
        native_id: (10 - back).to_string(),
        from: (end - length * (back + 1)).to_rfc3339(),
        until: (end - length * back).to_rfc3339(),
    };
    let engine = culprit_portable_roster::engine_ids::MSSQL;
    Scan {
        request: IntervalDiscoveryRequest {
            from: (at(until) - TimeDelta::hours(4)).to_rfc3339(),
            until: at(until).to_rfc3339(),
            cursor: None,
            limit: DISCOVERY_PAGE_ROWS,
            budget: CollectionBudget::default(),
        },
        aim: Aim::Window,
        began: at(until),
        page: Some(IntervalDiscoveryPage {
            database: DatabaseIdentity::server(engine, "db", "original.invalid", 1433, None),
            partition: SourcePartition::Target,
            source: "query-store".into(),
            observed_at: at(until).to_rfc3339(),
            metadata_from: None,
            records: Some(true),
            intervals: vec![interval(1), interval(0)],
            next_cursor: None,
        }),
        next: 1,
        stage: Stage::Ready,
    }
}

#[test]
fn an_hour_that_closes_is_looked_for_before_the_rest_of_an_older_page() {
    let older = scan("10:05:00", "10:00:00", TimeDelta::hours(1));
    assert!(!older.is_outdated(at("10:59:59")).unwrap());
    assert!(older.is_outdated(at("11:00:00")).unwrap());
}

#[test]
fn a_source_without_a_new_hour_is_asked_for_it_once() {
    let quiet = scan("11:00:30", "10:00:00", TimeDelta::hours(1));
    assert!(!quiet.is_outdated(at("11:59:00")).unwrap());
    assert!(quiet.is_outdated(at("12:00:00")).unwrap());
}

#[test]
fn an_hour_that_waited_long_for_its_turn_is_read_before_a_newer_one_is_looked_for() {
    let mut found = scan("10:40:00", "10:00:00", TimeDelta::hours(1));
    found.next = 0;
    assert!(found.is_outdated(at("11:05:00")).unwrap());
    assert!(!found.is_outdated(at("11:10:00")).unwrap());
    found.next = 1;
    assert!(found.is_outdated(at("11:10:00")).unwrap());
}

#[test]
fn intervals_that_close_faster_than_they_are_read_keep_their_order() {
    let short = scan("10:05:00", "10:05:00", TimeDelta::minutes(5));
    assert!(!short.is_outdated(at("11:30:00")).unwrap());
}

#[test]
fn missed_hours_make_way_for_a_new_one_and_for_short_intervals_every_half_hour() {
    // Asked at 20:10 for what closed until 18:10.
    let missed =
        |length| Scan { aim: Aim::Missed, began: at("20:10:00"), next: 0, ..scan("18:10:00", "18:00:00", length) };
    let hours = missed(TimeDelta::hours(1));
    assert!(!hours.is_outdated(at("20:59:59")).unwrap());
    assert!(hours.is_outdated(at("21:00:00")).unwrap());
    let short = missed(TimeDelta::minutes(5));
    assert!(!short.is_outdated(at("20:39:00")).unwrap());
    assert!(short.is_outdated(at("20:40:00")).unwrap());
}

#[test]
fn a_saved_scan_goes_on_whatever_the_window_is_now() {
    let inventory = crate::collector::fleet::test_support::inventory(ScheduledCollection::QueryHistory {
        lookback_seconds: 7_200,
        reconcile_seconds: 7_200,
    });
    let job = crate::collector::fleet::test_support::job(&inventory);
    // The saved scan looks at four hours, and the window has two.
    let saved = |aim| Scan { aim, page: None, next: 0, ..scan("10:00:00", "09:00:00", TimeDelta::hours(1)) };
    for aim in [Aim::Window, Aim::Missed] {
        saved(aim).validate(&job, None).unwrap();
    }
    // What was missed is never looked for further back than a day.
    let mut longer = saved(Aim::Missed);
    longer.request.from = (at("10:00:00") - TimeDelta::hours(25)).to_rfc3339();
    longer.request.until = at("10:00:00").to_rfc3339();
    assert!(longer.validate(&job, None).is_err());
}
