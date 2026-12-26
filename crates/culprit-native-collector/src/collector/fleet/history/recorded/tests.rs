use super::*;
use culprit_model::{DatabaseIdentity, TelemetryInterval};
use culprit_protocol::SourcePartition;
use std::ops::Range;

fn at(minutes: i64) -> DateTime<Utc> {
    parse_time("2026-12-01T00:00:00Z").unwrap() + TimeDelta::minutes(minutes)
}

/// The whole hours that the source lists at this minute, and whether it records then.
fn look(recorded: &mut Recorded, minute: i64, hours: &[i64], records: Option<bool>) {
    let interval = |hour: &i64| TelemetryInterval {
        native_id: hour.to_string(),
        from: at(hour * 60).to_rfc3339(),
        until: at(hour * 60 + 60).to_rfc3339(),
    };
    let page = IntervalDiscoveryPage {
        database: DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "db",
            "original.invalid",
            1433,
            None,
        ),
        partition: SourcePartition::Target,
        source: "query-store".into(),
        observed_at: at(minute).to_rfc3339(),
        metadata_from: None,
        records,
        intervals: hours.iter().map(interval).collect(),
        next_cursor: None,
    };
    recorded.looks(&page).unwrap();
    recorded.add(&page).unwrap();
}

/// Everything until this minute was read.
fn read_until(minute: i64) -> Reach {
    let mut reach = Reach::default();
    reach.covers(at(minute));
    reach
}

fn hole(hours: Range<i64>, reason: FleetGapReason) -> Option<(TelemetryRange, FleetGapReason)> {
    let (from, until) = (at(hours.start * 60).to_rfc3339(), at(hours.end * 60).to_rfc3339());
    Some((TelemetryRange::TimeWindow { from, until }, reason))
}

#[test]
fn an_hour_that_the_source_didnt_record_is_named_once() {
    let mut recorded = Recorded::default();
    look(&mut recorded, 11 * 60 + 5, &[9, 10], Some(true));
    assert_eq!(recorded.take_hole(&read_until(11 * 60 + 5)), None);
    for minute in (11 * 60 + 10..13 * 60).step_by(10) {
        look(&mut recorded, minute, &[9, 10], Some(false));
        assert_eq!(recorded.take_hole(&read_until(minute)), None, "nobody knows yet how long it lasts");
    }
    look(&mut recorded, 14 * 60 + 5, &[13], Some(true));
    assert_eq!(recorded.take_hole(&read_until(13 * 60 + 55)), hole(11..13, FleetGapReason::NotRecorded));
    look(&mut recorded, 14 * 60 + 15, &[13], Some(true));
    assert_eq!(recorded.take_hole(&read_until(14 * 60 + 15)), None);
    assert!(recorded.stopped.is_empty() && recorded.spans.len() == 1, "nothing grows from hour to hour");
}

#[test]
fn only_a_source_that_said_so_all_the_time_didnt_record() {
    let reason = |looks: &[(i64, Option<bool>)]| {
        let mut recorded = Recorded::default();
        look(&mut recorded, 10 * 60 + 5, &[9], Some(true));
        for (minute, records) in looks {
            look(&mut recorded, 10 * 60 + minute, &[], *records);
        }
        look(&mut recorded, 12 * 60 + 5, &[11], Some(true));
        let (_, reason) = recorded.take_hole(&read_until(11 * 60 + 55)).unwrap();
        reason
    };
    let (no, yes, unknown) = (Some(false), Some(true), None);
    assert_eq!(reason(&[(15, no), (40, no)]), FleetGapReason::NotRecorded);
    for looks in [
        &[][..],
        &[(15, yes), (40, yes)],
        &[(15, unknown), (40, unknown)],
        &[(15, no), (25, yes), (40, no)],
        // Half an hour or more without a look says nothing about that time.
        &[(15, no)],
        &[(50, no)],
        &[(10, no), (45, no)],
    ] {
        assert_eq!(reason(looks), FleetGapReason::NoInterval, "{looks:?}");
    }
}

#[test]
fn an_hour_that_waits_to_be_read_isnt_missing() {
    let mut recorded = Recorded::default();
    let mut reach = read_until(10 * 60 + 5);
    look(&mut recorded, 10 * 60 + 5, &[8, 9], Some(true));
    // The collector is down until 18:05, and then looks at two hours first.
    assert_eq!(reach.extend(at(16 * 60 + 5), at(0)), None);
    look(&mut recorded, 18 * 60 + 5, &[16, 17], Some(true));
    reach.covers(at(18 * 60 + 5));
    assert_eq!(recorded.take_hole(&reach), None);
    // It lists the hours that it missed, and there's none from 12 to 14.
    look(&mut recorded, 18 * 60 + 10, &[10, 11, 14, 15], Some(true));
    assert_eq!(recorded.take_hole(&reach), None, "they aren't all listed yet");
    reach.has_caught_up();
    assert_eq!(recorded.take_hole(&reach), hole(12..14, FleetGapReason::NoInterval));
    assert_eq!(recorded.take_hole(&reach), None);
}

#[test]
fn what_nobody_looks_for_any_more_isnt_named_twice() {
    let mut recorded = Recorded::default();
    look(&mut recorded, 10 * 60 + 5, &[8, 9], Some(true));
    recorded.begins(at(40 * 60));
    look(&mut recorded, 64 * 60 + 5, &[42, 62, 63], Some(true));
    let reach = read_until(64 * 60 + 5);
    assert_eq!(recorded.take_hole(&reach), hole(40..42, FleetGapReason::NoInterval));
    assert_eq!(recorded.take_hole(&reach), hole(43..62, FleetGapReason::NoInterval));
    assert_eq!(recorded.take_hole(&reach), None);
}
