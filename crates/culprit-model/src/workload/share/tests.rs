use super::*;
use crate::{
    TelemetryInterval,
    identity::NativeQueryIdentity,
    workload::{
        RecordedTotals, RecordedWaits, Workload,
        family::{FamilyBasis, FamilyMember, StatementId},
    },
};
use std::collections::BTreeMap;

/// By hour of the day: calls of one update, its lock waits and those of all statements in milliseconds.
const HOURS: [(u32, f64, f64, f64); 7] = [
    (4, 1014.0, 4849.0, 4955.0),
    (5, 975.0, 6693.0, 6823.0),
    (6, 723.0, 3230.0, 3400.0),
    (7, 999.0, 3605.0, 3621.0),
    (8, 1210.0, 7958.0, 8588.0),
    (9, 1713.0, 5865.0, 5896.0),
    (10, 1050.0, 6318.0, 6367.0),
];
const LOCKS: WorkMeasure = WorkMeasure::Wait { class: WaitClass::Lock };

fn period(hour: u32, calls: f64, lock_ms: f64) -> RecordedPeriod {
    let at = |hour: u32| format!("2030-05-06T{hour:02}:00:00Z");
    let waits = RecordedWaits { known_ms: [(WaitClass::Lock, lock_ms)].into(), unassigned_ms: 0.0 };
    RecordedPeriod {
        intervals: 1,
        interval: TelemetryInterval { native_id: hour.to_string(), from: at(hour), until: at(hour + 1) },
        work: RecordedWork {
            calls,
            totals: RecordedTotals { waits: Some(waits), ..RecordedTotals::nothing() },
            ..RecordedWork::nothing()
        },
    }
}

fn hours(hours: &[(u32, f64, f64, f64)]) -> RankedStatements {
    let update = StatementFamily {
        id: StatementId::HashOnly { hash: "F1".into(), schema: None },
        basis: FamilyBasis::QueryHashOnly,
        text_digest: None,
        differs_in: Default::default(),
        also_in_callers: false,
        members: vec![FamilyMember {
            query: NativeQueryIdentity { query_id: "7".into(), qualifiers: BTreeMap::new() },
            object: None,
            object_lookup: None,
            plans: vec![],
            periods: hours.iter().map(|&(hour, calls, own, _)| period(hour, calls, own)).collect(),
        }],
        omitted: None,
    };
    let whole = hours.iter().map(|&(hour, calls, _, all)| period(hour, calls + 1.0, all)).collect();
    RankedStatements {
        whole,
        statements: vec![update],
        omitted: None,
        compared: vec![],
        call_patterns: vec![],
        followed: vec![],
        contended: None,
        growing: None,
    }
}

fn share(ranked: &RankedStatements, measure: WorkMeasure) -> Option<RecordedShare> {
    ranked.share(&ranked.statements[0], measure)
}

#[test]
fn a_share_has_both_amounts_and_says_which_hours_it_covers() {
    let share = share(&hours(&HOURS), LOCKS).unwrap();
    assert_eq!((share.own, share.whole, share.calls), (38_518.0, 39_650.0, Some(7684.0)));
    assert_eq!((share.ratio() * 1000.0).round(), 971.0);
    assert_eq!(share.per_call().map(|ms| (ms * 100.0).round()), Some(501.0));
    assert_eq!((share.from.as_str(), share.until.as_str()), ("2030-05-06T04:00:00Z", "2030-05-06T11:00:00Z"));
    assert_eq!((share.periods, share.expected_periods), (7, 7));
    assert_eq!((share.measure.unit(), WorkMeasure::Calls.unit()), (Unit::Ms, Unit::Count));
    assert_eq!((WorkMeasure::Io.unit(), WorkMeasure::Planning.unit()), (Unit::Ms, Unit::Ms));
    assert_eq!((WorkMeasure::LogBytes.unit(), WorkMeasure::TemporaryBytes.unit()), (Unit::Bytes, Unit::Bytes));
}

#[test]
fn a_kind_of_work_is_known_only_if_every_amount_was_measured() {
    let without = |change: fn(&mut RankedStatements)| {
        let mut ranked = hours(&HOURS[..2]);
        change(&mut ranked);
        ranked.knows(LOCKS)
    };
    assert!(without(|_| ()));
    assert!(!without(|ranked| ranked.whole[1].work.totals.waits = None));
    assert!(!without(|ranked| ranked.statements[0].members[0].periods[0].work.totals.waits = None));
}

#[test]
fn a_missing_hour_is_counted_as_missing() {
    let share = share(&hours(&[HOURS[0], HOURS[1], HOURS[4]]), LOCKS).unwrap();
    assert_eq!((share.periods, share.expected_periods), (3, 5));
}

#[test]
fn there_is_no_share_of_nothing_or_of_something_unknown() {
    let mut one = hours(&HOURS[..1]);
    assert_eq!(share(&one, WorkMeasure::Wait { class: WaitClass::Io }), None);
    assert_eq!(share(&one, WorkMeasure::Elapsed), None);
    one.whole[0].work.totals.waits = None;
    assert_eq!(share(&one, LOCKS), None);
    one.whole.clear();
    assert_eq!(share(&one, WorkMeasure::Calls), None);
}

#[test]
fn a_share_of_a_whole_without_some_numbers_says_how_many_rows_are_missing() {
    let missing = |measure| crate::workload::family::UnreadWork { measure, rows: 2, known: 4_900.0 };
    let mut one = hours(&HOURS[..2]);
    assert_eq!(share(&one, LOCKS).unwrap().whole_unread, None);
    one.whole[0].work.unread = vec![missing(LOCKS)];
    let part = share(&one, LOCKS).unwrap();
    assert_eq!((part.own, part.whole, part.whole_unread), (11_542.0, 4_900.0 + 6_823.0, Some(2)));
    assert_eq!(share(&one, WorkMeasure::Calls).unwrap().whole_unread, None, "only this kind of work");
    assert!(!one.knows(LOCKS), "nobody can say that no other statement did more");
    one.statements[0].members[0].periods[0].work.unread = vec![missing(LOCKS)];
    assert_eq!(share(&one, LOCKS), None, "nobody knows how much its own part is");
}

#[test]
fn a_share_keeps_what_limits_it() {
    let mut one = hours(&HOURS[..1]);
    one.statements[0].also_in_callers = true;
    one.whole[0].work.extent = WorkExtent::AtLeast;
    let share = share(&one, LOCKS).unwrap();
    assert!(share.also_in_callers);
    assert_eq!((share.own_extent, share.whole_extent), (WorkExtent::Exact, WorkExtent::AtLeast));
}

#[test]
fn an_impossible_share_is_refused() {
    let good = share(&hours(&HOURS[..2]), LOCKS).unwrap();
    let valid = |change: fn(&mut RecordedShare)| {
        let mut share = good.clone();
        change(&mut share);
        share.is_valid()
    };
    assert!(valid(|share| share.own = share.whole));
    assert!(!valid(|share| share.own = share.whole + 1.0));
    assert!(valid(|share| share.own = 0.0));
    assert!(!valid(|share| share.own = -1.0));
    assert!(!valid(|share| (share.own, share.whole) = (0.0, 0.0)));
    assert!(!valid(|share| share.whole = f64::INFINITY));
    assert!(!valid(|share| share.periods = 0));
    assert!(valid(|share| share.whole_unread = Some(1)) && !valid(|share| share.whole_unread = Some(0)));
    assert!(!valid(|share| share.periods = share.expected_periods + 1));
    assert!(valid(|share| share.calls = None));
    assert!(!valid(|share| share.calls = Some(-1.0)));
    assert!(!valid(|share| share.until = share.from.clone()));
    assert_eq!(RecordedShare { calls: Some(0.0), ..good }.per_call(), None);
}

#[test]
fn a_ranking_is_complete_and_within_its_limits() {
    let valid = |change: fn(&mut RankedStatements)| {
        let mut ranked = hours(&HOURS);
        change(&mut ranked);
        ranked.is_valid()
    };
    assert!(valid(|_| ()));
    assert!(!valid(|ranked| ranked.whole.clear()));
    assert!(!valid(|ranked| ranked.whole.push(ranked.whole[0].clone())));
    assert!(!valid(|ranked| ranked.whole[0].work.calls = 0.5));
    // Every hour of a statement has a whole.
    assert!(!valid(|ranked| drop(ranked.whole.pop())));
    assert!(!valid(|ranked| ranked.statements[0].members.clear()));
    let repeat = |ranked: &mut RankedStatements, count| ranked.statements = vec![ranked.statements[0].clone(); count];
    let mut full = hours(&HOURS);
    repeat(&mut full, 32);
    assert!(full.is_valid());
    repeat(&mut full, 33);
    assert!(!full.is_valid());
    let runs = |calls| RecordedWork { calls, ..RecordedWork::nothing() };
    let valid = |omitted| RankedStatements { omitted: Some(omitted), ..hours(&HOURS) }.is_valid();
    let rest = |statements, unidentified| {
        let (work, highest) = (runs(2.0), runs(1.0));
        valid(OmittedStatements { statements, work, unidentified, highest, ..OmittedStatements::nothing() })
    };
    assert!(rest(1, runs(0.0)) && rest(1, runs(2.0)));
    // Whose work it is isn't known, but it's a part of what was left out.
    assert!(!rest(0, runs(0.0)) && !rest(1, runs(3.0)) && !rest(1, runs(0.5)));
    let called = |unidentified_nested| {
        valid(OmittedStatements {
            statements: 1,
            nested: runs(2.0),
            unidentified_nested,
            highest: runs(2.0),
            ..OmittedStatements::nothing()
        })
    };
    assert!(called(runs(0.0)) && called(runs(2.0)) && !called(runs(3.0)));
    let highest = |calls| {
        let work = (runs(2.0), runs(1.0), runs(calls));
        valid(OmittedStatements {
            statements: 2,
            work: work.0,
            nested: work.1,
            highest: work.2,
            ..OmittedStatements::nothing()
        })
    };
    assert!(highest(3.0) && !highest(4.0));
    assert!(!highest(0.0), "one of them must have done some of it");
    assert!(!valid(OmittedStatements { statements: 1, work: runs(2.0), ..OmittedStatements::nothing() }));
    // Nobody knows how many rows a single one of them can have read. That says nothing against the sum.
    let mut unsaid =
        OmittedStatements { statements: 1, work: runs(2.0), highest: runs(1.0), ..OmittedStatements::nothing() };
    unsaid.work.totals.rows = Some(7.0);
    unsaid.highest.totals.rows = None;
    assert!(valid(unsaid));
}

/// The statement goes on under the ID of another one. A view that took the wrong one would show the hours of a stranger.
#[test]
fn a_listed_statement_goes_on_as_another_one_only_if_somebody_found_that_out() {
    let id = |hash: &str| StatementId::HashOnly { hash: hash.into(), schema: None };
    let goes_on = |statement: &str, as_one: &str| FollowedStatement {
        statement: id(statement),
        followed: FollowedAs::Statement { id: id(as_one) },
    };
    let with = |followed: &[FollowedStatement]| RankedStatements { followed: followed.to_vec(), ..hours(&HOURS[..1]) };
    let known = with(&[goes_on("F1", "0A")]);
    assert!(known.is_valid());
    assert_eq!(known.followed_as(&id("F1")), FollowedAs::Statement { id: id("0A") });
    assert_eq!(known.followed_as(&id("F2")), FollowedAs::Statement { id: id("F2") });
    assert!(!with(&[goes_on("F1", "F1")]).is_valid(), "that says nothing");
    assert!(!with(&[goes_on("F2", "0A")]).is_valid(), "the ranking doesn't have it");
}

/// The view says which part of the day the statements waited for each other, and which one waited longest.
#[test]
fn the_time_that_statements_waited_for_each_other_fits_into_what_was_measured() {
    let day = || ContendedTime {
        hours: 24,
        read: 20,
        elapsed_ms: 10_000.0,
        waits: vec![ContendedWait {
            class: WaitClass::Lock,
            waited_ms: 4_000.0,
            longest: Some(LongestWaiter {
                statement: StatementId::HashOnly { hash: "F1".into(), schema: None },
                waited_ms: 4_000.0,
            }),
        }],
    };
    let ratio = |elapsed_ms| ContendedTime { elapsed_ms, ..day() }.ratio();
    assert_eq!((ratio(10_000.0), ratio(3_000.0), ratio(0.0)), (Some(0.4), Some(1.0), None));
    let valid = |change: fn(&mut ContendedTime)| {
        let mut day = day();
        change(&mut day);
        RankedStatements { contended: Some(day), ..hours(&HOURS[..1]) }.is_valid()
    };
    assert!(valid(|_| ()) && valid(|day| day.read = 24) && valid(|day| day.elapsed_ms = 0.0));
    assert!(valid(|day| day.waits[0].longest = None), "no listed one waited");
    fn longest(day: &mut ContendedTime, waited_ms: f64) {
        day.waits[0].longest.as_mut().unwrap().waited_ms = waited_ms;
    }
    type Change = fn(&mut ContendedTime);
    let changes: [(Change, &str); 7] = [
        (|day| day.read = 25, "more hours than the day has"),
        (|day| day.elapsed_ms = -1.0, "less than no time"),
        (|day| day.elapsed_ms = f64::INFINITY, "no number that can be shown"),
        (|day| day.waits.push(day.waits[0].clone()), "the same kind of wait twice"),
        (|day| (day.waits[0].waited_ms, day.waits[0].longest) = (-1.0, None), "a wait of less than no time"),
        (|day| longest(day, 4_001.0), "one waited longer than all together"),
        (|day| longest(day, -1.0), "the longest one waited less than no time"),
    ];
    for (change, why) in changes {
        assert!(!valid(change), "{why}");
    }
}

/// The view says that the work grew on each of these days. One day without growth, or without a week before it, breaks that.
#[test]
fn work_grew_only_if_each_day_had_more_than_a_week_before() {
    let grown = || GrowingWork {
        statement: Some(StatementId::HashOnly { hash: "F1".into(), schema: None }),
        days: ["2030-05-06T05:00:00Z", "2030-05-05T05:00:00Z"]
            .map(|until| GrownDay {
                until: UtcInstant::parse(until).unwrap(),
                read: 24,
                elapsed_ms: 9_000.0,
                week_before_ms: 3_000.0,
            })
            .to_vec(),
        calls: Some(CallsCompared { now: 0.0, week_before: 70.0 }),
    };
    assert_eq!((grown().elapsed_ms(), grown().week_before_ms()), (18_000.0, 6_000.0));
    let valid = |change: fn(&mut GrowingWork)| {
        let mut work = grown();
        change(&mut work);
        RankedStatements { growing: Some(vec![work]), ..hours(&HOURS[..1]) }.is_valid()
    };
    assert!(valid(|_| ()) && valid(|work| work.calls = None) && valid(|work| work.days[1].read = 1));
    assert!(valid(|work| work.statement = None), "all statements together");
    fn calls(now: f64, week_before: f64) -> Option<CallsCompared> {
        Some(CallsCompared { now, week_before })
    }
    type Change = fn(&mut GrowingWork);
    let changes: [(Change, &str); 10] = [
        (|work| work.days.clear(), "no day"),
        (|work| work.days[1].read = 0, "nobody read this day"),
        (|work| work.days[1].read = 25, "more hours than a day has"),
        (|work| work.days[1].elapsed_ms = f64::INFINITY, "no number that can be shown"),
        (|work| work.days[1].week_before_ms = 0.0, "it's new and didn't grow"),
        (|work| work.days[1].week_before_ms = 9_000.0, "it was as much before"),
        (|work| work.calls = calls(-1.0, 70.0), "less than no run"),
        (|work| work.calls = calls(70.0, f64::NAN), "an unknown number of runs before"),
        (|work| work.calls = calls(f64::INFINITY, 70.0), "runs without an end"),
        (|work| work.statement = Some(StatementId::HashOnly { hash: "0B".into(), schema: None }), "it isn't listed"),
    ];
    for (change, why) in changes {
        assert!(!valid(change), "{why}");
    }
}

#[test]
fn what_is_left_out_keeps_the_work_that_others_have_too_apart() {
    let runs = |calls| RecordedWork { calls, ..RecordedWork::nothing() };
    let calls = |rest: &OmittedStatements| {
        [&rest.work, &rest.unidentified, &rest.nested, &rest.unidentified_nested, &rest.highest].map(|work| work.calls)
    };
    let mut rest = OmittedStatements::nothing();
    rest.add(&runs(1.0), true);
    rest.add(&runs(2.0), false);
    rest.add_nested(&runs(4.0), true);
    rest.add_nested(&runs(8.0), false);
    assert_eq!((rest.statements, calls(&rest)), (4, [3.0, 2.0, 12.0, 8.0, 8.0]));
    let other = rest.clone();
    rest.add_work_of(&other);
    assert_eq!((rest.statements, calls(&rest)), (4, [6.0, 4.0, 24.0, 16.0, 16.0]), "they can be the same statements");
}

fn earlier(compared: HourCompared) -> EarlierHours {
    EarlierHours { compared, hours: 24, read: 20, in_incident: 0, so_far: None, highest: 70.0, last: None }
}

#[test]
fn a_share_brings_what_was_read_about_the_hours_before() {
    let mut one = hours(&HOURS[..1]);
    assert_eq!(share(&one, LOCKS).unwrap().earlier, None, "nobody compared it");
    let statement = one.statements[0].id.clone();
    let compared = |measure, earlier| ComparedStatement {
        statement: statement.clone(),
        measure,
        earlier,
        over_day: None,
        is_incident: false,
    };
    one.compared = vec![
        compared(WorkMeasure::Calls, earlier(HourCompared::Usual)),
        compared(LOCKS, earlier(HourCompared::Unusual)),
    ];
    assert!(one.is_valid());
    assert_eq!(share(&one, LOCKS).unwrap().earlier, Some(earlier(HourCompared::Unusual)));
    let changed = |change: fn(&mut Vec<ComparedStatement>)| {
        let mut one = one.clone();
        change(&mut one.compared);
        one.is_valid()
    };
    assert!(!changed(|compared| compared[0].measure = compared[1].measure), "two answers to one question");
    assert!(!changed(|compared| compared[0].statement = StatementId::HashOnly { hash: "0B".into(), schema: None }));
    assert!(!changed(|compared| compared[0].earlier.read = 25));
    fn last() -> Option<UtcInstant> {
        UtcInstant::parse("2030-04-29T04:00:00Z").ok()
    }
    assert!(changed(|compared| compared[1].earlier.last = last()));
    assert!(!changed(|compared| compared[0].earlier.last = last()), "nobody looks for it where so much is usual");
    let planned = |last| EarlierHours { last, ..earlier(HourCompared::Scheduled) };
    assert!(planned(last()).is_valid() && !planned(None).is_valid(), "a schedule needs an earlier time");
    let daily = |last| EarlierHours { last, ..earlier(HourCompared::Daily) };
    assert!(daily(last()).is_valid() && !daily(None).is_valid());
    assert!(!changed(|compared| compared[0].earlier.highest = -1.0));
    let day = share(&hours(&HOURS), LOCKS).unwrap();
    one.compared[1].over_day = Some(day.clone());
    assert!(one.is_valid());
    assert_eq!(one.share_over_day(&one.statements[0], LOCKS), Some(&day));
    assert_eq!(one.share_over_day(&one.statements[0], WorkMeasure::Calls), None, "nobody added them up");
    one.compared[1].over_day = Some(RecordedShare { measure: WorkMeasure::Elapsed, ..day });
    assert!(!one.is_valid(), "that is another kind of work");
    one.compared[1].over_day = None;
    // A comparison that lost its earlier time is worth nothing. The share is as large as before.
    one.compared[1].earlier = planned(None);
    assert_eq!(share(&one, LOCKS).map(|share| (share.own, share.earlier)), Some((4849.0, None)));
    one.compared[1].earlier = planned(last());
    assert_eq!(share(&one, LOCKS).unwrap().earlier, Some(planned(last())));
}

#[test]
fn a_call_pattern_is_about_a_listed_query() {
    let mut one = hours(&HOURS[..1]);
    let statement = one.statements[0].clone();
    let pattern = CallPattern {
        statement: statement.id.clone(),
        query: statement.members[0].query.clone(),
        hours: 3,
        calls_per_hour: 100.0,
    };
    assert_eq!(one.call_pattern(&statement), None);
    one.call_patterns = vec![pattern.clone()];
    assert!(one.is_valid());
    assert_eq!(one.call_pattern(&statement), Some(&pattern));
    let changed = |change: fn(&mut CallPattern)| {
        let mut one = one.clone();
        change(&mut one.call_patterns[0]);
        one.is_valid()
    };
    assert!(!changed(|pattern| pattern.hours = 0));
    assert!(!changed(|pattern| pattern.calls_per_hour = 0.0) && !changed(|pattern| pattern.calls_per_hour = f64::NAN));
    assert!(!changed(|pattern| pattern.query.query_id = "another".into()));
    assert!(!changed(|pattern| pattern.statement = StatementId::HashOnly { hash: "0B".into(), schema: None }));
}

#[test]
fn hours_that_were_joined_to_one_period_all_count_and_a_shorter_one_leaves_no_gap() {
    let mut joined = hours(&[HOURS[0], HOURS[2], HOURS[3]]);
    joined.whole[0].interval.until = joined.whole[1].interval.from.clone();
    joined.whole[0].intervals = 2;
    let of_joined = share(&joined, LOCKS).unwrap();
    assert_eq!((of_joined.periods, of_joined.expected_periods), (4, 4));

    let mut shorter = hours(&HOURS[..2]);
    shorter.whole[1].interval.until = "2030-05-06T05:15:00Z".into();
    let of_shorter = share(&shorter, LOCKS).unwrap();
    assert_eq!((of_shorter.periods, of_shorter.expected_periods), (2, 2));
}

#[test]
fn a_statement_needed_some_of_the_storage_and_no_more_than_all_together() {
    let is_valid = |own, listed| StorageUse { work: StorageWork::PagesRead, own, listed }.is_valid();
    assert!(is_valid(1.0, 2.0) && is_valid(2.0, 2.0));
    for (own, listed) in [(0.0, 2.0), (3.0, 2.0), (f64::NAN, 2.0), (1.0, f64::NAN), (1.0, f64::INFINITY)] {
        assert!(!is_valid(own, listed), "{own} of {listed}");
    }
}

/// With only one of the two, a statement with half of the work would seem to have done nothing.
#[test]
fn a_ranking_is_whole_only_together_with_queries_that_say_which_statement_they_are() {
    let is_whole = |ranked: Option<RankedStatements>, statement: Option<StatementId>| {
        let query = serde_json::json!({
            "id": "7", "text": "UPDATE a SET n = ?", "executions": 1.0, "total_time_ms": 1.0, "mean_time_ms": 1.0,
            "plans": [], "waits": [], "statement": statement,
        });
        let workload = serde_json::json!({
            "source": "statement totals", "windowed": false, "window_hours": 1.0, "total_time_ms": 1.0,
            "total_executions": 1.0, "query_count": 1.0, "queries": [query],
        });
        let workload: Workload = serde_json::from_value(workload).unwrap();
        Workload { contributors: ranked, ..workload }.ranking_is_whole()
    };
    let ranked = || Some(hours(&HOURS[..1]));
    let id = || Some(StatementId::HashOnly { hash: "F1".into(), schema: None });
    assert!(is_whole(ranked(), id()) && !is_whole(ranked(), None));
    assert!(is_whole(None, None) && !is_whole(None, id()));
    let nothing_ran = RankedStatements { statements: vec![], ..hours(&HOURS[..1]) };
    assert!(is_whole(Some(nothing_ran), None), "no statement can be missing");
}
