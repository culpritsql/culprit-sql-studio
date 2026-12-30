use super::*;
use crate::query_ranking::{recognize_statements, tests::OneQueryPerStatement};
use culprit_model::request_code::NameLookup;
use culprit_model::{
    NativeQueryIdentity, NativeValue, WaitClass,
    workload::{
        RecordedTotals, RecordedWaits,
        family::{RecordedInterval, RecordedQuery, RecordedWork},
        share::{MAX_RANKED_STATEMENTS, WorkMeasure},
    },
};

const FILL: &str = "INSERT INTO @kinds SELECT kind FROM app.kinds_of(@id)";
const MARK: &str = "UPDATE app.stale_days SET marked_at = @now WHERE day = @day";
const LOCKS: WorkMeasure = WorkMeasure::Wait { class: WaitClass::Lock };

struct Query {
    query: NativeQueryIdentity,
    context: BTreeMap<String, NativeValue>,
    text: Option<String>,
    work: RecordedWork,
}

/// Queries with the same text are one statement.
fn query(id: &str, text: &str, calls: f64, elapsed_ms: f64) -> Query {
    Query {
        query: NativeQueryIdentity { query_id: id.into(), qualifiers: BTreeMap::new() },
        context: [("fingerprint".into(), text.into())].into(),
        text: Some(text.into()),
        work: RecordedWork { calls, elapsed_ms: Some(elapsed_ms), ..RecordedWork::nothing() },
    }
}

impl Query {
    fn waited_for_locks(mut self, ms: f64) -> Self {
        let waits = RecordedWaits { known_ms: [(WaitClass::Lock, ms)].into(), unassigned_ms: 0.0 };
        self.work.totals = RecordedTotals { waits: Some(waits), ..self.work.totals };
        self
    }

    fn without_text(self) -> Self {
        Self { text: None, ..self }
    }
}

fn at(minutes: u32) -> String {
    format!("2030-05-{:02}T{:02}:{:02}:00Z", 6 + minutes / 1_440, minutes / 60 % 24, minutes % 60)
}

/// The queries of one interval, with all its statements.
fn interval(from: u32, minutes: u32, queries: &[Query]) -> RankedStatements {
    let mut whole = RecordedWork::nothing();
    queries.iter().for_each(|query| whole.add(&query.work));
    let interval = TelemetryInterval { native_id: format!("i{from}"), from: at(from), until: at(from + minutes) };
    let queries = queries
        .iter()
        .map(|query| RecordedQuery {
            query: &query.query,
            context: &query.context,
            text: query.text.as_deref(),
            plans: vec![],
            work: query.work.clone(),
        })
        .collect();
    let recorded =
        RecordedInterval { whole: RecordedPeriod::one(interval, whole), queries, undescribed: vec![], unlisted: None };
    recognize_statements(&OneQueryPerStatement, recorded).ranked
}

fn hour(hour: u32, queries: &[Query]) -> RankedStatements {
    interval(hour * 60, 60, queries)
}

fn window(intervals: Vec<RankedStatements>) -> RankedStatements {
    let ranked = rank_window(intervals).unwrap().unwrap();
    assert!(ranked.is_valid());
    ranked
}

fn ids(ranked: &RankedStatements) -> Vec<Vec<&str>> {
    ranked
        .statements
        .iter()
        .map(|statement| statement.members.iter().map(|member| member.query.query_id.as_str()).collect())
        .collect()
}

/// By hour of the day: the runs of three queries of one statement, their time and that of all statements.
const FILLS: [(u32, [f64; 3], f64, f64); 7] = [
    (4, [9_391.0, 9_389.0, 2.0], 710_236.0, 1_246_205.0),
    (5, [7_544.0, 7_544.0, 0.0], 493_746.0, 881_254.0),
    (6, [6_512.0, 6_511.0, 1.0], 664_062.0, 1_031_863.0),
    (7, [4_392.0, 4_392.0, 0.0], 369_220.0, 601_023.0),
    (8, [3_187.0, 3_187.0, 0.0], 124_977.0, 334_106.0),
    (9, [4_732.0, 4_732.0, 0.0], 143_952.0, 337_289.0),
    (10, [6_334.0, 6_334.0, 0.0], 230_476.0, 538_327.0),
];

/// By hour of the day: the runs of one update, its lock waits and those of all statements.
const MARKS: [(u32, f64, f64, f64); 7] = [
    (4, 1_014.0, 4_849.0, 4_955.0),
    (5, 975.0, 6_693.0, 6_823.0),
    (6, 723.0, 3_230.0, 3_400.0),
    (7, 999.0, 3_605.0, 3_621.0),
    (8, 1_210.0, 7_958.0, 8_588.0),
    (9, 1_713.0, 5_865.0, 5_896.0),
    (10, 1_050.0, 6_318.0, 6_367.0),
];

#[test]
fn seven_hours_name_the_statement_with_most_of_the_time_and_say_that_one_query_ran_as_often_as_the_others() {
    let hours = FILLS.map(|(at, calls, fill_ms, all_ms)| {
        let mut queries: Vec<_> = ["41", "42", "43"]
            .into_iter()
            .zip(calls)
            .filter(|(_, calls)| *calls > 0.0)
            .map(|(id, calls)| query(id, FILL, calls, 0.0))
            .collect();
        queries[0].work.elapsed_ms = Some(fill_ms);
        queries.push(query("50", "SELECT 1", 1.0, all_ms - fill_ms));
        hour(at, &queries)
    });
    let ranked = window(hours.into());
    assert_eq!(ids(&ranked), [vec!["41", "42", "43"], vec!["50"]]);
    let fill = &ranked.statements[0];
    let share = ranked.share(fill, WorkMeasure::Elapsed).unwrap();
    assert_eq!((share.own, share.whole, share.calls), (2_736_669.0, 4_970_067.0, Some(84_184.0)));
    // The average of the hourly shares would be 51.7%.
    assert_eq!((share.ratio() * 1_000.0).round(), 551.0);
    assert_eq!((share.periods, share.expected_periods), (7, 7));
    assert_eq!((share.from, share.until), (at(4 * 60), at(11 * 60)));
    let calls: Vec<f64> =
        fill.members.iter().map(|member| member.periods.iter().map(|period| period.work.calls).sum()).collect();
    assert_eq!(calls, [42_092.0, 42_089.0, 3.0]);
    assert_eq!(fill.members[2].periods.len(), 2, "it ran in two of the hours");
    let pattern = ranked.call_pattern(fill).unwrap();
    assert_eq!((pattern.query.query_id.as_str(), pattern.hours, pattern.calls_per_hour), ("41", 7, 3_187.0));
}

#[test]
fn seven_hours_name_the_update_that_waited_for_nearly_all_locks() {
    let hours = MARKS.map(|(at, calls, own, all)| {
        let update = query("7", MARK, calls, own).waited_for_locks(own);
        hour(at, &[update, query("8", "SELECT 1", 1.0, 900_000.0).waited_for_locks(all - own)])
    });
    let ranked = window(hours.into());
    let update = &ranked.statements[1];
    assert_eq!(update.members[0].query.query_id, "7");
    let locks = ranked.share(update, LOCKS).unwrap();
    assert_eq!((locks.own, locks.whole, locks.calls), (38_518.0, 39_650.0, Some(7_684.0)));
    assert_eq!((locks.ratio() * 1_000.0).round(), 971.0);
    assert!(ranked.share(update, WorkMeasure::Elapsed).unwrap().ratio() < 0.01);
    assert!(ranked.call_patterns.is_empty());
}

#[test]
fn a_statement_that_is_first_in_no_hour_can_be_first_in_the_window() {
    // Each hour has 40 others that need more time, but none of them is in both.
    let hours = [4, 5].map(|at| {
        let others = (0..40).map(|n| format!("{at}-{n}")).map(|id| query(&id, &id, 1.0, 100.0));
        hour(at, &others.chain([query("steady", FILL, 1.0, 60.0)]).collect::<Vec<_>>())
    });
    let ranked = window(hours.into());
    assert_eq!(ids(&ranked)[0], ["steady"]);
    let rest = ranked.omitted.as_ref().unwrap();
    assert_eq!(rest.statements as usize, 81 - ranked.statements.len());
    let listed: f64 = ranked.statements.iter().map(|statement| statement.work().elapsed_ms.unwrap()).sum();
    assert_eq!(listed + rest.work.elapsed_ms.unwrap(), 2.0 * 4_060.0, "nothing is lost and nothing counts twice");
    assert!(ranked.statements.len() <= MAX_RANKED_STATEMENTS);
}

#[test]
fn a_statement_without_its_text_in_one_hour_is_listed_apart() {
    let known = hour(4, &[query("1", FILL, 5.0, 100.0)]);
    let unknown = hour(5, &[query("1", FILL, 5.0, 90.0).without_text()]);
    let ranked = window(vec![known.clone(), unknown]);
    assert_eq!(ids(&ranked), [["1"], ["1"]]);
    assert_ne!(ranked.statements[0].id, ranked.statements[1].id);
    assert_eq!(ranked.share(&ranked.statements[0], WorkMeasure::Elapsed).unwrap().own, 100.0);
    assert_eq!(window(vec![known]).omitted, None);
}

#[test]
fn queries_without_a_name_can_be_the_same_ones_in_each_hour() {
    let nameless = |id: &str| Query { context: BTreeMap::new(), ..query(id, FILL, 1.0, 10.0) };
    let hours = [vec![nameless("1"), nameless("2")], vec![nameless("3"), query("4", MARK, 1.0, 5.0)]];
    let ranked = window(hours.iter().zip(4..).map(|(queries, at)| hour(at, queries)).collect());
    let rest = ranked.omitted.unwrap();
    assert_eq!((rest.statements, rest.work.elapsed_ms, rest.unidentified.elapsed_ms), (2, Some(30.0), Some(30.0)));
}

#[test]
fn an_hour_in_which_nothing_ran_is_still_an_hour_of_the_window() {
    let quiet = TelemetryInterval { native_id: "quiet".into(), from: at(5 * 60), until: at(6 * 60) };
    let ran = |at| hour(at, &[query("1", FILL, 5.0, 100.0)]);
    let ranked = window(vec![ran(4), RankedStatements::without_work(quiet), ran(6)]);
    let share = ranked.share(&ranked.statements[0], WorkMeasure::Elapsed).unwrap();
    assert_eq!((share.periods, share.expected_periods, share.own), (3, 3, 200.0));
    assert_eq!(ranked.statements[0].members[0].periods.len(), 2);
}

#[test]
fn a_procedure_that_only_ran_in_another_hour_is_still_another_procedure() {
    let inside = |at, id: &str, object: &str| {
        let mut ranked = hour(at, &[query(id, FILL, 1.0, 10.0)]);
        ranked.statements[0].members[0].object = Some(object.into());
        ranked
    };
    let differs = |ranked: RankedStatements| ranked.statements[0].differs_in.contains(&FamilyDifference::Object);
    assert!(differs(window(vec![inside(4, "1", "app.one"), inside(5, "2", "app.other")])));
    assert!(!differs(window(vec![inside(4, "1", "app.one"), inside(5, "2", "app.one")])));
}

/// The login can get the right between two hours, or the object can be gone in the later one.
#[test]
fn a_name_from_one_hour_makes_the_lookup_of_another_hour_needless() {
    let lookup = || NameLookup { command: "NAME OF 1".into(), permission: "SEE NAMES".into() };
    let with = |at, object: Option<&str>, lookup: Option<NameLookup>| {
        let mut ranked = hour(at, &[query("1", FILL, 1.0, 10.0)]);
        let member = &mut ranked.statements[0].members[0];
        (member.object, member.object_lookup) = (object.map(Into::into), lookup);
        ranked
    };
    let both = |one, other| {
        let member = window(vec![one, other]).statements.remove(0).members.remove(0);
        (member.object, member.object_lookup)
    };
    let named = (Some("app.one".to_owned()), None);
    assert_eq!(both(with(4, None, Some(lookup())), with(5, Some("app.one"), None)), named);
    assert_eq!(both(with(4, Some("app.one"), None), with(5, None, Some(lookup()))), named);
    assert_eq!(both(with(4, None, Some(lookup())), with(5, None, None)), (None, Some(lookup())));
}

#[test]
fn neighbouring_hours_of_a_long_window_become_one_period_and_no_hour_is_lost() {
    let hours = (0..50).map(|at| {
        let sometimes = (at % 3 == 0).then(|| query("2", MARK, 1.0, 1.0));
        hour(at, &[query("1", FILL, 1.0, 10.0)].into_iter().chain(sometimes).collect::<Vec<_>>())
    });
    let ranked = window(hours.collect());
    assert_eq!(ranked.whole.len(), 17, "three hours each");
    let last = ranked.whole.last().unwrap();
    assert_eq!((last.intervals, &last.interval.from, &last.interval.until), (2, &at(48 * 60), &at(50 * 60)));
    let share = ranked.share(&ranked.statements[0], WorkMeasure::Elapsed).unwrap();
    assert_eq!((share.own, share.whole, share.periods, share.expected_periods), (500.0, 517.0, 50, 50));
    let periods = &ranked.statements[1].members[0].periods;
    assert_eq!((periods.len(), periods[0].intervals, periods[0].work.calls), (17, 1, 1.0));
}

#[test]
fn a_part_of_an_hour_says_nothing_about_equal_counts() {
    let quarter = |at: u32, calls: [f64; 2]| {
        let [one, other] = calls;
        interval(at * 15, 15, &[query("1", FILL, one, 10.0), query("2", FILL, other, 10.0)])
    };
    let hours = |last: std::ops::Range<u32>| -> Vec<_> {
        (0..12).map(|at| quarter(at, [50.0, 50.0])).chain(last.map(|at| quarter(at, [500.0, 20.0]))).collect()
    };
    let found =
        |intervals| window(intervals).call_patterns.first().map(|pattern| (pattern.hours, pattern.calls_per_hour));
    assert_eq!(found(hours(12..12)), Some((3, 200.0)));
    assert_eq!(found(hours(12..15)), Some((3, 200.0)), "only three quarters of the last hour are known");
    assert_eq!(found(hours(12..16)), None, "the whole last hour is known, and the counts differ");
}

#[test]
fn nothing_is_ranked_without_intervals_or_with_two_of_one_name() {
    let one = hour(4, &[query("1", FILL, 5.0, 100.0)]);
    assert_eq!(rank_window(vec![]).unwrap(), None);
    assert_eq!(rank_window(vec![one.clone(), one]).unwrap(), None);
}
