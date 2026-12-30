use super::*;
use culprit_model::{
    TelemetryInterval,
    workload::family::{FamilyMember, OmittedMembers, RecordedPeriod, RecordedWork, StatementId},
};

/// How often three queries of one statement ran in seven hours.
const CALLS: [[f64; 3]; 7] = [
    [9_391.0, 9_389.0, 2.0],
    [7_544.0, 7_544.0, 0.0],
    [6_512.0, 6_511.0, 1.0],
    [4_392.0, 4_392.0, 0.0],
    [3_187.0, 3_187.0, 0.0],
    [4_732.0, 4_732.0, 0.0],
    [6_334.0, 6_334.0, 0.0],
];

fn query(at: usize) -> NativeQueryIdentity {
    NativeQueryIdentity { query_id: format!("{}", 41 + at), qualifiers: BTreeMap::new() }
}

fn period(calls: f64) -> RecordedPeriod {
    RecordedPeriod {
        intervals: 1,
        interval: TelemetryInterval {
            native_id: "71".into(),
            from: "2030-05-06T04:00:00Z".into(),
            until: "2030-05-06T05:00:00Z".into(),
        },
        work: RecordedWork { calls, ..RecordedWork::nothing() },
    }
}

fn statement(calls: &[f64]) -> StatementFamily {
    let text = "0".repeat(64);
    let members = calls.iter().enumerate().filter(|(_, calls)| **calls > 0.0);
    StatementFamily {
        id: StatementId::HashAndText { hash: "0A".into(), schema: None, text_digest: text.clone() },
        basis: FamilyBasis::VerifiedDefinition,
        text_digest: Some(text),
        differs_in: Default::default(),
        also_in_callers: false,
        members: members
            .map(|(at, &calls)| FamilyMember {
                query: query(at),
                object: None,
                object_lookup: None,
                plans: vec![],
                periods: vec![period(calls)],
            })
            .collect(),
        omitted: None,
    }
}

/// The hours from the newest to the oldest one, as they are saved.
fn found(hours: &[&[f64]]) -> Option<(String, u16, f64)> {
    let saved: Vec<_> =
        hours.iter().map(|calls| (calls.iter().sum::<f64>(), matching(&statement(calls)).unwrap())).collect();
    let counted = saved
        .iter()
        .map(|(calls, matching)| CountedHour { calls: *calls, matching: (!matching.is_empty()).then_some(matching) });
    let found = pattern(&statement(hours[0]), counted).unwrap()?;
    Some((found.query.query_id, found.hours, found.calls_per_hour))
}

#[test]
fn a_query_that_ran_as_often_as_two_others_together_in_seven_hours_is_found() {
    let hours: Vec<&[f64]> = CALLS.iter().rev().map(|calls| calls.as_slice()).collect();
    assert_eq!(found(&hours), Some(("41".into(), 7, 3_187.0)));
}

#[test]
fn three_hours_are_the_least() {
    let hour: &[f64] = &CALLS[0];
    assert_eq!(found(&[hour, hour, hour]).map(|(_, hours, _)| hours), Some(3));
    assert_eq!(found(&[hour, hour]), None);
}

#[test]
fn an_hour_without_the_pattern_ends_it_and_one_with_few_runs_says_nothing() {
    let (equal, other): (&[f64], &[f64]) = (&[500.0, 500.0], &[500.0, 400.0]);
    assert_eq!(found(&[equal, equal, equal, other, equal]).map(|(_, hours, _)| hours), Some(3));
    assert_eq!(found(&[equal, equal, other, equal, equal]), None);
    assert_eq!(found(&[other, equal, equal, equal]), None);
    let few: &[f64] = &[50.0, 49.0];
    assert_eq!(found(&[equal, few, equal, &[20.0, 3.0], equal]), Some(("41".into(), 3, 500.0)));
    let enough: &[f64] = &[50.0, 50.0];
    assert_eq!(found(&[equal, enough, equal]), Some(("41".into(), 3, 50.0)));
}

#[test]
fn it_is_the_same_query_in_every_hour() {
    let (first, second): (&[f64], &[f64]) = (&[500.0, 300.0, 200.0], &[300.0, 500.0, 200.0]);
    assert_eq!(found(&[first, first, second]), None);
    // When only two of them ran, each matches the other, so that hour fits both.
    assert_eq!(found(&[first, &[400.0, 400.0, 0.0], first]), Some(("41".into(), 3, 400.0)));
}

#[test]
fn a_run_or_one_of_a_thousand_can_be_counted_in_the_next_hour() {
    let names = |calls: &[f64]| {
        let statement = statement(calls);
        let matching = matching(&statement).unwrap();
        let of = |member: &&FamilyMember| matching.contains_key(&member.query.digest().unwrap());
        statement.members.iter().filter(of).map(|member| member.query.query_id.clone()).collect::<Vec<_>>()
    };
    assert_eq!(names(&[100.0, 99.0]), ["41", "42"]);
    assert_eq!(names(&[100.0, 98.0]), Vec::<String>::new());
    assert_eq!(names(&[10_000.0, 9_990.0]), ["41"], "0.1% of the larger number, and more than that of the smaller");
    assert_eq!(names(&[10_000.0, 9_989.0]), Vec::<String>::new());
    assert_eq!(names(&[100.0]), Vec::<String>::new(), "it has no others");
}

#[test]
fn queries_that_are_not_listed_count_and_those_without_a_known_text_do_not() {
    let mut some = statement(&[500.0, 300.0]);
    assert!(matching(&some).unwrap().is_empty());
    some.omitted = Some(OmittedMembers { members: 2, periods: vec![period(200.0)] });
    assert_eq!(matching(&some).unwrap(), [(query(0).digest().unwrap(), 500.0)].into());
    some.basis = FamilyBasis::QueryHashOnly;
    assert!(matching(&some).unwrap().is_empty());
}
