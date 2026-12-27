use super::*;
use crate::WaitClass;

fn work(measure: HeavyMeasure, own: f64, whole: f64) -> HeavyWork {
    let earlier = EarlierHours {
        compared: HourCompared::Unusual,
        hours: 24,
        read: 20,
        in_incident: 0,
        so_far: None,
        highest: 61_999.0,
        last: None,
    };
    HeavyWork::new(measure, own, whole, WorkExtent::Exact, earlier)
}

fn query(id: &str) -> NativeQueryIdentity {
    NativeQueryIdentity { query_id: id.into(), qualifiers: Default::default() }
}

fn statement() -> HeavyStatement {
    HeavyStatement {
        statement: StatementId::HashOnly { hash: "0x01".into(), schema: None },
        text_rules: TextRules { redaction: 1, comparison: 1 },
        hour: UtcInstant::parse("2030-05-06T04:00:00Z").unwrap(),
        so_far: None,
        queries: vec![query("7")],
        work: vec![work(HeavyMeasure::Elapsed, 400_000.0, 800_999.0)],
    }
}

#[test]
fn times_are_kept_in_whole() {
    let work = work(HeavyMeasure::Elapsed, 400_999.0, 800_999.0);
    assert_eq!((work.own, work.whole, work.highest_before, work.hours_read), (400, 800, 61, 20));
    assert_eq!((work.ratio(), work.is_unusual), (0.5, true));
    let usual = EarlierHours {
        compared: HourCompared::Usual,
        hours: 24,
        read: 20,
        in_incident: 0,
        so_far: None,
        highest: 0.0,
        last: None,
    };
    assert!(!HeavyWork::new(HeavyMeasure::Elapsed, 1_000.0, 1_000.0, WorkExtent::Exact, usual.clone()).is_unusual);
    let last = UtcInstant::parse("2030-04-29T04:00:00Z").ok();
    let planned = EarlierHours { compared: HourCompared::Scheduled, last: last.clone(), ..usual };
    for compared in [HourCompared::Scheduled, HourCompared::Daily] {
        let work = HeavyWork::new(
            HeavyMeasure::Elapsed,
            1_000.0,
            1_000.0,
            WorkExtent::Exact,
            EarlierHours { compared, ..planned.clone() },
        );
        assert_eq!((work.is_unusual, work.last), (false, last.clone()));
    }
}

#[test]
fn it_needs_a_query_and_at_least_one_kind_of_work() {
    assert!(statement().is_valid());
    let refused = |change: fn(&mut HeavyStatement)| {
        let mut changed = statement();
        change(&mut changed);
        !changed.is_valid()
    };
    assert!(refused(|heavy| heavy.queries.clear()));
    assert!(refused(|heavy| heavy.work.clear()));
    assert!(refused(|heavy| heavy.work.push(heavy.work[0].clone())), "each kind once");
    assert!(refused(|heavy| heavy.work[0].own = 0));
    assert!(refused(|heavy| heavy.work[0].own = heavy.work[0].whole + 1));
    let mut two = statement();
    two.work.push(work(HeavyMeasure::Wait { class: WaitClass::Lock }, 360_000.0, 360_000.0));
    assert!(two.is_valid());
}

#[test]
fn failed_runs_are_counted_and_stay_alone() {
    let failed = work(HeavyMeasure::FailedRuns, 40.0, 1_000.0);
    assert_eq!((failed.own, failed.whole, failed.highest_before), (40, 1_000, 61_999));
    let slow = statement();
    let failing = HeavyStatement { work: vec![failed.clone()], ..statement() };
    assert_eq!([&slow, &failing].map(HeavyStatement::is_about_failures), [false, true]);
    assert!(failing.is_valid());
    let both = HeavyStatement { work: vec![slow.work[0].clone(), failed], ..statement() };
    assert!(!both.is_valid(), "an incident is about its time or about its failures");
}

#[test]
fn what_an_incident_can_be_about_has_one_place_in_the_ledger() {
    let measures: Vec<_> = HeavyMeasure::all().map(LedgerMeasure::from).collect();
    assert_eq!(measures[..2], [LedgerMeasure::Work(WorkMeasure::Elapsed), LedgerMeasure::Failures]);
    let is_wait = |measure: &LedgerMeasure| matches!(measure, LedgerMeasure::Work(WorkMeasure::Wait { .. }));
    assert!(measures[2..].iter().all(is_wait));
    assert!(!HeavyMeasure::all().any(|one| one == HeavyMeasure::Wait { class: WaitClass::Cpu }));
}

fn part(from: &str, until: &str, seconds: u32) -> ReadPart {
    let at = |time: &str| UtcInstant::parse(&format!("2030-05-06T{time}:00Z")).unwrap();
    ReadPart { from: at(from), until: at(until), seconds }
}

#[test]
fn a_part_of_an_hour_lies_in_it_and_ends_before_it() {
    let is_valid = |part| HeavyStatement { so_far: Some(part), ..statement() }.is_valid();
    assert!(is_valid(part("04:00", "04:20", 1_200)) && is_valid(part("04:10", "04:59", 60)));
    assert!(!is_valid(part("04:00", "05:00", 3_600)), "then the hour is over");
    assert!(!is_valid(part("03:59", "04:20", 60)));
    assert!(!is_valid(part("04:00", "04:20", 1_201)) && !is_valid(part("04:00", "04:20", 0)));
    assert!(!part("04:00", "04:20", 1_200).has_gaps() && part("04:00", "04:20", 900).has_gaps());
}
