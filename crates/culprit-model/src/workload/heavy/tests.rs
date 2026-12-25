use super::*;
use crate::WaitClass;

fn work(measure: WorkMeasure, own_ms: f64, whole_ms: f64) -> HeavyWork {
    let earlier = EarlierHours {
        compared: HourCompared::Unusual,
        hours: 24,
        read: 20,
        in_incident: 0,
        highest: 61_999.0,
        last: None,
    };
    HeavyWork::new(measure, own_ms, whole_ms, WorkExtent::Exact, earlier)
}

fn statement() -> HeavyStatement {
    HeavyStatement {
        statement: StatementId::HashOnly { hash: "0x01".into(), schema: None },
        text_rules: TextRules { redaction: 1, comparison: 1 },
        hour: UtcInstant::parse("2030-05-06T04:00:00Z").unwrap(),
        queries: vec![NativeQueryIdentity { query_id: "7".into(), qualifiers: Default::default() }],
        work: vec![work(WorkMeasure::Elapsed, 400_000.0, 800_999.0)],
    }
}

#[test]
fn times_are_kept_in_whole_seconds() {
    let work = work(WorkMeasure::Elapsed, 400_999.0, 800_999.0);
    assert_eq!(
        (work.own_seconds, work.whole_seconds, work.highest_before_seconds, work.hours_read),
        (400, 800, 61, 20)
    );
    assert_eq!((work.ratio(), work.is_unusual), (0.5, true));
    let usual =
        EarlierHours { compared: HourCompared::Usual, hours: 24, read: 20, in_incident: 0, highest: 0.0, last: None };
    assert!(!HeavyWork::new(WorkMeasure::Elapsed, 1_000.0, 1_000.0, WorkExtent::Exact, usual.clone()).is_unusual);
    let last = UtcInstant::parse("2030-04-29T04:00:00Z").ok();
    let planned = EarlierHours { compared: HourCompared::Scheduled, last: last.clone(), ..usual };
    for compared in [HourCompared::Scheduled, HourCompared::Daily] {
        let work = HeavyWork::new(
            WorkMeasure::Elapsed,
            1_000.0,
            1_000.0,
            WorkExtent::Exact,
            EarlierHours { compared, ..planned.clone() },
        );
        assert_eq!((work.is_unusual, work.last), (false, last.clone()));
    }
}

#[test]
fn it_needs_a_query_and_at_least_one_kind_of_time() {
    assert!(statement().is_valid());
    let refused = |change: fn(&mut HeavyStatement)| {
        let mut changed = statement();
        change(&mut changed);
        !changed.is_valid()
    };
    assert!(refused(|heavy| heavy.queries.clear()));
    assert!(refused(|heavy| heavy.work.clear()));
    assert!(refused(|heavy| heavy.work.push(heavy.work[0].clone())), "each kind once");
    assert!(refused(|heavy| heavy.work[0].measure = WorkMeasure::Calls), "calls aren't a time");
    assert!(refused(|heavy| heavy.work[0].own_seconds = 0));
    assert!(refused(|heavy| heavy.work[0].own_seconds = heavy.work[0].whole_seconds + 1));
    let mut two = statement();
    two.work.push(work(WorkMeasure::Wait { class: WaitClass::Lock }, 360_000.0, 360_000.0));
    assert!(two.is_valid());
}
