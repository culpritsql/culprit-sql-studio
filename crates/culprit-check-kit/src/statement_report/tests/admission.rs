//! Only a bounded, single-owner read can supply a comparison interval.
use super::*;
use crate::{
    statement_changes::{StatementInterval, entry_key},
    statement_report::window::attach_baseline,
    test_support::ScanFixture,
};
use culprit_model::workload::StatementWorkBaseline;
use culprit_protocol::CollectionTarget;

fn admitted(
    source: &str,
    context: &NativeReadContext,
    all: &StatementPopulation,
    samples: &[StatementCounterSample],
) -> bool {
    let rows = rows(samples);
    let capture = StatementCapture { source, context, rows: &rows, all: Some(all) };
    CounterPoint::<Attributed>::guarded(capture).is_some()
}

#[test]
fn the_source_must_belong_to_a_qualified_database_of_this_engine_and_role() {
    let until = at("11:00:00");
    let samples = [sample(0, &until, &work(2, 0))];
    let all = population(at("10:00:00"), &until, 1);
    let valid = context(Tally::ENGINE, &until);
    let accepts = |context: &NativeReadContext| admitted(Tally::SOURCE, context, &all, &samples);
    assert!(accepts(&valid));
    assert!(!admitted("other-source", &valid, &all, &samples));
    assert!(!accepts(&context(EngineId::from_static("other"), &until)));
    let shared = CollectionTarget::Shared(member(Tally::ENGINE));
    assert!(!accepts(&NativeReadContext { target: shared, ..valid.clone() }));
    assert!(!accepts(&NativeReadContext { partition: SourcePartition::Target, ..valid.clone() }));
    assert!(!accepts(&NativeReadContext { database_writable: Some(true), ..valid }));
}

#[test]
fn statements_and_the_population_need_one_owner_and_observation_window() {
    let until = at("11:00:00");
    let context = context(Tally::ENGINE, &until);
    let all = population(at("10:00:00"), &until, 2);
    let mut samples = [sample(0, &until, &work(2, 0)), sample(1, &until, &work(3, 0))];
    let accepts =
        |all: &StatementPopulation, samples: &[StatementCounterSample]| admitted(Tally::SOURCE, &context, all, samples);
    assert!(accepts(&all, &samples));
    assert!(!accepts(&StatementPopulation { scope: MeasurementScope::Node, ..all.clone() }, &samples));
    assert!(!accepts(&StatementPopulation { observed_at: at("11:00:01"), ..all.clone() }, &samples));
    samples[1].member = Some(member(Tally::ENGINE));
    assert!(!accepts(&all, &samples));
    samples[0].member = samples[1].member.clone();
    assert!(accepts(&all, &samples));
    samples[1].observed_at = at("10:59:59");
    assert!(!accepts(&all, &samples));
}

fn comparable(previous: (&str, &str), current: (&str, &str)) -> bool {
    let empty = |(from, until)| population(at(from), &at(until), 0);
    let prior = empty(previous);
    let now = empty(current);
    let earlier = context(Tally::ENGINE, &prior.observed_at);
    let later = context(Tally::ENGINE, &now.observed_at);
    fn point<'a>(context: &'a NativeReadContext, all: &'a StatementPopulation) -> CounterPoint<'a, Attributed> {
        CounterPoint::guarded(StatementCapture { source: Tally::SOURCE, context, rows: &[], all: Some(all) }).unwrap()
    }
    let intervals = point(&later, &now).intervals(Some(point(&earlier, &prior)));
    assert!(intervals.current.is_some());
    intervals.previous.is_some()
}

#[test]
fn a_cost_comparison_needs_two_contiguous_intervals_of_at_most_an_hour_each() {
    let before = ("10:00:00", "11:00:00");
    let now = ("11:00:00", "12:00:00");
    assert!(comparable(before, now));
    assert!(!comparable(("10:00:00", "10:59:59"), now));
    assert!(!comparable(("09:59:59", "11:00:00"), now));
    assert!(!comparable(before, ("11:00:00", "12:00:01")));
}

fn baseline(extra: &[StatementCounter]) -> Option<Box<StatementWorkBaseline>> {
    let until = at("11:00:00");
    let mut totals = work(2, 0);
    totals.extend_from_slice(extra);
    let samples = [sample(0, &until, &totals)];
    let all = population(at("10:00:00"), &until, 1);
    let before = StatementInterval::of::<Tally>(&rows(&samples), &all).unwrap();
    let key = entry_key(&samples[0].identity);
    let fixture = ScanFixture::healthy().query("report", "SELECT 1", |_| {}).admit();
    let mut query = fixture.base().queries()[0].clone();
    let position = attach_baseline::<Attributed>(&before, &key, &mut query).unwrap();
    let prior = query.costs.and_then(|costs| costs.preceding_work);
    assert_eq!(position, prior.as_ref().map(|_| 0));
    prior
}

#[test]
fn either_temporary_work_or_parallel_workers_is_enough_for_a_cost_baseline() {
    let count = |key, n| StatementCounter { key, unit: RuntimeMetricUnit::Count, total: MeasurementValue::count(n) };
    assert!(baseline(&[]).is_none());
    let tables = baseline(&[count(RuntimeMetricKey::TemporaryTables, 2)]).unwrap();
    assert!(tables.temporary_work.is_some());
    assert!(tables.parallel_workers.is_none());
    let workers = baseline(&[count(named("requested"), 3), count(named("launched"), 1)]).unwrap();
    assert_eq!(workers.parallel_workers.unwrap().counts(), Some((3, 1)));
    assert!(workers.temporary_work.is_none());
}
