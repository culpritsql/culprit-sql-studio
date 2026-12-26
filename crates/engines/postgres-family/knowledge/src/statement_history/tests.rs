use super::*;

const NOON: &str = "2026-10-11T12:00:00Z";
const LATER: &str = "2026-10-11T12:05:00Z";
const RESET: &str = "2026-10-01T00:00:00Z";

fn key(name: &str) -> RuntimeMetricKey {
    RuntimeMetricKey::Native(format!("fixture.{name}"))
}

fn work() -> Work {
    Work {
        time: vec![("time", RuntimeMetricKey::Duration)],
        others: [
            vec![("calls", RuntimeMetricKey::Executions)],
            vec![("read", key("read"))],
            vec![("log", RuntimeMetricKey::LogBytes)],
            vec![],
        ],
    }
}

fn count(key: RuntimeMetricKey, value: u64) -> StatementCounter {
    StatementCounter { key, unit: RuntimeMetricUnit::Count, total: MeasurementValue::count(value) }
}

/// A statement with its calls, and with ten milliseconds for each. The server recorded no start of its counters.
fn ran(id: u32, calls: u64) -> StatementCounterSample {
    let duration = StatementCounter {
        key: RuntimeMetricKey::Duration,
        unit: RuntimeMetricUnit::Milliseconds,
        total: MeasurementValue::Real(calls as f64 * 10.0),
    };
    StatementCounterSample {
        member: None,
        identity: NativeQueryIdentity {
            query_id: id.to_string(),
            qualifiers: [("userid".into(), "10".into()), ("toplevel".into(), "true".into())].into(),
        },
        scope: MeasurementScope::Database,
        observed_at: UtcInstant::parse(NOON).unwrap(),
        reset: ResetMarker::Unknown,
        totals: vec![count(RuntimeMetricKey::Executions, calls), duration, count(key("read"), 0)],
        distributions: vec![],
    }
}

fn since(mut sample: StatementCounterSample, start: &str) -> StatementCounterSample {
    sample.reset = ResetMarker::At(start.into());
    sample.identity.qualifiers.insert("stats_since".into(), start.into());
    sample
}

fn at(time: &str, mut rows: Vec<StatementCounterSample>) -> Vec<StatementCounterSample> {
    rows.iter_mut().for_each(|row| row.observed_at = UtcInstant::parse(time).unwrap());
    rows
}

fn epoch(removals: u64) -> CounterEpoch {
    CounterEpoch { reset: ResetMarker::At(RESET.into()), removals: Some(Counter::new(removals)) }
}

struct Done {
    listed: Vec<(String, u64, Option<EarlierTotals>)>,
    all: Option<StatementPopulation>,
    memory: Option<Arc<StatementMemory>>,
}

impl Done {
    fn ids(&self) -> Vec<&str> {
        self.listed.iter().map(|(id, _, _)| id.as_str()).collect()
    }

    fn since(&self) -> &StatementsSince {
        self.all.as_ref().unwrap().since.as_ref().expect("the read names the one before")
    }
}

/// Reads these rows in parts of this many.
fn read_in_parts(
    before: Option<&Arc<StatementMemory>>,
    epoch: &CounterEpoch,
    surveyed: Option<SurveyedStatements>,
    rows: &[StatementCounterSample],
    part: usize,
) -> Done {
    let mut read = StatementRead::new(work(), MeasurementScope::Database, before.cloned(), surveyed);
    let mut records = vec![];
    for rows in rows.chunks(part) {
        records.extend(read.records(epoch.clone(), rows.to_vec(), false).unwrap());
    }
    records.extend(read.records(epoch.clone(), vec![], true).unwrap());
    let (mut listed, mut all) = (vec![], None);
    for record in records {
        match record {
            StatementRecord::Listed(block) => {
                assert!(serde_json::to_value(&block).is_ok(), "a record that can be saved");
                let earlier = block.earlier.map(|earlier| earlier.into_iter().map(Some).collect::<Vec<_>>());
                let earlier = earlier.unwrap_or_else(|| vec![None; block.samples.len()]);
                for (sample, earlier) in block.samples.into_iter().zip(earlier) {
                    let MeasurementValue::Integer(calls) = sample.totals[0].total else { panic!() };
                    listed.push((sample.identity.query_id, calls.get(), earlier));
                }
            }
            StatementRecord::All(population) => assert!(all.replace(*population).is_none(), "one for each read"),
        }
    }
    Done { listed, all, memory: read.remembered().map(Arc::new) }
}

fn read(before: Option<&Arc<StatementMemory>>, epoch: &CounterEpoch, rows: &[StatementCounterSample]) -> Done {
    read_in_parts(before, epoch, None, rows, 500)
}

fn counted(sample: &StatementCounterSample) -> Option<EarlierTotals> {
    Some(EarlierTotals::Counted { reset: sample.reset.clone(), totals: sample.totals.clone() })
}

#[test]
fn the_first_read_lists_every_statement_and_compares_none() {
    let first = read(None, &epoch(4), &[ran(1, 5), ran(2, 7)]);
    assert_eq!(first.listed, [("1".into(), 5, None), ("2".into(), 7, None)]);
    let all = first.all.unwrap();
    assert_eq!((all.statements, &all.totals[0]), (2, &count(RuntimeMetricKey::Executions, 12)));
    assert_eq!(all.totals[1].total, MeasurementValue::Real(120.0));
    assert_eq!((all.reset, all.removals), (epoch(4).reset, Some(Counter::new(4))));
    assert_eq!(all.since, None);
}

#[test]
fn a_server_without_a_statement_gives_no_record_and_nothing_to_remember() {
    let empty = read(None, &epoch(4), &[]);
    assert!(empty.listed.is_empty() && empty.all.is_none() && empty.memory.is_none());
}

#[test]
fn the_next_read_lists_what_has_run_since_with_the_totals_of_both() {
    let first = read(None, &epoch(4), &[ran(1, 5), ran(2, 7), ran(3, 9)]);
    let next = read(first.memory.as_ref(), &epoch(4), &at(LATER, vec![ran(1, 5), ran(2, 8), ran(3, 9), ran(4, 1)]));
    assert_eq!(next.listed, [("2".into(), 8, counted(&ran(2, 7))), ("4".into(), 1, Some(EarlierTotals::Absent))]);
    assert_eq!(next.all.as_ref().unwrap().observed_at.as_str(), LATER);
    let since = next.since();
    assert_eq!((since.observed_at.as_str(), since.removals, since.unchanged), (NOON, Some(Counter::new(4)), 2));
    assert_eq!(since.totals, first.all.unwrap().totals);
    assert_eq!((since.unlisted.statements, since.unlisted.extent), (0, WorkExtent::Exact));
}

#[test]
fn nothing_is_compared_across_a_reset_a_step_back_of_the_clock_or_without_a_known_reset() {
    let first = read(None, &epoch(4), &[ran(1, 5)]);
    let compared = |epoch: &CounterEpoch, time| {
        let next = read(first.memory.as_ref(), epoch, &at(time, vec![ran(1, 5)]));
        assert_eq!(next.listed.len(), usize::from(next.all.as_ref().unwrap().since.is_none()), "it lists all again");
        next.all.unwrap().since.is_some()
    };
    assert!(compared(&epoch(4), LATER));
    assert!(compared(&epoch(5), LATER), "one removal doesn't end the interval of the others");
    let reset = CounterEpoch { reset: ResetMarker::At(LATER.into()), ..epoch(4) };
    assert!(!compared(&reset, LATER));
    assert!(!compared(&epoch(4), NOON));
    assert!(!compared(&epoch(4), "2026-10-11T11:59:59Z"));

    let silent = read(None, &CounterEpoch::UNKNOWN, &[ran(1, 5)]);
    let next = read(silent.memory.as_ref(), &CounterEpoch::UNKNOWN, &at(LATER, vec![ran(1, 6)]));
    assert_eq!(next.ids(), ["1"]);
    assert!(next.all.unwrap().since.is_none());
}

#[test]
fn every_statement_is_listed_again_after_two_hours_with_its_own_interval() {
    let first = read(None, &epoch(4), &[ran(1, 5), ran(2, 7)]);
    let next = read(first.memory.as_ref(), &epoch(4), &at("2026-10-11T13:59:59Z", vec![ran(1, 5), ran(2, 8)]));
    assert_eq!(next.ids(), ["2"], "two hours since the last full read, not since the last one");
    let full = read(next.memory.as_ref(), &epoch(4), &at("2026-10-11T14:00:00Z", vec![ran(1, 5), ran(2, 8)]));
    assert_eq!(full.listed, [("1".into(), 5, counted(&ran(1, 5))), ("2".into(), 8, counted(&ran(2, 8)))]);
    assert_eq!((full.since().unchanged, full.since().unlisted.statements), (0, 0));
    let after = read(full.memory.as_ref(), &epoch(4), &at("2026-10-11T14:05:00Z", vec![ran(1, 6), ran(2, 8)]));
    assert_eq!(after.ids(), ["1"]);
}

#[test]
fn the_statements_that_did_most_are_listed_and_the_others_are_one_sum() {
    let quiet: Vec<_> = (0..1_000).map(|id| ran(id, 1)).collect();
    let first = read(None, &epoch(4), &quiet);
    // Statement 0 did least. Only statement 1 read something, and only statement 2 did nothing.
    let mut busy: Vec<_> = (0..1_000).map(|id| ran(id, 2 + u64::from(id))).collect();
    busy[1].totals[2] = count(key("read"), 50);
    busy[2] = ran(2, 1);
    let busy = at(LATER, busy);
    let next = read(first.memory.as_ref(), &epoch(4), &busy);
    let mut ids: Vec<u32> = next.ids().iter().map(|id| id.parse().unwrap()).collect();
    ids.sort_unstable();
    let expected: Vec<_> = std::iter::once(1).chain(1_000 - PLACES_BY_TIME as u32..1_000).collect();
    assert_eq!(ids, expected, "the longest ones have the most calls too, and one reads");
    let since = next.since();
    let unlisted = 1_000 - 1 - expected.len() as u32;
    assert_eq!((since.unchanged, since.unlisted.statements, since.unlisted.without_earlier), (1, unlisted, 0));
    let calls: u64 = (0..1_000 - PLACES_BY_TIME as u64).filter(|id| ![1, 2].contains(id)).map(|id| id + 1).sum();
    assert_eq!(since.unlisted.totals[0], count(RuntimeMetricKey::Executions, calls));
    assert_eq!(since.unlisted.extent, WorkExtent::AtLeast, "the server records no start of an entry");
    for part in [1, 7, 999] {
        let parts = read_in_parts(first.memory.as_ref(), &epoch(4), None, &busy, part);
        let mut listed = parts.listed.clone();
        listed.sort_by_key(|(id, _, _)| id.parse::<u32>().unwrap());
        let mut whole = next.listed.clone();
        whole.sort_by_key(|(id, _, _)| id.parse::<u32>().unwrap());
        assert_eq!(listed, whole, "in parts of {part}");
        assert_eq!(parts.since().unlisted.statements, since.unlisted.statements);
        assert_eq!(parts.since().unlisted.totals[0], since.unlisted.totals[0]);
    }
}

#[test]
fn a_read_lists_600_statements_and_each_kind_of_work_besides_time_has_20_places_of_them() {
    let first = read(None, &epoch(4), &(0..1_000).map(|id| ran(id, 1)).collect::<Vec<_>>());
    // The first thirty statements took the least time, but they alone read something.
    let rows = (0..1_000).map(|id| {
        let mut row = ran(id, 2 + u64::from(id));
        row.totals[2] = count(key("read"), if id < 30 { 100 - u64::from(id) } else { 0 });
        row
    });
    let next = read(first.memory.as_ref(), &epoch(4), &at(LATER, rows.collect()));
    let mut ids: Vec<u32> = next.ids().iter().map(|id| id.parse().unwrap()).collect();
    ids.sort_unstable();
    // The places of the calls go to statements that are long too. Nothing here wrote to the log.
    assert_eq!(ids, (0..20).chain(480..1_000).collect::<Vec<_>>());
}

#[test]
fn the_sum_of_the_others_says_whether_it_can_be_too_small() {
    let start = "2026-10-02T00:00:00Z";
    // These fill all places, so the statement of each case is one of the others.
    let long = |calls| (1..=PLACES_BY_TIME as u32).map(move |id| since(ran(id, calls), start));
    let known: Vec<_> = long(1).chain([since(ran(9_000, 3), start)]).collect();
    let first = read(None, &epoch(4), &known);
    let others = |removals, other: StatementCounterSample| {
        let rows: Vec<_> = long(1_000).chain([other]).collect();
        let next = read(first.memory.as_ref(), &epoch(removals), &at(LATER, rows));
        let UnlistedStatements { statements, without_earlier, totals, extent } = next.since().unlisted.clone();
        assert_eq!((statements, next.listed.len()), (1, PLACES_BY_TIME));
        (without_earlier, totals.first().cloned(), extent)
    };
    let calls = |value| Some(count(RuntimeMetricKey::Executions, value));
    let called = |id, calls| {
        let mut nested = since(ran(id, calls), start);
        nested.identity.qualifiers.insert("toplevel".into(), "false".into());
        nested
    };
    let first_with_called = read(None, &epoch(4), &long(1).chain([called(9_000, 3)]).collect::<Vec<_>>());
    let rows: Vec<_> = long(1_000).chain([called(9_000, 5)]).collect();
    let next = read(first_with_called.memory.as_ref(), &epoch(4), &at(LATER, rows));
    assert_eq!(next.since().unlisted, UnlistedStatements::none(), "its caller has the same work");
    let nested = &next.since().nested;
    assert_eq!((nested.statements, nested.totals.first().cloned(), nested.extent), (1, calls(2), WorkExtent::Exact));

    assert_eq!(others(4, since(ran(9_000, 5), start)), (0, calls(2), WorkExtent::Exact));
    assert_eq!(others(5, since(ran(9_000, 5), start)), (0, calls(2), WorkExtent::Exact), "it wasn't removed itself");
    let restarted = "2026-10-11T12:01:00Z";
    assert_eq!(others(5, since(ran(9_000, 5), restarted)), (1, calls(5), WorkExtent::AtLeast));
    assert_eq!(
        others(4, since(ran(9_001, 5), restarted)),
        (1, calls(5), WorkExtent::Exact),
        "new since the read before"
    );
    assert_eq!(others(5, since(ran(9_001, 5), restarted)), (1, calls(5), WorkExtent::AtLeast));
    assert_eq!(others(4, since(ran(9_001, 5), start)), (1, None, WorkExtent::AtLeast), "the read before missed it");
}

#[test]
fn on_a_crowded_server_only_a_recorded_start_makes_a_statement_new() {
    let all = |statements| SurveyedStatements { statements, totals: vec![count(RuntimeMetricKey::Executions, 1_000)] };
    let first = read_in_parts(None, &epoch(4), Some(all(7_000)), &[ran(1, 5)], 500);
    let population = first.all.as_ref().unwrap();
    assert_eq!((population.statements, &population.totals), (7_000, &all(7_000).totals), "the server's own sums");
    let rows = [ran(1, 6), ran(2, 5), since(ran(3, 5), "2026-10-11T12:01:00Z"), since(ran(4, 5), RESET)];
    let next = read_in_parts(first.memory.as_ref(), &epoch(4), Some(all(7_002)), &at(LATER, rows.to_vec()), 500);
    let earlier = |id: &str| next.listed.iter().find(|(listed, _, _)| listed == id).unwrap().2.clone().unwrap();
    assert_eq!(Some(earlier("1")), counted(&ran(1, 5)));
    assert_eq!(earlier("2"), EarlierTotals::NotListed);
    assert_eq!(earlier("3"), EarlierTotals::Absent);
    assert_eq!(earlier("4"), EarlierTotals::NotListed);
}

#[test]
fn totals_with_other_counters_are_not_compared() {
    let first = read(None, &epoch(4), &[ran(1, 5)]);
    let mut more = ran(1, 6);
    more.totals.push(count(key("written"), 3));
    let next = read(first.memory.as_ref(), &epoch(4), &at(LATER, vec![more]));
    assert_eq!(next.listed, [("1".into(), 6, Some(EarlierTotals::NotListed))]);
}

#[test]
fn a_statement_twice_in_a_read_or_without_its_ids_ends_it() {
    let refused = |rows: Vec<StatementCounterSample>| {
        StatementRead::new(work(), MeasurementScope::Database, None, None).records(epoch(4), rows, true).is_err()
    };
    assert!(!refused(vec![ran(1, 5), ran(2, 5)]));
    assert!(refused(vec![ran(1, 5), ran(1, 5)]));
    let mut nested = ran(1, 5);
    nested.identity.qualifiers.insert("toplevel".into(), "false".into());
    assert!(!refused(vec![ran(1, 5), nested]), "the same statement within a function is another entry");
    let mut nameless = ran(1, 5);
    nameless.identity.qualifiers.remove("userid");
    assert!(refused(vec![nameless]));
}

#[test]
fn a_restarted_entry_and_one_without_a_start_are_told_apart() {
    let earlier = counted(&since(ran(1, 5), RESET)).unwrap();
    let reading = |earlier: &EarlierTotals, sample: &StatementCounterSample, removed| {
        earlier_reading(earlier, sample, removed).growth(&sample.totals).map(|growth| (growth.continues, growth.extent))
    };
    assert_eq!(reading(&earlier, &since(ran(1, 8), RESET), true), Some((true, WorkExtent::Exact)));
    assert_eq!(reading(&earlier, &since(ran(1, 8), LATER), false), Some((false, WorkExtent::AtLeast)));
    assert_eq!(reading(&earlier, &ran(1, 8), false), Some((true, WorkExtent::AtLeast)));
    let new = &EarlierTotals::Absent;
    assert_eq!(reading(new, &since(ran(1, 8), LATER), false), Some((false, WorkExtent::Exact)));
    assert_eq!(reading(new, &since(ran(1, 8), LATER), true), Some((false, WorkExtent::AtLeast)));
    assert_eq!(reading(new, &ran(1, 8), false), Some((false, WorkExtent::AtLeast)));
    assert_eq!(reading(&EarlierTotals::NotListed, &ran(1, 8), false), None);
}

#[test]
fn only_the_same_number_of_removals_proves_that_no_statement_was_removed() {
    let removed =
        |before: Option<u64>, now: Option<u64>| removed_since(before.map(Counter::new), now.map(Counter::new));
    assert!(!removed(Some(4), Some(4)));
    assert!(removed(Some(4), Some(5)));
    assert!(removed(None, Some(4)) && removed(Some(4), None) && removed(None, None));
}

#[test]
fn a_full_table_of_statements_takes_less_than_4_mb_and_more_than_8_are_not_kept() {
    let remembered = |statements| {
        let rows = (0..statements).map(|id| {
            let mut row = since(ran(id, 5), "2026-10-01T00:00:00.123456Z");
            row.totals.extend((0..37).map(|at| count(key(&at.to_string()), 1)));
            row
        });
        let mut read = StatementRead::new(work(), MeasurementScope::Database, None, None);
        read.records(epoch(4), rows.collect(), true).unwrap();
        read.remembered().map(|memory| memory.bytes())
    };
    let bytes = remembered(5_000).expect("a full table fits into the limit");
    assert!((3 << 20..4 << 20).contains(&bytes), "{bytes}");
    assert_eq!(remembered(15_000), None);
}
