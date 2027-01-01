use super::*;
use culprit_model::runtime_measurement::RuntimeMetric;
use culprit_protocol::{StatementCounterRow, StatementDistribution};

const NOON: &str = "2026-10-11T12:00:00Z";
const LATER: &str = "2026-10-11T12:05:00Z";
const RESET: &str = "2026-10-01T00:00:00Z";

fn key(name: &str) -> RuntimeMetricKey {
    RuntimeMetricKey::Native(format!("fixture.{name}"))
}

/// A made-up engine. It numbers its statements, and measures the work of one by its time, its calls and its reads.
struct Numbered;

const PLACES_BY_TIME: usize = 60;
const LIMITS: ListLimits = ListLimits {
    places: &[PLACES_BY_TIME, 5, 5],
    every_statement_after: Duration::from_secs(2 * 60 * 60),
    remembered_bytes: 1024 * 1024,
};

impl CountedStatements for Numbered {
    type Entry = (u32, bool);
    type Statement = u32;

    fn entry(identity: &NativeQueryIdentity) -> Result<Self::Entry> {
        let number = identity.query_id.parse().map_err(|_| CollectionStop::InvalidPage.error())?;
        Ok((number, Self::is_nested(identity)))
    }

    /// Two users ran statement 7 and statement 1007, and it is one.
    fn statement((number, _): Self::Entry) -> u32 {
        number % 1_000
    }

    fn is_nested(identity: &NativeQueryIdentity) -> bool {
        identity.qualifiers.contains_key("caller")
    }

    fn work(&self, totals: &[StatementCounter]) -> Vec<f64> {
        let amount = |key: RuntimeMetricKey| {
            totals.iter().find(|total| total.key == key).map_or(0.0, |counter| match &counter.total {
                MeasurementValue::Integer(count) => count.get() as f64,
                MeasurementValue::Real(value) => *value,
            })
        };
        vec![amount(RuntimeMetricKey::Duration), amount(RuntimeMetricKey::Executions), amount(key("read"))]
    }

    fn limits(&self) -> ListLimits {
        LIMITS
    }

    fn leading_places(&self) -> &'static [usize] {
        &[2, 0, 1]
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
        identity: NativeQueryIdentity { query_id: id.to_string(), qualifiers: Default::default() },
        scope: MeasurementScope::Database,
        observed_at: UtcInstant::parse(NOON).unwrap(),
        reset: ResetMarker::Unknown,
        totals: vec![count(RuntimeMetricKey::Executions, calls), duration, count(key("read"), 0)],
        distributions: vec![],
    }
}

fn since(mut sample: StatementCounterSample, start: &str) -> StatementCounterSample {
    sample.reset = ResetMarker::At(start.into());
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
    leading: Vec<String>,
    memory: Option<Arc<StatementMemory<(u32, bool)>>>,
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
    before: Option<&Arc<StatementMemory<(u32, bool)>>>,
    epoch: &CounterEpoch,
    surveyed: Option<SurveyedStatements>,
    rows: &[StatementCounterSample],
    part: usize,
) -> Done {
    let mut read = StatementRead::new(Numbered, MeasurementScope::Database, before.cloned(), surveyed);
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
    let leading = read.leading().map(|identity| identity.query_id.clone()).collect();
    Done { listed, all, leading, memory: read.remembered().map(Arc::new) }
}

fn read(
    before: Option<&Arc<StatementMemory<(u32, bool)>>>,
    epoch: &CounterEpoch,
    rows: &[StatementCounterSample],
) -> Done {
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

/// An engine asks this before it reads, and the read itself has to come to the same answer.
#[test]
fn an_engine_knows_before_a_read_whether_it_lists_every_statement() {
    let first = read(None, &epoch(4), &[ran(1, 5), ran(2, 7)]);
    let memory = first.memory.as_ref().unwrap();
    let is_full = |epoch: &CounterEpoch, time: &str| {
        let next = read(Some(memory), epoch, &at(time, vec![ran(1, 5), ran(2, 8)]));
        let lists_every_statement = next.ids() == ["1", "2"];
        assert_eq!(
            memory.precedes_a_full_list(epoch, &UtcInstant::parse(time).unwrap(), &LIMITS),
            lists_every_statement
        );
        lists_every_statement
    };
    assert!(!is_full(&epoch(4), LATER));
    assert!(!is_full(&epoch(4), "2026-10-11T13:59:59Z"));
    assert!(is_full(&epoch(4), "2026-10-11T14:00:00Z"), "two hours have passed");
    let reset = CounterEpoch { reset: ResetMarker::At(LATER.into()), ..epoch(4) };
    assert!(is_full(&reset, LATER), "the counters started again");
}

#[test]
fn the_statements_that_did_most_are_listed_and_the_others_are_one_sum() {
    let quiet: Vec<_> = (0..200).map(|id| ran(id, 1)).collect();
    let first = read(None, &epoch(4), &quiet);
    // Statement 0 did least. Only statement 1 read something, and only statement 2 did nothing.
    let mut busy: Vec<_> = (0..200).map(|id| ran(id, 2 + u64::from(id))).collect();
    busy[1].totals[2] = count(key("read"), 50);
    busy[2] = ran(2, 1);
    let busy = at(LATER, busy);
    let next = read(first.memory.as_ref(), &epoch(4), &busy);
    let mut ids: Vec<u32> = next.ids().iter().map(|id| id.parse().unwrap()).collect();
    ids.sort_unstable();
    let expected: Vec<_> = std::iter::once(1).chain(140..200).collect();
    assert_eq!(ids, expected, "the longest ones have the most calls too, and one reads");
    let since = next.since();
    let unlisted = 200 - 1 - expected.len() as u32;
    assert_eq!((since.unchanged, since.unlisted.statements, since.unlisted.without_earlier), (1, unlisted, 0));
    let calls: u64 = (0..140).filter(|id| ![1, 2].contains(id)).map(|id| id + 1).sum();
    assert_eq!(since.unlisted.totals[0], count(RuntimeMetricKey::Executions, calls));
    assert_eq!(since.unlisted.extent, WorkExtent::Exact, "the server has removed no entry since");
    let evicted = read(first.memory.as_ref(), &epoch(5), &busy);
    assert_eq!(evicted.since().unlisted.extent, WorkExtent::AtLeast, "it can have been one of these");
    assert_eq!(since.unlisted.highest[..2], ran(139, 140).totals[..2], "the first one without a place");
    for part in [1, 7, 199] {
        let parts = read_in_parts(first.memory.as_ref(), &epoch(4), None, &busy, part);
        let mut listed = parts.listed.clone();
        listed.sort_by_key(|(id, _, _)| id.parse::<u32>().unwrap());
        let mut whole = next.listed.clone();
        whole.sort_by_key(|(id, _, _)| id.parse::<u32>().unwrap());
        assert_eq!(listed, whole, "in parts of {part}");
        assert_eq!(parts.since().unlisted.statements, since.unlisted.statements);
        assert_eq!(parts.since().unlisted.totals[0], since.unlisted.totals[0]);
        assert_eq!(parts.since().unlisted.highest, since.unlisted.highest);
    }
}

#[test]
fn the_statements_that_lead_a_read_did_most_since_the_one_before() {
    let mut reading = ran(4, 1);
    reading.totals[2] = count(key("read"), 50);
    let mut nested = ran(5, 900);
    nested.identity.qualifiers.insert("caller".into(), "7".into());
    let rows = [ran(1, 100), ran(2, 90), ran(3, 80), reading, nested, ran(6, 0)];
    let first = read(None, &epoch(4), &rows);
    assert_eq!(first.leading, ["1", "2", "4"], "two by time and one by its reads, and the work of 5 is in its caller");

    // Statement 1 stands still, 3 ran most and 2 ran less.
    let more = |time| {
        let mut rows = rows.to_vec();
        (rows[1], rows[2]) = (ran(2, 95), ran(3, 100));
        at(time, rows)
    };
    for (time, listed) in [(LATER, 2), ("2026-10-11T14:00:00Z", 6)] {
        for part in [1, 2, 500] {
            let next = read_in_parts(first.memory.as_ref(), &epoch(4), None, &more(time), part);
            assert_eq!((next.listed.len(), next.leading), (listed, vec!["3".into(), "2".into()]), "{time} {part}");
        }
    }
}

#[test]
fn a_statement_has_one_place_and_none_for_work_that_it_did_not_do() {
    let work: [&[f64]; 4] = [&[3.0, 9.0], &[5.0, 0.0], &[0.0, 7.0], &[4.0]];
    assert_eq!(that_did_most(&[2, 2], &work), [1, 3, 0, 2]);
    assert_eq!(that_did_most(&[4, 1], &work), [1, 3, 0], "the first one by the second kind has a place already");
    assert!(that_did_most(&[], &work).is_empty() && that_did_most(&[3], &[]).is_empty());
}

#[test]
fn the_highest_number_of_each_counter_can_be_from_another_statement() {
    let first = read(None, &epoch(4), &(0..100).map(|id| ran(id, 1)).collect::<Vec<_>>());
    // The first sixty take all places, and five others read more than these two.
    let mut rows: Vec<_> = (0..100).map(|id| ran(id, if id < 60 { 1_000 } else { 1 })).collect();
    rows[60..65].iter_mut().for_each(|row| row.totals[2] = count(key("read"), 500));
    rows[70] = ran(70, 31);
    rows[70].totals[2] = count(key("read"), 7);
    rows[80] = ran(80, 3);
    rows[80].totals[2] = count(key("read"), 90);
    let next = read(first.memory.as_ref(), &epoch(4), &at(LATER, rows));
    let unlisted = &next.since().unlisted;
    assert_eq!((unlisted.statements, next.listed.len()), (2, 65));
    assert_eq!(unlisted.totals[0], count(RuntimeMetricKey::Executions, 32));
    assert_eq!(unlisted.highest[0], count(RuntimeMetricKey::Executions, 30));
    assert_eq!(unlisted.highest[1].total, MeasurementValue::Real(300.0));
    assert_eq!((&unlisted.totals[2], &unlisted.highest[2]), (&count(key("read"), 97), &count(key("read"), 90)));
}

/// A server counts a statement apart for each user. Whoever compares statements compares all that they did.
#[test]
fn the_highest_number_is_of_a_statement_and_not_of_one_of_its_entries() {
    let ids: Vec<u32> = (0..59).chain([500, 501, 1_501, 502, 1_502]).collect();
    let calls = |id: u32| match id {
        500 => 40,
        501 => 30,
        1_501 => 25,
        502 => 3,
        _ => 1_000,
    };
    let ran_as = |id: u32, calls: u64, caller: bool| {
        let mut row = ran(id, calls);
        if caller {
            row.identity.qualifiers.insert("caller".into(), "procedure".into());
        }
        row
    };
    let rows = |more: &dyn Fn(u32) -> u64| -> Vec<_> {
        let own = ids.iter().map(|id| ran_as(*id, 1 + more(*id), false));
        own.chain([ran_as(501, 1 + more(500) / 2, true)]).collect()
    };
    let first = read(None, &epoch(4), &rows(&|_| 0));
    let busy = at(LATER, rows(&calls));
    for part in [1, 3, 500] {
        let next = read_in_parts(first.memory.as_ref(), &epoch(4), None, &busy, part);
        let StatementsSince { unlisted, nested, .. } = next.since();
        assert!(next.ids().contains(&"1502"), "one entry of the statement has a place, and only the other one counts");
        assert_eq!((unlisted.statements, nested.statements), (4, 1), "in parts of {part}");
        assert_eq!(unlisted.totals[0], count(RuntimeMetricKey::Executions, 40 + 30 + 25 + 3));
        assert_eq!(unlisted.highest[0], count(RuntimeMetricKey::Executions, 55));
        assert_eq!(unlisted.highest[1].total, MeasurementValue::Real(550.0));
        assert_eq!(
            nested.highest[0],
            count(RuntimeMetricKey::Executions, 20),
            "what another statement called is apart"
        );
    }
}

/// With the time in whole picoseconds, as some servers count it.
fn ran_for(id: u32, calls: u64, picoseconds: u64) -> StatementCounterSample {
    let mut sample = ran(id, calls);
    sample.totals[1].unit = RuntimeMetricUnit::Picoseconds;
    sample.totals[1].total = MeasurementValue::count(picoseconds);
    sample
}

#[test]
fn the_time_of_all_statements_together_can_pass_64_bits() {
    const HALF: u64 = u64::MAX / 2 + 1;
    let time = |totals: &[StatementCounter]| totals[1].total.clone();
    let rows = |more: u64| (0..100).map(|id| ran_for(id, 1 + more, HALF + more)).collect::<Vec<_>>();
    let first = read(None, &epoch(4), &rows(0));
    let sum = MeasurementValue::Real(100.0 * HALF as f64);
    assert_eq!(time(&first.all.as_ref().unwrap().totals), sum);
    // Each one ran for another second, and forty of them have no place.
    const SECOND: u64 = 1_000_000_000_000;
    let next = read(first.memory.as_ref(), &epoch(4), &at(LATER, rows(SECOND)));
    let since = next.since();
    assert_eq!(time(&since.totals), sum);
    assert_eq!((since.unlisted.statements, time(&since.unlisted.totals)), (40, MeasurementValue::Real(4e13)));
    assert_eq!(time(&since.unlisted.highest), MeasurementValue::Real(1e12));
    let Some(Some(EarlierTotals::Counted { totals, .. })) = next.listed.first().map(|(_, _, earlier)| earlier) else {
        panic!("a listed statement brings its totals of the read before")
    };
    assert_eq!(time(totals), MeasurementValue::count(HALF), "a single statement stays exact");
}

/// A real number has no place for the last digit of these totals.
#[test]
fn a_statement_counts_exactly_and_is_compared_before_it_is_added_up() {
    const LARGE: u64 = 1 << 53;
    let rows = |more: u64| (0..100).map(|id| ran_for(id, LARGE + more, LARGE + more)).collect::<Vec<_>>();
    let first = read(None, &epoch(4), &rows(0));
    let next = read(first.memory.as_ref(), &epoch(4), &at(LATER, rows(1)));
    let since = next.since();
    assert_eq!((since.unchanged, next.listed.len()), (0, PLACES_BY_TIME), "one more picosecond is work");
    for (_, _, earlier) in &next.listed {
        let Some(EarlierTotals::Counted { totals, .. }) = earlier else { panic!("the read before had each of them") };
        let grown = EarlierReading::Continued(totals).growth(&rows(1)[0].totals).unwrap();
        assert_eq!(grown.totals[1].total, MeasurementValue::count(1));
    }
    assert_eq!(since.unlisted.totals[1].total, MeasurementValue::Real(40.0));
    assert_eq!(since.unlisted.highest[1].total, MeasurementValue::Real(1.0));
}

#[test]
fn a_sum_of_times_is_a_real_number_whoever_adds_it_up_and_a_sum_of_calls_stays_whole() {
    let small = [ran_for(1, 5, 70)];
    let by_the_collector = read(None, &epoch(4), &small).all.unwrap().totals;
    let survey = SurveyedStatements { statements: 1, totals: small[0].totals.clone() };
    let by_the_server = read_in_parts(None, &epoch(4), Some(survey), &small, 500).all.unwrap().totals;
    assert_eq!(by_the_collector, by_the_server);
    assert_eq!(by_the_server[0].total, MeasurementValue::count(5));
    assert_eq!(by_the_server[1].total, MeasurementValue::Real(70.0));
    let too_many = [ran(1, u64::MAX), ran(2, 1)];
    let refused = StatementRead::new(Numbered, MeasurementScope::Database, None, None)
        .records(epoch(4), too_many.to_vec(), true)
        .is_err();
    assert!(refused, "no server has run this many statements");
}

#[test]
fn each_kind_of_work_has_places_of_its_own() {
    let first = read(None, &epoch(4), &(0..200).map(|id| ran(id, 1)).collect::<Vec<_>>());
    // The first eight statements took the least time, but they alone read something.
    let rows = (0..200).map(|id| {
        let mut row = ran(id, 2 + u64::from(id));
        row.totals[2] = count(key("read"), if id < 8 { 100 - u64::from(id) } else { 0 });
        row
    });
    let next = read(first.memory.as_ref(), &epoch(4), &at(LATER, rows.collect()));
    let mut ids: Vec<u32> = next.ids().iter().map(|id| id.parse().unwrap()).collect();
    ids.sort_unstable();
    // The places of the calls go to statements that are long too.
    assert_eq!(ids, (0..5).chain(140..200).collect::<Vec<_>>());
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
        let UnlistedStatements { statements, without_earlier, totals, highest, extent } = next.since().unlisted.clone();
        assert_eq!((statements, next.listed.len()), (1, PLACES_BY_TIME));
        assert_eq!(highest, totals, "it's the only one");
        (without_earlier, totals.first().cloned(), extent)
    };
    let calls = |value| Some(count(RuntimeMetricKey::Executions, value));
    let called = |id, calls| {
        let mut nested = since(ran(id, calls), start);
        nested.identity.qualifiers.insert("caller".into(), "7".into());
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
    assert_eq!(others(4, ran(9_001, 5)), (1, calls(5), WorkExtent::Exact), "new on a server that records no start");
    assert_eq!(others(5, ran(9_001, 5)), (1, calls(5), WorkExtent::AtLeast), "or it was removed and came back");
}

#[test]
fn a_sum_that_fell_shows_a_reset_that_the_server_does_not_mention() {
    let ran_before = |id| ran(id, if id == 0 { 500 } else { 10 });
    let first = read(None, &epoch(4), &(0..100).map(ran_before).collect::<Vec<_>>());
    // The first sixty run and take all places. Statement 100 is new and has none.
    let next = |of_the_first| {
        let calls = |id| match id {
            0 => of_the_first,
            1..60 => 11,
            60..100 => 10,
            _ => 1,
        };
        let next = read(first.memory.as_ref(), &epoch(4), &at(LATER, (0..=100).map(|id| ran(id, calls(id))).collect()));
        let unlisted = &next.since().unlisted;
        (next.ids().len(), unlisted.statements, unlisted.extent)
    };
    assert_eq!(next(511), (60, 1, WorkExtent::Exact));
    assert_eq!(next(11), (60, 1, WorkExtent::AtLeast), "somebody has reset the first one, so maybe this one too");

    let runs = |calls| count(RuntimeMetricKey::Executions, calls);
    let time = |ms| StatementCounter { total: MeasurementValue::Real(ms), ..ran(1, 1).totals[1].clone() };
    assert!(a_sum_fell(&[runs(10), time(10.0)], &[runs(9), time(12.0)]));
    assert!(!a_sum_fell(&[runs(10), time(10.0)], &[runs(10), time(9.9)]), "fractions add up to more in another order");
    assert!(!a_sum_fell(&[runs(10)], &[time(9.0)]) && !a_sum_fell(&[], &[runs(1)]), "nothing to compare");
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
        StatementRead::new(Numbered, MeasurementScope::Database, None, None).records(epoch(4), rows, true).is_err()
    };
    assert!(!refused(vec![ran(1, 5), ran(2, 5)]));
    assert!(refused(vec![ran(1, 5), ran(1, 5)]));
    let mut nested = ran(1, 5);
    nested.identity.qualifiers.insert("caller".into(), "7".into());
    assert!(!refused(vec![ran(1, 5), nested]), "the same statement within a function is another entry");
    let mut nameless = ran(1, 5);
    nameless.identity.query_id = "first".into();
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
    assert_eq!(reading(&earlier, &ran(1, 8), false), Some((true, WorkExtent::Exact)));
    assert_eq!(reading(&earlier, &ran(1, 8), true), Some((true, WorkExtent::AtLeast)));
    assert_eq!(reading(&earlier, &ran(1, 3), false), Some((false, WorkExtent::AtLeast)), "a counter fell");
    let new = &EarlierTotals::Absent;
    assert_eq!(reading(new, &since(ran(1, 8), LATER), false), Some((false, WorkExtent::Exact)));
    assert_eq!(reading(new, &since(ran(1, 8), LATER), true), Some((false, WorkExtent::AtLeast)));
    assert_eq!(reading(new, &ran(1, 8), false), Some((false, WorkExtent::Exact)));
    assert_eq!(reading(new, &ran(1, 8), true), Some((false, WorkExtent::AtLeast)));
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
fn a_read_that_needs_more_memory_than_its_engine_allows_is_not_kept() {
    let remembered = |statements| {
        let mut read = StatementRead::new(Numbered, MeasurementScope::Database, None, None);
        read.records(epoch(4), (0..statements).map(|id| ran(id, 5)).collect(), true).unwrap();
        read.remembered().map(|memory| memory.bytes())
    };
    let (some, more) = (remembered(100).unwrap(), remembered(1_000).unwrap());
    assert!(some > 100 * 3 * size_of::<Option<MeasurementValue>>(), "{some}");
    assert!(more > 5 * some && more <= LIMITS.remembered_bytes, "{more}");
    assert_eq!(remembered(20_000), None);
}

/// A saved read. The statement 1 had ten calls before, 2 is new, and 3 ran within another one.
struct Saved {
    listed: Vec<(StatementCounterSample, Option<EarlierTotals>)>,
    all: StatementPopulation,
}

/// What it says about the interval: its extent, and the calls of each statement with its own extent.
type Answer = (WorkExtent, Vec<(String, u64, WorkExtent)>);

impl Saved {
    /// Of seven statements, two haven't run since and two are only in the sums.
    fn new() -> Self {
        let longest = StatementDistribution {
            statistics: RuntimeMetric::average(RuntimeMetricKey::Duration, RuntimeMetricUnit::Milliseconds, 10.0),
            reset: ResetMarker::Unknown,
            extrema_reset: ResetMarker::Unknown,
        };
        let sample = |id, calls| {
            let sample =
                StatementCounterSample { distributions: vec![longest.clone()], ..since(ran(id, calls), RESET) };
            at(LATER, vec![sample]).remove(0)
        };
        let mut nested = sample(3, 4);
        nested.identity.qualifiers.insert("caller".into(), "2".into());
        let one = UnlistedStatements { statements: 1, ..UnlistedStatements::none() };
        Self {
            listed: vec![
                (sample(1, 25), counted(&since(ran(1, 10), RESET))),
                (sample(2, 3), Some(EarlierTotals::Absent)),
                (nested, Some(EarlierTotals::Absent)),
            ],
            all: StatementPopulation {
                scope: MeasurementScope::Database,
                observed_at: UtcInstant::parse(LATER).unwrap(),
                reset: ResetMarker::At(RESET.into()),
                removals: Some(Counter::new(4)),
                statements: 7,
                totals: vec![count(RuntimeMetricKey::Executions, 900)],
                since: Some(StatementsSince {
                    observed_at: UtcInstant::parse(NOON).unwrap(),
                    removals: Some(Counter::new(4)),
                    totals: vec![count(RuntimeMetricKey::Executions, 800)],
                    unchanged: 2,
                    unlisted: one.clone(),
                    nested: one,
                }),
            },
        }
    }

    fn rows(&self) -> Vec<StatementCounterRow<'_>> {
        let mut rows = Vec::new();
        for (position, (sample, earlier)) in self.listed.iter().enumerate() {
            rows.push(StatementCounterRow { position, record_id: None, sample, earlier: earlier.as_ref() });
        }
        rows
    }

    /// The answer after this change.
    fn answer(change: impl FnOnce(&mut Self)) -> Option<Answer> {
        let mut saved = Self::new();
        change(&mut saved);
        let interval = StatementInterval::of::<Numbered>(&saved.rows(), &saved.all)?;
        let calls = |changed: &ChangedStatement| changed.sample.totals[0].total.integer().unwrap();
        let ran = interval.statements.iter();
        let ran = ran.map(|((id, _), changed)| (id.clone(), calls(changed), changed.extent)).collect();
        Some((interval.extent, ran))
    }

    fn since(&mut self) -> &mut StatementsSince {
        self.all.since.as_mut().unwrap()
    }
}

#[test]
fn a_saved_read_says_what_each_statement_did_since_the_one_before() {
    use WorkExtent::{AtLeast, Exact};
    let work = |id: &str, calls, extent| (id.to_owned(), calls, extent);
    let all = vec![work("1", 15, Exact), work("2", 3, Exact), work("3", 4, Exact)];
    assert_eq!(Saved::answer(|_| ()), Some((Exact, all.clone())));

    assert_eq!(Saved::answer(|read| read.all.statements = 6), Some((Exact, all.clone())), "one ended after its row");
    assert_eq!(Saved::answer(|read| read.all.statements = 8), Some((AtLeast, all.clone())), "the read never saw one");
    let sums = |read: &mut Saved| read.since().unlisted.extent = AtLeast;
    assert_eq!(Saved::answer(sums), Some((AtLeast, all.clone())));
    let removed = |read: &mut Saved| read.all.removals = Some(Counter::new(5));
    let times = |change: fn(&mut Saved)| {
        let mut saved = Saved::new();
        change(&mut saved);
        StatementInterval::of::<Numbered>(&saved.rows(), &saved.all).unwrap().removals
    };
    assert_eq!((times(|_| ()), times(removed), times(|read| read.all.removals = None)), (Some(0), Some(1), None));
    let restarted = vec![work("1", 15, Exact), work("2", 3, AtLeast), work("3", 4, AtLeast)];
    assert_eq!(Saved::answer(removed), Some((AtLeast, restarted)), "a new one can have been there before");

    // Without a recorded start, each of them is only known if the server can't have lost anything.
    let silent = |read: &mut Saved| {
        for (sample, earlier) in &mut read.listed {
            sample.reset = ResetMarker::Unknown;
            if let Some(EarlierTotals::Counted { reset, .. }) = earlier {
                *reset = ResetMarker::Unknown;
            }
        }
    };
    let at_least = vec![work("1", 15, AtLeast), work("2", 3, AtLeast), work("3", 4, AtLeast)];
    assert_eq!(Saved::answer(silent), Some((Exact, all.clone())));
    let lost: [fn(&mut Saved); 3] = [
        |read| read.all.removals = Some(Counter::new(5)),
        |read| read.all.removals = None,
        |read| read.all.totals = vec![count(RuntimeMetricKey::Executions, 799)],
    ];
    for lose in lost {
        let changed = |read: &mut Saved| {
            silent(read);
            lose(read);
        };
        assert_eq!(Saved::answer(changed), Some((AtLeast, at_least.clone())));
    }

    let unknown = |at: usize| move |read: &mut Saved| read.listed[at].1 = Some(EarlierTotals::NotListed);
    assert_eq!(Saved::answer(unknown(1)), Some((AtLeast, vec![all[0].clone(), all[2].clone()])));
    let known = vec![all[0].clone(), all[1].clone()];
    assert_eq!(Saved::answer(unknown(2)), Some((Exact, known)), "its caller has its work");

    assert_eq!(Saved::answer(|read| read.all.since = None), None, "nothing to compare with");
    assert_eq!(Saved::answer(|read| read.listed[0].1 = None), None, "a statement of a read that compares none");
    let backwards = |read: &mut Saved| read.since().observed_at = saved_at("2026-10-11T12:05:01Z");
    assert_eq!(Saved::answer(backwards), None, "it wasn't before this one");
}

#[test]
fn the_longest_run_belongs_to_the_interval_only_if_the_statement_began_in_it() {
    let saved = Saved::new();
    let rows = saved.rows();
    let interval = StatementInterval::of::<Numbered>(&rows, &saved.all).unwrap();
    assert_eq!((interval.from.as_str(), interval.until.as_str()), (saved_at(NOON).as_str(), saved_at(LATER).as_str()));
    assert!((interval.hours - 5.0 / 60.0).abs() < 1e-9);
    let kept: Vec<_> =
        interval.statements.values().map(|work| (work.position, work.sample.distributions.len())).collect();
    assert_eq!(kept, [(0, 0), (1, 1), (2, 1)]);
}

fn saved_at(time: &str) -> UtcInstant {
    UtcInstant::parse(time).unwrap()
}
