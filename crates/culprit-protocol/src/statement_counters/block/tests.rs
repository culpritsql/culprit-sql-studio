use super::*;
use culprit_model::{EngineId, SharedResourceKind, identity::NativeIdentity};
use serde_json::{Value, json};

const AT: &str = "2026-10-11T12:00:00Z";

fn at(time: &str) -> ResetMarker {
    ResetMarker::At(time.into())
}

/// A statement of user 10 that ran this often, with one counter that only some statements have.
fn statement(id: usize, calls: u64, extra: Option<u64>) -> StatementCounterSample {
    let count =
        |key, value| StatementCounter { key, unit: RuntimeMetricUnit::Count, total: MeasurementValue::count(value) };
    let duration = StatementCounter {
        key: RuntimeMetricKey::Duration,
        unit: RuntimeMetricUnit::Milliseconds,
        total: MeasurementValue::Real(calls as f64),
    };
    let mut totals = vec![count(RuntimeMetricKey::Executions, calls), duration];
    totals.extend(extra.map(|value| count(RuntimeMetricKey::Rows, value)));
    let qualifiers = [("dbid", "42".to_owned()), ("userid", "10".into()), ("since", format!("day {id}"))];
    StatementCounterSample {
        member: None,
        identity: NativeQueryIdentity {
            query_id: id.to_string(),
            qualifiers: qualifiers.map(|(name, value)| (name.into(), value)).into(),
        },
        scope: MeasurementScope::Database,
        observed_at: UtcInstant::parse(AT).unwrap(),
        reset: at("2026-10-01T00:00:00Z"),
        totals,
        distributions: vec![StatementDistribution {
            statistics: RuntimeMetric {
                minimum: Some(MeasurementValue::Real(0.25)),
                standard_deviation: Some(0.0),
                ..RuntimeMetric::average(RuntimeMetricKey::Duration, RuntimeMetricUnit::Milliseconds, 1.0)
            },
            reset: at("2026-10-01T00:00:00Z"),
            extrema_reset: at("2026-10-02T00:00:00Z"),
        }],
    }
}

/// The records of these statements as a store has them.
fn saved(samples: &[StatementCounterSample]) -> Vec<Value> {
    let blocks = StatementCounterBlock::pack(samples.to_vec());
    blocks.iter().map(|block| serde_json::to_value(block).unwrap()).collect()
}

fn opened(record: &Value) -> Option<Vec<StatementCounterSample>> {
    serde_json::from_value::<StatementCounterBlock>(record.clone()).ok().map(|block| block.samples)
}

#[test]
fn a_record_gives_back_every_statement_as_it_was_read() {
    for count in [1, MAX_BLOCK_STATEMENTS, MAX_BLOCK_STATEMENTS + 1] {
        let read: Vec<_> = (0..count).map(|id| statement(id, id as u64, None)).collect();
        let records = saved(&read);
        assert_eq!(records.len(), count.div_ceil(MAX_BLOCK_STATEMENTS));
        assert_eq!(records.iter().flat_map(|record| opened(record).unwrap()).collect::<Vec<_>>(), read);
    }
    assert!(StatementCounterBlock::pack(vec![]).is_empty());
}

#[test]
fn zero_an_unknown_counter_and_a_huge_count_stay_three_different_things() {
    let largest = [EXACT_IN_JAVASCRIPT, EXACT_IN_JAVASCRIPT + 1, u64::MAX];
    let rows = [None, Some(0)].into_iter().chain(largest.map(Some));
    let read: Vec<_> = rows.enumerate().map(|(id, rows)| statement(id, 0, rows)).collect();
    let [record] = saved(&read).try_into().unwrap();
    let totals: Vec<_> = (0..read.len()).map(|at| record["statements"][at][3].clone()).collect();
    assert_eq!(totals[0], json!([0, 0]), "the server gave no number of rows");
    assert_eq!(totals[1], json!([0, 0, 0]));
    assert_eq!(totals[2], json!([0, 0, 9_007_199_254_740_991_u64]));
    assert_eq!(totals[3], json!([0, 0, "9007199254740992"]));
    assert_eq!(opened(&record).unwrap(), read);
}

#[test]
fn names_and_shared_identity_are_in_a_record_once() {
    let read = [statement(1, 5, None), statement(2, 6, Some(3))];
    let [record] = saved(&read).try_into().unwrap();
    assert_eq!(record["qualifiers"], json!({"dbid": "42", "userid": "10"}));
    assert_eq!(record["statements"][1][1], json!({"since": "day 2"}));
    assert_eq!((record["totals"].as_array().unwrap().len(), record["distributions"].as_array().unwrap().len()), (3, 1));
    let distribution = &record["statements"][0][4][0];
    assert_eq!(distribution[0], json!([1.0, 0.25, null, null, 0]));
    assert_eq!(distribution[1], Value::Null, "it starts with the totals");
    assert_eq!(distribution[2], json!({"kind": "at", "value": "2026-10-02T00:00:00Z"}));
    assert!(record.get("member").is_none());
}

#[test]
fn a_record_names_its_first_statement_and_refuses_one_of_another_read() {
    let source = crate::ObservedSourceId::new("statements");
    let first = statement(1, 5, None);
    let accepted = |key: &str, second: StatementCounterSample| {
        let block = StatementCounterBlock { samples: vec![first.clone(), second], earlier: None };
        let points = block.points(ObservedSample::plain(&source, key, MeasurementScope::Database));
        points.map(|points| points.iter().map(|point| point.key().to_owned()).collect::<Vec<_>>())
    };
    let (own, second) = (first.key().unwrap(), statement(2, 6, None));
    assert_eq!(accepted(&own, second.clone()), Some(vec![own.clone(), second.key().unwrap()]));
    assert_eq!(accepted(&second.key().unwrap(), second.clone()), None, "another statement's key");
    let later = UtcInstant::parse("2026-10-11T12:05:00Z").unwrap();
    let native = |id: &str| NativeIdentity { id: id.into(), qualifiers: Default::default() };
    let member = SharedResourceIdentity {
        engine: EngineId::from_static("fixture-first"),
        kind: SharedResourceKind::Node,
        namespace: native("cluster"),
        native: native("node"),
    };
    for other in [
        StatementCounterSample { observed_at: later, ..second.clone() },
        StatementCounterSample { member: Some(member), scope: MeasurementScope::Node, ..second.clone() },
    ] {
        let block = StatementCounterBlock { samples: vec![first.clone(), other.clone()], earlier: None };
        assert!(serde_json::to_value(block).is_err());
        assert_eq!(accepted(&own, other), None);
    }
    assert_eq!(accepted(&own, StatementCounterSample { totals: vec![], ..second }), None);
    let crowded = StatementCounterBlock { samples: vec![first; MAX_BLOCK_STATEMENTS + 1], earlier: None };
    assert!(crowded.points(ObservedSample::plain(&source, &own, MeasurementScope::Database)).is_none());
    assert!(StatementCounterBlock { samples: vec![], earlier: None }.key().is_err());
}

#[test]
fn a_forged_record_is_refused() {
    let [record] = saved(&[statement(1, 5, Some(1)), statement(2, 6, Some(3))]).try_into().unwrap();
    let forged = |change: &dyn Fn(&mut Value)| {
        let mut record = record.clone();
        change(&mut record);
        opened(&record).is_none()
    };
    assert!(!forged(&|_| ()));
    assert!(!forged(&|record| record["statements"][1][3][1] = json!(7)), "a store may write 7.0 as 7");
    assert!(forged(&|record| record["statements"] = json!([])));
    assert!(forged(&|record| {
        let one = record["statements"][0].clone();
        record["statements"] = vec![one; MAX_BLOCK_STATEMENTS + 1].into();
    }));
    assert!(forged(&|record| record["statements"][1][3] = json!([5, 5, 1, 1])), "a number without a name");
    assert!(forged(&|record| record["statements"][1][3] = json!([5, 5, null])), "a row ends with its last number");
    assert!(forged(&|record| record["statements"][1][3][0] = json!("5")), "a small count is no text");
    assert!(forged(&|record| record["statements"][1][3][0] = json!("09007199254740992")));
    assert!(forged(&|record| record["statements"][1][3][0] = json!(9_007_199_254_740_992_u64)));
    assert!(forged(&|record| record["statements"][1][3][0] = json!(5.5)), "calls are a count");
    assert!(forged(&|record| record["statements"][1][3][1] = json!(-1.0)));
    assert!(forged(&|record| record["statements"][1][1]["dbid"] = json!("43")), "one statement has one database");
}

fn counted(sample: &StatementCounterSample) -> EarlierTotals {
    EarlierTotals::Counted { reset: sample.reset.clone(), totals: sample.totals.clone() }
}

#[test]
fn a_record_gives_back_what_the_read_before_had_of_each_statement() {
    let mut restarted = statement(2, 90, Some(7));
    restarted.reset = at("2026-09-30T00:00:00Z");
    let statements = vec![
        (statement(1, 5, Some(1)), counted(&statement(1, 4, Some(1)))),
        (statement(2, 6, Some(3)), counted(&restarted)),
        (statement(3, 7, None), counted(&statement(3, 7, None))),
        (statement(4, 8, None), EarlierTotals::Absent),
        (statement(5, 9, None), EarlierTotals::NotListed),
    ];
    let [block] = StatementCounterBlock::pack_changes(statements.clone()).try_into().unwrap();
    let record = serde_json::to_value(&block).unwrap();
    assert_eq!(
        record["earlier"],
        json!([
            [null, [4, 4.0]],
            [{"kind": "at", "value": "2026-09-30T00:00:00Z"}, [90, 90.0, 7]],
            [null, []],
            "absent",
            "not-listed"
        ]),
        "a counter that stood still isn't written again"
    );
    let opened: StatementCounterBlock = serde_json::from_value(record).unwrap();
    assert_eq!(opened, block);
    assert_eq!(opened.samples.into_iter().zip(opened.earlier.unwrap()).collect::<Vec<_>>(), statements);

    let many: Vec<_> =
        (0..MAX_BLOCK_STATEMENTS + 1).map(|id| (statement(id, 1, None), EarlierTotals::Absent)).collect();
    let sizes = StatementCounterBlock::pack_changes(many).into_iter().map(|block| block.earlier.unwrap().len());
    assert_eq!(sizes.collect::<Vec<_>>(), [MAX_BLOCK_STATEMENTS, 1]);
}

#[test]
fn earlier_totals_belong_to_the_same_counters_of_the_same_record() {
    let source = crate::ObservedSourceId::new("statements");
    let sample = statement(1, 5, Some(1));
    let accepted = |earlier: Vec<EarlierTotals>| {
        let block = StatementCounterBlock { samples: vec![sample.clone()], earlier: Some(earlier) };
        let key = sample.key().unwrap();
        let points = block.points(ObservedSample::plain(&source, &key, MeasurementScope::Database));
        assert_eq!(points.is_some(), serde_json::to_value(&block).is_ok(), "nobody saves what nobody can read");
        points.is_some()
    };
    assert!(accepted(vec![counted(&sample)]) && accepted(vec![EarlierTotals::Absent]));
    assert!(!accepted(vec![]) && !accepted(vec![EarlierTotals::Absent, EarlierTotals::Absent]));
    assert!(!accepted(vec![counted(&statement(1, 4, None))]), "the read before had one counter less");
    let mut other_unit = sample.clone();
    other_unit.totals[1].unit = RuntimeMetricUnit::Seconds;
    assert!(!accepted(vec![counted(&other_unit)]));
    let mut other_form = sample.clone();
    other_form.totals[1].total = MeasurementValue::count(4);
    assert!(!accepted(vec![counted(&other_form)]), "a whole number before, a fraction now");
    assert!(!accepted(vec![EarlierTotals::Counted { reset: at("yesterday"), totals: sample.totals.clone() }]));

    let [block] = StatementCounterBlock::pack_changes(vec![(sample.clone(), counted(&statement(1, 4, Some(0))))])
        .try_into()
        .unwrap();
    let record = serde_json::to_value(&block).unwrap();
    assert_eq!(record["earlier"], json!([[null, [4, 4.0, 0]]]));
    for forged in [
        json!([]),
        json!(["absent", "absent"]),
        json!([[null, [4, 4.0, 0, 1]]]),
        json!([[null, [4, null]]]),
        json!([[null, [4.5]]]),
        json!(["gone"]),
    ] {
        let mut record = record.clone();
        record["earlier"] = forged.clone();
        assert!(opened(&record).is_none(), "{forged}");
    }
}
