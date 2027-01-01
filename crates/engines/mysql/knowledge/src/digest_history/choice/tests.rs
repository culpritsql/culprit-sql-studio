use super::*;
use crate::{
    reads::session::{Rec, Value},
    workload::known_digest_columns,
};

fn columns(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn overview(fields: &[(&str, &str)]) -> Rec {
    let mut row = vec![("statements", "2".into()), ("calls", "0".into()), ("counted_since_us", "1000000".into())];
    row.extend(WORK.iter().copied().flatten().map(|(column, _)| (*column, "0".into())));
    row.push(("took_us", "7".into()));
    for (name, value) in fields {
        row.iter_mut().find(|(field, _)| field == name).unwrap().1 = Value::from(*value);
    }
    Rec::from_values(row)
}

#[test]
fn the_time_of_all_digests_may_pass_64_bits_and_a_count_may_not() {
    let columns = known_digest_columns();
    let decode = |field, sum| DigestOverview::decode(&overview(&[(field, sum)]), &columns);
    let past = "36893488147419103230";
    let all = decode("SUM_TIMER_WAIT", past).unwrap();
    let time = all.surveyed().totals.into_iter().find(|total| total.unit == RuntimeMetricUnit::Picoseconds).unwrap();
    assert_eq!(time.total, MeasurementValue::Real(36_893_488_147_419_103_230.0));
    assert!(decode("COUNT_STAR", past).is_err());
    for broken in ["", "-", "NaN", "inf"] {
        assert!(decode("SUM_TIMER_WAIT", broken).is_err(), "{broken}");
    }
    assert_eq!((all.statements, all.took), (2, Duration::from_micros(7)));
}

#[test]
fn a_server_without_a_column_has_no_places_for_its_work() {
    let few = columns(&["SCHEMA_NAME", "DIGEST", "COUNT_STAR", "SUM_TIMER_WAIT", SORT_MERGE_PASSES]);
    let ranks = LeastWork::sql(&few, 10);
    assert!(
        ranks.contains("SUM_TIMER_WAIT AS w0,COUNT_STAR AS w1,0 AS w2,0 AS w3,SUM_SORT_MERGE_PASSES AS w4,0 AS w5")
    );
    assert!(ranks.contains("MAX(IF(p0=6,w0,NULL)) AS w0,MAX(IF(p1=2,w1,NULL)) AS w1"), "{ranks}");
    let least = LeastWork([Some(9), Some(8), Some(0), Some(0), None, Some(7)]);
    assert_eq!(
        DigestList::Above(least.clone()).clause(&few, 10),
        " AND (SUM_TIMER_WAIT>9 OR COUNT_STAR>8 OR 0>0 OR 0>0 OR TRUE OR 0>7) LIMIT 10"
    );
    assert_eq!(
        DigestList::AboveEarlier(least).clause(&known_digest_columns(), 10),
        " AND (SUM_TIMER_WAIT>9 OR COUNT_STAR>8 OR SUM_ROWS_EXAMINED>0 OR SUM_ROWS_AFFECTED>0 OR TRUE OR SUM_ERRORS>7) \
         ORDER BY SUM_TIMER_WAIT DESC LIMIT 10"
    );
    let overview = DigestOverview::sql(&few);
    assert!(!overview.contains("SUM_ROWS_EXAMINED") && overview.contains("NULL AS counted_since_us"));
    assert_eq!(overview.matches('?').count(), 1);
    assert_eq!(ranks.matches('?').count(), 1);
}

#[test]
fn an_entry_that_began_in_the_second_of_a_read_cannot_be_told_from_the_next_one() {
    let at = |text: &str| UtcInstant::parse(text).unwrap();
    let start = || began(1_577_858_400_000_000).unwrap();
    assert_eq!(start().at(), Some("2020-01-01T06:00:00Z"));
    assert_eq!(counting_since(start(), &at("2020-01-01T06:00:00.999999Z")), ResetMarker::Unknown);
    assert_eq!(counting_since(start(), &at("2020-01-01T06:00:01Z")), start());
    assert_eq!(counting_since(ResetMarker::Unknown, &at("2020-01-01T06:00:01Z")), ResetMarker::Unknown);
}

#[test]
fn an_entry_is_its_digest_and_every_kind_of_work_has_places() {
    let identity = |query_id: &str| NativeQueryIdentity { query_id: query_id.into(), qualifiers: Default::default() };
    let md5 = "0123456789abcdef0123456789abcdef";
    let sha = md5.repeat(2);
    let entry = |id: &str| CountedDigests::entry(&identity(id));
    assert_eq!(entry(md5).unwrap(), entry(md5).unwrap());
    assert_ne!(entry(md5).unwrap(), entry(&sha).unwrap());
    assert_ne!(entry(md5).unwrap(), entry("1123456789abcdef0123456789abcdef").unwrap());
    assert!(entry("a query").is_err());

    let total = |counter: DigestCounter, value| {
        let (key, unit) = counter.metric();
        StatementCounter { key, unit, total: MeasurementValue::count(value) }
    };
    let work = CountedDigests.work(&[
        total(DigestCounter::SortMergePasses, 5),
        total(DigestCounter::DiskTables, 4),
        total(DigestCounter::ElapsedPicoseconds, 1),
        total(DigestCounter::RowsExamined, 3),
        total(DigestCounter::Executions, 2),
        total(DigestCounter::Errors, 6),
    ]);
    assert_eq!(work, [1.0, 2.0, 3.0, 0.0, 9.0, 6.0]);
    assert_eq!(LIMITS.places, [500, 20, 20, 20, 20, 20], "one for each kind of work, and most of them for time");
}
