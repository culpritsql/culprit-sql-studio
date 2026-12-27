//! The parts and the sums come from a SQL Server 2022: first the rows it returned right after the interval, then its
//! own single row some minutes later.
use crate::query_store::fragment::QueryStoreFragment;
use crate::query_store::reads::fixture::{record, runtime_row};
use crate::row::{NativeRow, Val, replace};
use culprit_model::runtime_measurement::{MeasurementValue, RuntimeMetric, RuntimeMetricKey};
use culprit_protocol::TelemetryStream::{self, QueryRuntime, QueryWaits};

fn runtime(executions: i64, last_at: &str, values: &[(&str, Val)]) -> NativeRow {
    let at = |second: &str| Val::Text(format!("2020-01-01T06:29:{second}Z"));
    let row = replace(
        &runtime_row(1_000),
        &[
            ("count_executions", Val::Int(executions)),
            ("first_execution_at", at("16.7100000")),
            ("last_execution_at", at(last_at)),
        ],
    );
    replace(&row, values)
}

fn duration(executions: i64, last_at: &str, average: f64, last: i64, deviation: f64) -> NativeRow {
    let values = [
        ("avg_duration", Val::Float(average)),
        ("last_duration", Val::Int(last)),
        ("min_duration", Val::Int(last)),
        ("max_duration", Val::Int(2_855_120)),
        ("stdev_duration", Val::Float(deviation)),
    ];
    runtime(executions, last_at, &values)
}

fn wait(total: i64, average: f64, maximum: i64, deviation: f64) -> NativeRow {
    NativeRow::of(&[
        ("plan_id", Val::Int(4)),
        ("replica_group_id", Val::Int(7)),
        ("execution_type", Val::Int(0)),
        ("wait_category", Val::Int(3)),
        ("wait_category_desc", Val::Text("Lock".into())),
        ("execution_type_desc", Val::Text("Regular".into())),
        ("total_query_wait_time_ms", Val::Int(total)),
        ("avg_query_wait_time_ms", Val::Float(average)),
        ("min_query_wait_time_ms", Val::Int(0)),
        ("max_query_wait_time_ms", Val::Int(maximum)),
        ("last_query_wait_time_ms", Val::Int(0)),
        ("stdev_query_wait_time_ms", Val::Float(deviation)),
    ])
}

fn read(stream: TelemetryStream, row: &NativeRow) -> QueryStoreFragment {
    record(row, stream, Default::default()).unwrap()
}

/// The sum of the parts, which must not depend on their order.
fn sum(stream: TelemetryStream, parts: [&NativeRow; 2]) -> QueryStoreFragment {
    let add = |first: &NativeRow, second: &NativeRow| {
        let mut count = read(stream, first);
        let part = read(stream, second);
        assert!(count.is_same_count(&part) && count.add(part) && count.is_valid());
        count
    };
    let (one, other) = (add(parts[0], parts[1]), add(parts[1], parts[0]));
    match (&one, &other) {
        (QueryStoreFragment::QueryRuntime(one), QueryStoreFragment::QueryRuntime(other)) => {
            assert_eq!((one.executions, &one.first_execution_at), (other.executions, &other.first_execution_at));
            assert_eq!(one.last_execution_at, other.last_execution_at);
            one.metrics.iter().zip(&other.metrics).for_each(|(one, other)| assert_same(one, other));
        }
        (QueryStoreFragment::QueryWaits(one), QueryStoreFragment::QueryWaits(other)) => {
            assert_eq!((&one.total, &one.last), (&other.total, &other.last));
            near(one.average, other.average);
            near(one.standard_deviation, other.standard_deviation);
        }
        _ => unreachable!(),
    }
    one
}

fn near(one: Option<f64>, other: Option<f64>) {
    match (one, other) {
        // SQL Server rounds its own sums, too: its row differs from the exact one in the tenth digit.
        (Some(one), Some(other)) => assert!((one - other).abs() <= other.abs() * 1e-9, "{one} {other}"),
        _ => assert_eq!(one, other),
    }
}

fn assert_same(one: &RuntimeMetric, other: &RuntimeMetric) {
    near(one.average, other.average);
    near(one.standard_deviation, other.standard_deviation);
    assert_eq!((&one.last, &one.minimum, &one.maximum), (&other.last, &other.minimum, &other.maximum));
}

fn metric(count: &QueryStoreFragment, key: RuntimeMetricKey) -> &RuntimeMetric {
    let QueryStoreFragment::QueryRuntime(row) = count else { panic!("a runtime count") };
    row.metric(&key).unwrap()
}

#[test]
fn the_parts_of_a_count_give_the_row_that_sql_server_makes_of_them() {
    let count = sum(
        QueryRuntime,
        [
            &duration(3, "17.0400000", 750_439.666_666_666_6, 664, 1_059_931.407_021_647_8),
            &duration(2, "18.0630000", 1_427_710.0, 300, 1_427_410.0),
        ],
    );
    let QueryStoreFragment::QueryRuntime(row) = &count else { panic!("a runtime count") };
    assert_eq!(row.executions.get(), 5);
    assert_eq!(row.last_execution_at.as_deref(), Some("2020-01-01T06:29:18.0630000Z"));
    let duration = metric(&count, RuntimeMetricKey::Duration);
    near(duration.average, Some(1_021_347.8));
    near(duration.standard_deviation, Some(1_264_578.704_887_030_6));
    assert_eq!(duration.last, Some(MeasurementValue::count(300)));
    assert_eq!(duration.minimum, Some(MeasurementValue::count(300)));
    assert_eq!(duration.maximum, Some(MeasurementValue::count(2_855_120)));

    let count = sum(
        QueryWaits,
        [
            &wait(2_248, 749.333_333_333_333_4, 2_248, 1_060.036_956_902_918_5),
            &wait(2_854, 1_427.0, 2_854, 1_427.594_939_049_589_1),
        ],
    );
    let QueryStoreFragment::QueryWaits(row) = &count else { panic!("a wait count") };
    assert_eq!(row.total, Some(MeasurementValue::count(5_102)));
    near(row.average, Some(1_020.4));
    near(row.standard_deviation, Some(1_264.766_239_271_115_2));
    assert_eq!(row.last, Some(MeasurementValue::count(0)));
    assert_eq!(row.minimum, Some(MeasurementValue::count(0)));
    assert_eq!(row.maximum, Some(MeasurementValue::count(2_854)));
    assert_eq!(row.category_description.as_deref(), Some("Lock"));
}

#[test]
fn a_third_part_adds_to_the_sum_of_two() {
    let part = |executions, average| {
        read(QueryRuntime, &runtime(executions, "17.0400000", &[("avg_duration", Val::Float(average))]))
    };
    let mut count = part(1, 10.0);
    assert!(count.add(part(2, 40.0)) && count.add(part(7, 100.0)));
    near(metric(&count, RuntimeMetricKey::Duration).average, Some(79.0));
}

#[test]
fn what_the_parts_do_not_say_together_is_unavailable() {
    // The two parts ended at the same moment, so nobody knows which last value is the last one.
    let (one, other) = (duration(1, "17.0400000", 5.0, 5, 0.0), duration(1, "17.0400000", 7.0, 7, 0.0));
    let count = sum(QueryRuntime, [&one, &other]);
    let row = metric(&count, RuntimeMetricKey::Duration);
    assert_eq!((row.average, row.standard_deviation, &row.last), (Some(6.0), Some(1.0), &None));

    for missing in ["avg_duration", "stdev_duration", "min_duration", "max_duration"] {
        let count = sum(QueryRuntime, [&one, &replace(&other, &[(missing, Val::Null)])]);
        let row = metric(&count, RuntimeMetricKey::Duration);
        let known = [
            ("avg_duration", row.average.is_some()),
            ("stdev_duration", row.standard_deviation.is_some()),
            ("min_duration", row.minimum.is_some()),
            ("max_duration", row.maximum.is_some()),
        ];
        for (name, known) in known {
            // A deviation also needs the averages.
            let needs = name == missing || (name == "stdev_duration" && missing == "avg_duration");
            assert_eq!(known, !needs, "{name} without {missing}");
        }
    }

    let known = wait(20, 10.0, 15, 5.0);
    for (unclear, last) in [
        // Nobody knows how many executions waited less than a millisecond.
        (wait(0, 0.0, 0, 0.0), true),
        // An average that isn't the total divided by a number of executions.
        (wait(25, 10.0, 15, 5.0), true),
        (replace(&known, &[("last_query_wait_time_ms", Val::Int(3))]), false),
        (replace(&known, &[("wait_category_desc", Val::Null), ("last_query_wait_time_ms", Val::Null)]), false),
    ] {
        let QueryStoreFragment::QueryWaits(row) = sum(QueryWaits, [&known, &unclear]) else { panic!("a wait count") };
        assert_eq!(row.average.is_some(), !last, "{row:?}");
        assert_eq!(row.standard_deviation.is_some(), !last, "{row:?}");
        assert_eq!(row.last.is_some(), last, "{row:?}");
        assert!(row.total.as_ref().unwrap().integer().unwrap() >= 20);
    }
}

#[test]
fn a_total_that_one_part_lacks_is_unknown_for_the_count() {
    let known = wait(20, 10.0, 15, 5.0);
    let lacking = replace(&known, &[("total_query_wait_time_ms", Val::Int(-1))]);
    let QueryStoreFragment::QueryWaits(row) = sum(QueryWaits, [&known, &lacking]) else { panic!("a wait count") };
    assert_eq!((row.total, row.average), (None, None));
    assert_eq!(row.maximum, Some(MeasurementValue::count(15)));
}

#[test]
fn a_part_without_executions_changes_nothing() {
    let known = duration(2, "17.0400000", 5.0, 5, 0.0);
    let empty = runtime(0, "18.0630000", &[("avg_duration", Val::Float(900.0)), ("min_duration", Val::Int(0))]);
    let count = sum(QueryRuntime, [&known, &empty]);
    assert_same(
        metric(&count, RuntimeMetricKey::Duration),
        metric(&read(QueryRuntime, &known), RuntimeMetricKey::Duration),
    );
}

#[test]
fn page_server_reads_add_up_like_the_other_metrics() {
    let part = |executions, last_at, average: f64, last: i64| {
        runtime(
            executions,
            last_at,
            &[
                ("page_server_read_availability", Val::Int(1)),
                ("avg_page_server_io_reads", Val::Float(average)),
                ("last_page_server_io_reads", Val::Int(last)),
                ("min_page_server_io_reads", Val::Int(last)),
                ("max_page_server_io_reads", Val::Int(last)),
                ("stdev_page_server_io_reads", Val::Float(0.0)),
            ],
        )
    };
    let count = sum(QueryRuntime, [&part(3, "17.0400000", 2.0, 2), &part(1, "18.0630000", 10.0, 10)]);
    let QueryStoreFragment::QueryRuntime(row) = count else { panic!("a runtime count") };
    let pages = row.page_server_reads.unwrap();
    assert_eq!((pages.average_pages, pages.standard_deviation_pages), (Some(4.0), Some(12.0_f64.sqrt())));
    assert_eq!(pages.last_pages.as_deref(), Some("10"));
    assert_eq!((pages.minimum_pages.as_deref(), pages.maximum_pages.as_deref()), (Some("2"), Some("10")));
}

#[test]
fn a_sum_that_no_counter_holds_is_refused() {
    let mut count = read(QueryWaits, &wait(i64::MAX, 1.0, 1, 0.0));
    assert!(count.add(read(QueryWaits, &wait(i64::MAX, 1.0, 1, 0.0))));
    assert!(!count.add(read(QueryWaits, &wait(i64::MAX, 1.0, 1, 0.0))));
    let mut count = read(QueryRuntime, &runtime(i64::MAX, "17.0400000", &[]));
    assert!(count.add(read(QueryRuntime, &runtime(i64::MAX, "17.0400000", &[]))));
    assert!(!count.add(read(QueryRuntime, &runtime(i64::MAX, "17.0400000", &[]))));
}

#[test]
fn different_counts_never_add_up() {
    let row = wait(20, 10.0, 15, 5.0);
    let count = read(QueryWaits, &row);
    for (dimension, value) in [("plan_id", 5), ("replica_group_id", 8), ("execution_type", 3), ("wait_category", 4)] {
        let other = read(QueryWaits, &replace(&row, &[(dimension, Val::Int(value))]));
        assert!(!count.is_same_count(&other), "{dimension}");
    }
    assert!(!count.is_same_count(&read(QueryRuntime, &runtime_row(1_000))));
}

#[test]
fn the_sum_starts_with_the_earlier_part() {
    let first_at = |second: &str| [("first_execution_at", Val::Text(format!("2020-01-01T06:29:{second}Z")))];
    let count = sum(
        QueryRuntime,
        [&runtime(1, "18.0000000", &first_at("16.7100000")), &runtime(2, "19.0000000", &first_at("12.3400000"))],
    );
    let QueryStoreFragment::QueryRuntime(row) = &count else { panic!("a runtime count") };
    assert_eq!(row.first_execution_at.as_deref(), Some("2020-01-01T06:29:12.3400000Z"));
    assert_eq!(row.last_execution_at.as_deref(), Some("2020-01-01T06:29:19.0000000Z"));
}
