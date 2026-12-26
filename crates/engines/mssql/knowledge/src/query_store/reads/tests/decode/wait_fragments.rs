use crate::query_store::fragment::QueryStoreFragment;
use crate::query_store::reads::fixture::record;
use crate::row::{NativeRow, Val};
use culprit_model::runtime_measurement::{MeasurementValue, StatementReferences, WaitMeasurement};
use culprit_protocol::TelemetryStream;

fn row() -> NativeRow {
    NativeRow::of(&[
        ("plan_id", Val::Int(4)),
        ("replica_group_id", Val::Int(7)),
        ("execution_type", Val::Int(3)),
        ("wait_category", Val::Int(250)),
        ("wait_category_desc", Val::Text("Future wait category".into())),
        ("execution_type_desc", Val::Text("Aborted".into())),
        ("total_query_wait_time_ms", Val::Int(9007199254740993)),
        ("avg_query_wait_time_ms", Val::Float(25.0)),
        ("min_query_wait_time_ms", Val::Int(10)),
        ("max_query_wait_time_ms", Val::Int(9007199254740993)),
        ("last_query_wait_time_ms", Val::Int(9007199254740993)),
        ("stdev_query_wait_time_ms", Val::Float(0.75)),
    ])
}
fn changed(name: &str, value: Val) -> NativeRow {
    let row = row();
    let fields = row
        .columns()
        .map(|(key, original)| (key, if key == name { value.clone() } else { original.clone() }))
        .collect::<Vec<_>>();
    NativeRow::of(&fields)
}
fn decode(row: &NativeRow) -> WaitMeasurement {
    let QueryStoreFragment::QueryWaits(wait) =
        record(row, TelemetryStream::QueryWaits, StatementReferences::default()).unwrap()
    else {
        panic!("native wait fragment")
    };
    assert!(wait.is_valid());
    wait
}

#[test]
fn original_wait_fields_preserve_bigint_precision_native_labels_and_independent_population() {
    let wait = decode(&row());
    assert_eq!(wait.last, Some(MeasurementValue::count(9_007_199_254_740_993)));
    assert_eq!(wait.standard_deviation, Some(0.75));
    assert_eq!(wait.category_description.as_deref(), Some("Future wait category"));
    assert_eq!(wait.outcome_description.as_deref(), Some("Aborted"));
    assert_eq!(wait.category, "250");
    assert_eq!(wait.key.native.id, "4");
    assert_eq!(wait.key.native.qualifiers["execution_type"], "3");
    assert_eq!(wait.key.native.qualifiers["replica_group_id"], "7");
    assert_eq!(wait.key.cohort.as_ref().unwrap().qualifiers["execution_type"], "3");
    assert!(!wait.key.cohort.unwrap().qualifiers.contains_key("plan_id"));
}

#[test]
fn explicit_native_nulls_remain_unknown_and_missing_or_malformed_columns_fail_closed() {
    for name in ["last_query_wait_time_ms", "stdev_query_wait_time_ms", "wait_category_desc", "execution_type_desc"] {
        let null = decode(&changed(name, Val::Null));
        match name {
            "last_query_wait_time_ms" => assert!(null.last.is_none()),
            "stdev_query_wait_time_ms" => assert!(null.standard_deviation.is_none()),
            "wait_category_desc" => assert!(null.category_description.is_none()),
            _ => assert!(null.outcome_description.is_none()),
        }
        let native = row();
        let fields = native
            .columns()
            .filter(|(key, _)| *key != name)
            .map(|(key, value)| (key, value.clone()))
            .collect::<Vec<_>>();
        assert!(
            record(&NativeRow::of(&fields), TelemetryStream::QueryWaits, StatementReferences::default()).is_err(),
            "{name}"
        );
    }
    for (name, value) in [
        ("last_query_wait_time_ms", Val::Float(1.25)),
        ("wait_category_desc", Val::Text("x".repeat(129))),
        ("execution_type_desc", Val::Int(3)),
    ] {
        assert!(
            record(&changed(name, value), TelemetryStream::QueryWaits, StatementReferences::default()).is_err(),
            "{name}"
        );
    }
}

#[test]
fn a_wait_number_that_can_not_be_right_is_missing_and_the_others_stay() {
    for (name, value) in [
        ("total_query_wait_time_ms", Val::Int(-1)),
        ("avg_query_wait_time_ms", Val::Float(f64::NAN)),
        ("min_query_wait_time_ms", Val::Int(-1)),
        ("max_query_wait_time_ms", Val::Int(-1)),
        ("last_query_wait_time_ms", Val::Int(-1)),
        ("stdev_query_wait_time_ms", Val::Float(-1.0)),
        ("stdev_query_wait_time_ms", Val::Float(f64::INFINITY)),
    ] {
        let mut whole = decode(&row());
        match name {
            "total_query_wait_time_ms" => whole.total = None,
            "avg_query_wait_time_ms" => whole.average = None,
            "min_query_wait_time_ms" => whole.minimum = None,
            "max_query_wait_time_ms" => whole.maximum = None,
            "last_query_wait_time_ms" => whole.last = None,
            _ => whole.standard_deviation = None,
        }
        assert_eq!(decode(&changed(name, value)), whole, "{name}");
    }
}

#[test]
fn native_wait_query_projects_every_part_without_its_number_or_a_grouping() {
    let layout = crate::query_store::reads::layout::NativeLayout::decode(
        &crate::query_store::reads::window_sql::fixture::layout_row(),
    )
    .unwrap();
    let sql = crate::query_store::reads::catalog_sql::waits(
        crate::query_store::reads::catalog_sql::HistoryStep::First,
        &layout,
    );
    for field in ["wait_category_desc", "execution_type_desc", "last_query_wait_time_ms", "stdev_query_wait_time_ms"] {
        assert!(sql.contains(field), "{field}");
    }
    assert!(sql.contains("SELECT TOP (@P1)"));
    assert!(sql.contains("r.runtime_stats_interval_id=@P2"));
    assert!(sql.contains("ORDER BY r.plan_id,r.execution_type,r.wait_category OPTION(MAXDOP 1)"));
    assert!(!sql.contains("wait_stats_id") && !sql.contains("GROUP BY"));
    assert!(!sql.contains("SUM("));
}
