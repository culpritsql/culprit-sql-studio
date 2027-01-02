use super::*;
use culprit_model::{
    DatabaseIdentity,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit},
};
use culprit_protocol::SourcePartition;

fn columns() -> BTreeSet<String> {
    ["SCHEMA_NAME", "DIGEST", "DIGEST_TEXT", "COUNT_STAR", "SUM_TIMER_WAIT", "SUM_ERRORS", "SUM_WARNINGS"]
        .into_iter()
        .map(String::from)
        .collect()
}

fn row(errors: Value, warnings: Value) -> Rec {
    Rec::from_values(vec![
        ("schema_name", Value::from("app")),
        ("digest", Value::from("0123456789abcdef0123456789abcdef")),
        ("observed_at", Value::from("2020-01-01T12:00:00.123456Z")),
        ("COUNT_STAR", Value::UInt(17)),
        ("calls", Value::UInt(17)),
        ("SUM_TIMER_WAIT", Value::UInt(200)),
        ("SUM_ERRORS", errors),
        ("SUM_WARNINGS", warnings),
    ])
}

fn database(name: &str) -> DatabaseIdentity {
    DatabaseIdentity::server(crate::ID, name, "fixture.invalid", 3306, None)
}

#[test]
fn scan_and_collector_reuse_exact_outcome_columns_and_native_count_decoding() {
    let row = row(Value::UInt(9_007_199_254_740_993), Value::UInt(0));
    let layout = Layout { columns: columns(), cpu_enabled: false, digest_enabled: true };
    let native = counters(&row, &layout, "app").unwrap();
    let (context, source, points) = read_outcomes(&[&row], &layout.columns, database("app")).unwrap().into_parts();
    let [point] = points.as_slice() else { panic!("one native digest") };
    let totals = native.totals.iter().map(|total| (&total.key, total.unit, &total.total)).collect::<Vec<_>>();
    use RuntimeMetricKey::{Duration, Errors, Executions, Warnings};
    use RuntimeMetricUnit::{Count, Picoseconds};
    assert_eq!(
        totals,
        [
            (&Executions, Count, &MeasurementValue::count(17)),
            (&Duration, Picoseconds, &MeasurementValue::count(200)),
            (&Errors, Count, &MeasurementValue::count(9_007_199_254_740_993)),
            (&Warnings, Count, &MeasurementValue::count(0)),
        ]
    );
    assert_eq!(point.errors.map(|count| count.get()), Some(9_007_199_254_740_993));
    assert_eq!(point.warnings.map(|count| count.get()), Some(0));
    assert_eq!(point.identity, native.identity);
    assert_eq!(point.observed_at, native.observed_at);
    let context = context.unwrap();
    assert_eq!(context.observed_from, point.observed_at.as_str());
    assert_eq!(context.partition, SourcePartition::Target);
    assert!(!source.complete_scope);
    let query = layout.counters_query(&DigestList::Every, 100).unwrap();
    assert_eq!(query.matches("SUM_ERRORS").count(), 1);
    assert_eq!(query.matches("SUM_WARNINGS").count(), 1);
}

#[test]
fn missing_or_null_outcome_fields_keep_a_statement_point_with_unknown_counts() {
    let row = row(Value::Null, Value::Null);
    let missing = columns().into_iter().filter(|name| name != "SUM_ERRORS" && name != "SUM_WARNINGS").collect();
    assert_eq!(outcome_projection(&missing), "NULL AS SUM_ERRORS,NULL AS SUM_WARNINGS");
    for columns in [&missing, &columns()] {
        let (_, _, points) = read_outcomes(&[&row], columns, database("app")).unwrap().into_parts();
        let [point] = points.as_slice() else { panic!("one observed digest") };
        assert_eq!((point.errors, point.warnings), (None, None));
        assert_eq!(point.executions.get(), 17);
    }
    let (context, coverage, points) = read_outcomes(&[], &columns(), database("app")).unwrap().into_parts();
    assert!(context.is_none() && points.is_empty());
    assert_eq!(coverage.state, culprit_model::SourceState::Partial);
}

#[test]
fn foreign_schema_and_malformed_outcome_counts_fail_instead_of_becoming_zero_or_hash_only_matches() {
    let row = row(Value::UInt(1), Value::UInt(2));
    assert!(read_outcomes(&[&row], &columns(), database("another")).is_err());
    for invalid in [Value::Double(1.0), Value::Int(-1), Value::from("18446744073709551616")] {
        let row = self::row(invalid, Value::UInt(0));
        assert!(read_outcomes(&[&row], &columns(), database("app")).is_err());
    }
}

#[test]
fn retained_digest_binding_keeps_exact_counts_without_claiming_an_epoch_or_full_scope() {
    use culprit_model::{MeasurementScope, ResetMarker};
    let mut columns = columns();
    columns.extend([workload::CREATED_TABLES, workload::DISK_TABLES, workload::SORT_MERGE_PASSES].map(str::to_owned));
    let layout = Layout { columns, cpu_enabled: false, digest_enabled: true };
    let digest = "0123456789abcdef0123456789abcdef";
    let row = Rec::from_values(vec![
        ("schema_name", Value::from("warehouse")),
        ("digest", Value::from(digest)),
        ("observed_at", Value::from("2020-01-01T12:00:00.123456Z")),
        ("COUNT_STAR", Value::UInt(17)),
        ("SUM_TIMER_WAIT", Value::UInt(200)),
        ("SUM_ERRORS", Value::UInt(9_007_199_254_740_993)),
        ("SUM_WARNINGS", Value::UInt(0)),
        (workload::CREATED_TABLES, Value::UInt(u64::MAX)),
        (workload::DISK_TABLES, Value::UInt(0)),
        (workload::SORT_MERGE_PASSES, Value::UInt(9_007_199_254_740_993)),
    ]);
    let bound = counters(&row, &layout, "warehouse").unwrap();
    assert_eq!(
        bound.identity,
        NativeQueryIdentity { query_id: digest.into(), qualifiers: [("schema".into(), "warehouse".into())].into() }
    );
    let observed =
        bound.totals.iter().map(|total| (total.key.clone(), total.unit, total.total.clone())).collect::<Vec<_>>();
    use RuntimeMetricKey::{
        Duration, Errors, Executions, SortMergePasses, TemporaryDiskTables, TemporaryTables, Warnings,
    };
    use RuntimeMetricUnit::{Count, Picoseconds};
    assert_eq!(
        observed,
        [
            (Executions, Count, MeasurementValue::count(17)),
            (Duration, Picoseconds, MeasurementValue::count(200)),
            (Errors, Count, MeasurementValue::count(9_007_199_254_740_993)),
            (Warnings, Count, MeasurementValue::count(0)),
            (TemporaryTables, Count, MeasurementValue::count(u64::MAX)),
            (TemporaryDiskTables, Count, MeasurementValue::count(0)),
            (SortMergePasses, Count, MeasurementValue::count(9_007_199_254_740_993)),
        ]
    );
    assert_eq!(bound.member, None);
    assert_eq!(bound.scope, MeasurementScope::Database);
    assert_eq!(bound.reset, ResetMarker::Unknown);
    let outcomes = bound.outcomes(None::<()>).unwrap();
    assert_eq!(outcomes.errors, Some(culprit_model::Counter::new(9_007_199_254_740_993)));
    assert_eq!(outcomes.warnings, Some(culprit_model::Counter::new(0)));
}

/// MySQL 9.7 writes a word in front of a statement that a client prepared. A digest has no values, but nobody here relies on it.
#[test]
fn the_sql_of_a_prepared_statement_is_the_statement_and_its_values_are_hidden_behind_every_word() {
    let text = |sql: &str| {
        let row = Rec::from_values(vec![
            ("digest", "0123456789abcdef0123456789abcdef".into()),
            ("schema_name", "shop".into()),
            ("source_text_bytes", Value::UInt(sql.len() as u64)),
            ("sql_text", sql.into()),
        ]);
        let definition = definition(&row, "shop", 1_024, culprit_mysql_portable::PROFILE.grammar()).unwrap();
        definition.sql.whole_text().unwrap().to_owned()
    };
    let statement = "SELECT `id` FROM `orders` WHERE `customer` = 'Mary'";
    let shown = text(statement);
    assert!(shown.contains("`customer`") && !shown.contains("Mary"), "{shown}");
    assert_eq!(text(&format!("EXECUTE {statement}")), shown);
    for word in ["PREPARE", "DEALLOCATE"] {
        assert_eq!(text(&format!("{word} {statement}")), format!("{word} {shown}"));
    }
}
