use crate::query_store::compilation::{Compilation, MssqlCompilationStage, SYNAPSE_STAGE_TIMING_SENTINELS, columns};
use crate::query_store::reads::costs::{
    HEAVIEST_COMPILATIONS, RECORDED_COMPILATIONS, compilation_snapshot_sql, compilation_sql, heaviest_compilations_sql,
};
use crate::query_store::reads::fixture::compilation_row;
use crate::row::{NativeRow, Val, replace};
use culprit_model::Counter;

#[test]
fn shared_projection_changes_only_columns_not_native_membership_caps_or_tagging() {
    let columns = columns();
    assert_eq!(columns.matches(SYNAPSE_STAGE_TIMING_SENTINELS).count(), 6);
    for preserved in ["q.last_compile_duration", "q.avg_optimize_duration,q.last_optimize_duration"] {
        assert!(columns.contains(preserved));
    }
    for (name, kind) in [
        ("avg_bind_duration", "float"),
        ("last_bind_duration", "bigint"),
        ("avg_bind_cpu_time", "float"),
        ("last_bind_cpu_time", "bigint"),
        ("avg_optimize_cpu_time", "float"),
        ("last_optimize_cpu_time", "bigint"),
    ] {
        assert!(columns.contains(&format!(
            "CASE WHEN {SYNAPSE_STAGE_TIMING_SENTINELS} THEN CAST(NULL AS {kind}) ELSE q.{name} END AS {name}"
        )));
    }
    let selected = compilation_sql();
    let retained = compilation_snapshot_sql();
    assert!(selected.contains(&columns) && retained.contains(&columns));
    assert!(selected.contains("WHERE q.query_id IN(SELECT query_id FROM @wanted)"), "{selected}");
    assert_eq!(selected.matches("@ids.nodes('/ids/id')").count(), 1, "{selected}");
    for sql in [selected, retained] {
        assert!(sql.contains("/* culprit */") && sql.contains("OPTION(MAXDOP 1"));
        assert_eq!(sql.matches("FROM sys.query_store_query q").count(), 1);
        assert!(!sql.contains("sys.query_store_runtime_stats") && !sql.contains("CROSS JOIN"));
    }
}

#[test]
fn the_statement_after_a_compile_wait_has_its_number_of_rows_in_the_text() {
    let sql = heaviest_compilations_sql();
    assert!(sql.starts_with("SELECT /* culprit */ TOP (21) "), "{sql}");
    assert_eq!(HEAVIEST_COMPILATIONS, 20);
    assert!(!sql.contains('@'), "a parameter makes SQL Server sort the whole hour: {sql}");
    assert!(sql.contains(&columns()));
    assert!(sql.ends_with(
        "FROM sys.query_store_query q\nWHERE q.last_compile_start_time>=DATEADD(hour,-1,SYSDATETIMEOFFSET())\n\
         ORDER BY q.last_compile_memory_kb DESC, q.query_id\nOPTION(MAXDOP 1)"
    ));
}

/// With a nested loop, SQL Server looks through its newest entries again for every row.
#[test]
fn an_export_reads_the_queries_in_the_order_of_their_numbers() {
    let sql = compilation_snapshot_sql();
    assert!(sql.starts_with("SELECT /* culprit */ TOP (257) "), "{sql}");
    assert_eq!(RECORDED_COMPILATIONS, 256);
    assert!(!sql.contains('@'), "{sql}");
    let picked = "FROM sys.query_store_query q\nWHERE q.query_id IN(SELECT TOP (257) i.query_id \
                  FROM sys.query_store_query i ORDER BY i.query_id)\n";
    assert!(sql.contains(picked), "{sql}");
    assert!(sql.ends_with(")\nORDER BY q.query_id\nOPTION(MAXDOP 1,MERGE JOIN,HASH JOIN)"), "{sql}");
}

#[test]
fn decoder_keeps_last_bigints_exact_and_never_derives_total_cpu_from_phases() {
    let row = replace(
        &compilation_row(),
        &[
            ("last_compile_duration", Val::Int(9_007_199_254_740_993)),
            ("last_bind_cpu_time", Val::Int(i64::MAX)),
            ("avg_optimize_cpu_time", Val::Float(0.0)),
        ],
    );
    let native = Compilation::decode(&row).unwrap();
    let observation = native.observation(&culprit_protocol::QueryIdGeneration::InTarget);
    assert_eq!(observation.timings.last_duration_us, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(observation.timings.binding.last_cpu_us, Some(Counter::new(i64::MAX as u64)));
    assert_eq!(observation.timings.optimization.average_cpu_us, Some(0.0));
    assert_eq!(observation.timings.binding.average_duration_us, Some(250.5));
    assert!(observation.is_valid());
    assert!(observation.key().is_ok());
    let json = serde_json::to_value(&observation).unwrap();
    assert_eq!(json["timings"]["last_duration_us"], "9007199254740993");
    assert!(json.get("total_compile_cpu_us").is_none());
    assert_eq!(
        native.history(60).total_ms,
        native.history(1).total_ms,
        "stage data does not move compilation into the runtime window"
    );
}

#[test]
fn unavailable_stages_do_not_replace_real_zero_or_discard_independent_supported_durations() {
    let fields = [
        "avg_bind_duration",
        "last_bind_duration",
        "avg_bind_cpu_time",
        "last_bind_cpu_time",
        "avg_optimize_cpu_time",
        "last_optimize_cpu_time",
    ];
    let row = replace(&compilation_row(), &fields.map(|key| (key, Val::Null)));
    let native = Compilation::decode(&row).unwrap().observation(&culprit_protocol::QueryIdGeneration::InTarget);
    assert_eq!(native.timings.binding, MssqlCompilationStage::default());
    assert_eq!(native.timings.optimization.average_cpu_us, None);
    assert_eq!(native.timings.optimization.last_cpu_us, None);
    assert_eq!(native.timings.optimization.average_duration_us, Some(1000.25));
    assert_eq!(native.timings.last_duration_us, Some(Counter::new(4300)));
    for (field, value) in [("avg_bind_duration", Val::Float(0.0)), ("last_bind_cpu_time", Val::Int(0))] {
        let observed = Compilation::decode(&replace(&row, &[(field, value)]))
            .unwrap()
            .observation(&culprit_protocol::QueryIdGeneration::InTarget);
        assert!(observed.is_valid());
        assert!(
            observed.timings.binding.average_duration_us == Some(0.0)
                || observed.timings.binding.last_cpu_us == Some(Counter::new(0))
        );
    }
}

#[test]
fn malformed_or_missing_native_values_fail_closed_without_numeric_coercion() {
    for (field, value) in [
        ("last_compile_duration", Val::Int(-1)),
        ("last_bind_duration", Val::Float(1.0)),
        ("last_bind_cpu_time", Val::Text("9007199254740993".into())),
        ("avg_bind_cpu_time", Val::Float(f64::NAN)),
        ("avg_optimize_cpu_time", Val::Float(f64::INFINITY)),
        ("avg_optimize_duration", Val::Float(-0.5)),
        ("last_optimize_duration", Val::Bool(false)),
    ] {
        assert!(Compilation::decode(&replace(&compilation_row(), &[(field, value)])).is_err(), "{field}");
    }
    let original = compilation_row();
    let fields = original
        .columns()
        .filter(|(name, _)| *name != "last_compile_duration")
        .map(|(name, value)| (name, value.clone()))
        .collect::<Vec<_>>();
    assert!(
        Compilation::decode(&NativeRow::of(&fields)).is_err(),
        "absent declared projection column is not native NULL"
    );
}
