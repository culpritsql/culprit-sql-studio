use super::fixture::{compilation_row, definition_row, runtime_row, summary_row};
use crate::query_store::fragment::QueryStoreFragment;
use crate::query_store::reads::reader::Reader;
use crate::query_store::reads::{definitions, runtime, waits};
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadError;
use crate::session::scripted::FakeRead;
use crate::sql_parameter::SqlParameter;
use culprit_model::Counter;
use culprit_model::runtime_measurement::{RuntimeMetricKey, RuntimeMetricUnit, StatementReferences};
use culprit_protocol::{CollectionStop, SourceShutdown, TelemetryStream};

mod decode;

#[tokio::test]
async fn raw_fragments_and_database_aggregates_preserve_native_units_and_exact_counts() {
    let mut reader = Reader::new(FakeRead::new(vec![
        Ok(vec![NativeRow::of(&[
            ("engine_edition", Val::Int(3)),
            ("tempdb", Val::Int(0)),
            ("replicas", Val::Int(1)),
            ("no_secondary", Val::Int(0)),
            ("actual_state_desc", Val::Text("READ_CAPTURE_SECONDARY".into())),
            ("log_bytes", Val::Int(0)),
            ("waits", Val::Int(1)),
            ("variants", Val::Int(1)),
            ("page_server_read_availability", Val::Int(0)),
        ])]),
        Ok(vec![crate::query_store::reads::replicas::fixture::row(7, 2, None)]),
        Ok(vec![crate::query_store::reads::window_sql::fixture::row()]),
        Ok(vec![replace(&summary_row(), &[("replica_group_id", Val::Int(7))])]),
    ]));
    let summary = reader.summary(60).await.unwrap().remove(0);
    let records = [runtime_row(1000), runtime_row(3000)].map(|row| {
        crate::query_store::reads::fixture::record(&row, TelemetryStream::QueryRuntime, StatementReferences::default())
            .unwrap()
    });
    let duration = records
        .iter()
        .map(|record| match record {
            QueryStoreFragment::QueryRuntime(row) => {
                row.metric(&RuntimeMetricKey::Duration).unwrap().average.unwrap() * row.executions.get() as f64
            }
            _ => panic!("runtime"),
        })
        .sum::<f64>();
    assert_eq!(summary.moments.duration_us, duration);
    assert_eq!(runtime::milliseconds(duration), 4.0);
    assert_eq!(summary.moments.executions, 2);
    assert_eq!(summary.population, crate::query_store::reads::replicas::Population::ReplicaGroup(7));
    assert_eq!(summary.moments.tempdb_pages, None);
    assert_eq!(summary.first_seen, culprit_model::UtcInstant::parse("2020-01-01T06:00:00.1533333Z").ok());
    let exact = 9_007_199_254_740_993i64;
    let exact = replace(&runtime_row(1000), &[("count_executions", Val::Int(exact))]);
    let QueryStoreFragment::QueryRuntime(row) = crate::query_store::reads::fixture::record(
        &exact,
        TelemetryStream::QueryRuntime,
        StatementReferences::default(),
    )
    .unwrap() else {
        panic!("runtime")
    };
    assert_eq!(row.executions, Counter::new(9_007_199_254_740_993));
    assert_eq!(row.key.native.qualifiers["execution_type"], "3");
    assert_eq!(row.key.native.qualifiers["replica_group_id"], "7");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
#[test]
fn unknown_and_invalid_native_fields_never_become_measured_zero() {
    assert!(runtime::PlanSummary::decode(&replace(&summary_row(), &[("duration_us", Val::Null)])).is_err());
    assert!(runtime::PlanSummary::decode(&replace(&summary_row(), &[("duration_us", Val::Float(f64::NAN))])).is_err());
    assert!(
        crate::query_store::reads::fixture::record(
            &replace(&runtime_row(1000), &[("avg_cpu_time", Val::Text("0".into()))]),
            TelemetryStream::QueryRuntime,
            StatementReferences::default()
        )
        .is_err()
    );
}
#[tokio::test]
async fn missing_or_changed_definition_identity_cannot_supply_text_for_a_different_query() {
    let sql = "SELECT 1";
    let mut reader = Reader::new(FakeRead::new(vec![
        Ok(vec![NativeRow::of(&[("id", Val::Int(3)), ("source_bytes", Val::Int(16))])]),
        Ok(vec![replace(&definition_row(sql), &[("query_id", Val::Int(4))])]),
    ]));
    let error = reader.definitions(&["3".into()], definitions::Kind::Query, 1024).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
}
#[tokio::test]
async fn source_budget_and_cancellation_errors_are_not_retried_as_schema_fallbacks() {
    let mut reader = Reader::new(FakeRead::new(vec![
        Ok(vec![NativeRow::of(&[
            ("engine_edition", Val::Int(3)),
            ("tempdb", Val::Int(1)),
            ("replicas", Val::Int(0)),
            ("no_secondary", Val::Int(0)),
            ("actual_state_desc", Val::Text("READ_WRITE".into())),
            ("log_bytes", Val::Int(0)),
            ("waits", Val::Int(1)),
            ("variants", Val::Int(1)),
            ("page_server_read_availability", Val::Int(0)),
        ])]),
        Err(ReadError::Stopped(CollectionStop::TimedOut)),
    ]));
    let error = reader.summary(60).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let SqlParameter::Text(ids) = crate::query_store::reads::reader::ids_parameter(&["3".into(), "4".into()]).unwrap()
    else {
        panic!("XML selectors")
    };
    assert_eq!(ids, "<ids><id id=\"3\"/><id id=\"4\"/></ids>");
    assert!(crate::query_store::reads::reader::ids_parameter(&["3);DROP TABLE x".into()]).is_err());
}

#[test]
fn negative_native_wait_totals_are_rejected_instead_of_wrapping_into_a_large_measurement() {
    let row = NativeRow::of(&[
        ("replica_group_id", Val::Null),
        ("wait_category", Val::Int(3)),
        ("wait_category_desc", Val::Text("Lock".into())),
        ("wait_ms", Val::Int(-1)),
    ]);
    assert!(waits::Summary::decode(&row, false).is_err());
}

#[test]
fn optional_runtime_costs_preserve_nulls_and_reject_invalid_values() {
    let QueryStoreFragment::QueryRuntime(record) = crate::query_store::reads::fixture::record(
        &runtime_row(1000),
        TelemetryStream::QueryRuntime,
        StatementReferences::default(),
    )
    .unwrap() else {
        panic!("runtime")
    };
    assert_eq!(record.metric(&RuntimeMetricKey::Rows).and_then(|metric| metric.average), Some(1.0));
    assert_eq!(record.metric(&RuntimeMetricKey::PeakMemory).unwrap().average, None);
    assert_eq!(record.metric(&RuntimeMetricKey::LogBytes).unwrap().average, None);
    let with_peak = replace(&runtime_row(1000), &[("avg_query_max_used_memory", Val::Float(19.5))]);
    let QueryStoreFragment::QueryRuntime(record) = crate::query_store::reads::fixture::record(
        &with_peak,
        TelemetryStream::QueryRuntime,
        StatementReferences::default(),
    )
    .unwrap() else {
        panic!("runtime")
    };
    let peak = record.metric(&RuntimeMetricKey::PeakMemory).unwrap();
    assert_eq!(peak.average, Some(19.5));
    assert_eq!(peak.unit, RuntimeMetricUnit::Pages { bytes_per_page: 8192 });
    for (column, key, value) in [
        ("avg_tempdb_space_used", RuntimeMetricKey::TemporaryStorage, -1.0),
        ("avg_dop", RuntimeMetricKey::Parallelism, f64::INFINITY),
    ] {
        let row = replace(&runtime_row(1000), &[(column, Val::Float(value))]);
        let QueryStoreFragment::QueryRuntime(record) = crate::query_store::reads::fixture::record(
            &row,
            TelemetryStream::QueryRuntime,
            StatementReferences::default(),
        )
        .unwrap() else {
            panic!("runtime")
        };
        assert_eq!(record.metric(&key).unwrap().average, None);
        assert_eq!(record.metric(&RuntimeMetricKey::Duration).unwrap().average, Some(1000.0));
    }
}

#[test]
fn compilation_lifetime_is_exact_and_never_borrows_the_runtime_window() {
    let native = crate::query_store::compilation::Compilation::decode(&compilation_row()).unwrap();
    let exported = native.observation(&culprit_protocol::QueryIdGeneration::InTarget);
    assert_eq!(exported.compilations, Counter::new(9_007_199_254_740_993));
    assert_eq!(exported.average_duration_us, 1500.5);
    assert_eq!(exported.memory, native.memory);
    assert_eq!(native.history(1).memory, exported.memory);
    assert_eq!(native.history(0).memory, exported.memory, "changing a runtime window does not change compile memory");
    assert_eq!(exported.memory.unwrap().average_kb, Some(4096.5));
    assert_eq!(exported.memory.unwrap().last_kb, Some(8192.0));
    assert_eq!(exported.memory.unwrap().maximum_kb, Some(16384.0));
    assert_eq!(exported.first_compile_at().unwrap(), "2020-01-01T06:00:00.153333300Z");
    assert_eq!(
        exported.identity, native.identity,
        "the archive must retain the same identity used for scan SQL attachment"
    );
    assert_eq!(native.total_ms(), native.avg_duration_us * native.count as f64 / 1000.0);
    assert!(native.within_window(1));
    let skewed = crate::query_store::compilation::Compilation::decode(&replace(
        &compilation_row(),
        &[("compiling_s", Val::Int(-1))],
    ))
    .unwrap();
    assert!(skewed.observation(&culprit_protocol::QueryIdGeneration::InTarget).is_valid());
    assert!(!skewed.within_window(60), "a future initial compile cannot establish in-window totals");
    for (column, value) in [
        ("count_compiles", Val::Null),
        ("count_compiles", Val::Int(-1)),
        ("avg_compile_duration", Val::Float(f64::NAN)),
        ("avg_compile_memory_kb", Val::Float(f64::NAN)),
        ("last_compile_memory_kb", Val::Int(-1)),
        ("max_compile_memory_kb", Val::Float(f64::INFINITY)),
        ("query_initial_compile_at", Val::Text("2020-01-01T06:00:00".into())),
        ("context_settings_id", Val::Null),
        ("query_hash", Val::Null),
    ] {
        assert!(
            crate::query_store::compilation::Compilation::decode(&replace(&compilation_row(), &[(column, value)]))
                .is_err()
        );
    }
    let unavailable = crate::query_store::compilation::Compilation::decode(&replace(
        &compilation_row(),
        &[
            ("avg_compile_memory_kb", Val::Null),
            ("last_compile_memory_kb", Val::Null),
            ("max_compile_memory_kb", Val::Null),
        ],
    ))
    .unwrap();
    assert_eq!(unavailable.memory, None, "unavailable native memory is not a zero allocation");
}

#[test]
fn compilation_export_keeps_the_exact_definition_identity_and_distinguishes_reused_query_ids() {
    let native = compilation_row();
    let query = replace(
        &definition_row("SELECT payload FROM dbo.items"),
        &[("query_initial_compile_at", Val::Text("2020-01-01T06:00:00.1533333Z".into()))],
    );
    let identity = crate::query_store::identity::query_identity(&query).unwrap();
    let original = crate::query_store::compilation::Compilation::decode(&native)
        .unwrap()
        .observation(&culprit_protocol::QueryIdGeneration::InTarget);
    assert_eq!(original.identity, identity, "scan and collected facts must authorize the same native SQL association");
    for (column, value) in [
        ("context_settings_id", Val::Int(6)),
        ("object_id", Val::Int(1999)),
        ("query_hash", Val::Text("FEDCBA9876543210".into())),
        ("query_initial_compile_at", Val::Text("2020-01-01T06:00:01Z".into())),
    ] {
        let changed = crate::query_store::compilation::Compilation::decode(&replace(&native, &[(column, value)]))
            .unwrap()
            .observation(&culprit_protocol::QueryIdGeneration::InTarget);
        assert!(changed.is_valid());
        assert_eq!(changed.identity.query_id, original.identity.query_id);
        assert_ne!(changed.identity, identity, "{column} cannot attach the earlier SQL");
        assert_ne!(changed.key().unwrap(), original.key().unwrap());
    }
}

#[test]
fn native_definition_times_are_canonical_before_interactive_or_export_consumers_see_them() {
    let first = definition_row("SELECT 1");
    let equivalent = replace(&first, &[("query_initial_compile_at", Val::Text("2020-01-01T08:00:00+02:00".into()))]);
    assert_eq!(
        crate::query_store::identity::query_identity(&first).unwrap(),
        crate::query_store::identity::query_identity(&equivalent).unwrap()
    );
    let malformed = replace(&first, &[("query_initial_compile_at", Val::Text("not-a-time".into()))]);
    assert!(crate::query_store::identity::query_identity(&malformed).is_err());
}

#[tokio::test]
async fn stored_plan_checks_close_even_after_a_native_error() {
    for shutdown in [SourceShutdown::Quiescent, SourceShutdown::Unconfirmed] {
        let mut io = FakeRead::new(vec![Err(ReadError::Stopped(CollectionStop::TimedOut))]);
        io.shutdown = shutdown;
        let request = definitions::StoredPlan::new("3", "4").unwrap();
        let error = request.read(Reader::new(io)).await.err().unwrap();
        let expected = if shutdown == SourceShutdown::Quiescent {
            CollectionStop::TimedOut
        } else {
            CollectionStop::CancellationUnconfirmed
        };
        assert_eq!(CollectionStop::from_error(&error), expected);
    }
}
