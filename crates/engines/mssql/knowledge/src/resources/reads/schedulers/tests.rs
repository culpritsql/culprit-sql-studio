use super::fixture::{fixture_columns, schedulers_row as row};
use super::*;
use crate::resources::native_fields::{MssqlNativeFieldKind, MssqlNativeFieldValue};
use crate::resources::schedulers::MssqlSchedulerPoint;
use crate::row::{NativeRow, Val, replace};
use crate::session::SqlServerSession;
use crate::session::scripted::{FakeRead, refusal};
use culprit_model::native_counters::{CounterNature, CounterUnit, MeasurementValue, NativeCounterSample};
use culprit_model::{ErrorCode, MeasurementScope, ResetMarker};
use culprit_protocol::SourceShutdown;

const IDENTITY_COLUMN: &str = "scheduler_id";

fn counter<'a>(sample: &'a NativeCounterSet, name: &str) -> &'a NativeCounterSample {
    sample.counters.iter().find(|counter| counter.key == name).unwrap()
}
fn metadata_without(names: &[&str]) -> Vec<NativeRow> {
    fixture_columns().into_iter().filter(|row| !names.contains(&row.string("name").as_str())).collect()
}

#[tokio::test]
async fn scheduler_facts_preserve_native_identity_shared_scope_and_exact_counting_units() {
    let mut reader = FakeRead::new(vec![Ok(fixture_columns()), Ok(vec![row()])]);
    let samples = read(&mut reader, 10).await.unwrap();
    assert_eq!(samples.len(), 1);
    let sample = &samples[0];
    assert!(sample.is_valid());
    assert_eq!(sample.identity.id, "0");
    assert_eq!(sample.identity.qualifiers["native_object"], NATIVE_OBJECT);
    assert_eq!(sample.scope, MeasurementScope::Server);
    assert_eq!(sample.properties["status"], "VISIBLE ONLINE");
    assert_eq!(sample.properties["parent_node_id"], "3");
    assert_eq!(sample.properties["cpu_id"], "6");
    assert_eq!(counter(sample, "work_queue_count").value, MeasurementValue::count(9_007_199_254_740_993));
    assert_eq!(counter(sample, "pending_disk_io_count").value, MeasurementValue::count(0));
    assert_eq!(counter(sample, "runnable_tasks_count").nature, CounterNature::Gauge);
    assert_eq!(counter(sample, "runnable_tasks_count").unit, CounterUnit::Count);
    assert_eq!(counter(sample, "total_cpu_usage_ms").nature, CounterNature::Cumulative);
    assert_eq!(counter(sample, "total_cpu_usage_ms").unit, CounterUnit::Milliseconds);
    assert_eq!(counter(sample, "yield_count").nature, CounterNature::Unknown);
    assert_eq!(counter(sample, "yield_count").unit, CounterUnit::Unknown);
    assert!(
        sample
            .counters
            .iter()
            .all(|counter| counter.scope == MeasurementScope::Server && counter.reset == ResetMarker::Unknown)
    );
    assert!(!sample.properties.contains_key("failed_to_create_worker"));
    assert_eq!(sample.properties["native_null_columns"], "[\"failed_to_create_worker\"]");
    assert!(!sample.properties.contains_key("query_id"));
    assert_eq!(reader.calls.len(), 2);
    assert_eq!(reader.calls[1].limit, 11);
    assert!(reader.calls.iter().all(|call| call.sql.contains("/* culprit */")
        && call.sql.contains("TOP (@P1)")
        && call.sql.contains("MAXDOP 1")));
    assert!(!reader.calls[1].sql.contains("sys.dm_exec_sessions"));
    assert!(!reader.calls[1].sql.contains("quantum_length_us"));
    assert!(!reader.calls[1].sql.contains("total_cpu_idle_capped_ms"));
}

#[tokio::test]
async fn schedulers_are_ordered_by_their_number_here_and_not_on_the_server() {
    let numbered = |id: i64| replace(&row(), &[(IDENTITY_COLUMN, Val::Int(id))]);
    let mut reader = FakeRead::new(vec![Ok(fixture_columns()), Ok(vec![numbered(10), numbered(2), numbered(0)])]);
    let samples = read(&mut reader, 10).await.unwrap();
    assert_eq!(samples.iter().map(|sample| sample.identity.id.as_str()).collect::<Vec<_>>(), ["0", "2", "10"]);
    assert!(reader.calls.iter().all(|call| !call.sql.contains("ORDER BY")));
}

#[tokio::test]
async fn missing_versioned_columns_and_native_nulls_stay_unknown_without_hiding_measured_zero() {
    let absent = ["total_cpu_usage_ms", "ideal_workers_limit"];
    let sample = replace(
        &row(),
        &[
            ("total_cpu_usage_ms", Val::Null),
            ("ideal_workers_limit", Val::Null),
            ("current_tasks_count", Val::Null),
            ("failed_to_create_worker", Val::Bool(false)),
        ],
    );
    let mut reader = FakeRead::new(vec![Ok(metadata_without(&absent)), Ok(vec![sample])]);
    let sample = read(&mut reader, 10).await.unwrap().remove(0);
    assert!(
        sample
            .counters
            .iter()
            .all(|counter| !absent.contains(&counter.native_name.as_str())
                && counter.native_name != "current_tasks_count")
    );
    assert_eq!(sample.properties["unavailable_columns"], "[\"total_cpu_usage_ms\",\"ideal_workers_limit\"]");
    assert_eq!(sample.properties["native_null_columns"], "[\"current_tasks_count\"]");
    assert_eq!(sample.properties["failed_to_create_worker"], "0");
    assert!(reader.calls[1].sql.contains("CAST(NULL AS bigint) AS [total_cpu_usage_ms]"));
    assert!(reader.calls[1].sql.contains("CAST(NULL AS bigint) AS [ideal_workers_limit]"));
}

#[tokio::test]
async fn scheduler_state_and_counts_do_not_change_identity_or_turn_shared_internal_work_into_application_ownership() {
    let states = [("VISIBLE OFFLINE", false), ("HIDDEN ONLINE", true), ("HIDDEN OFFLINE", false), ("HOT_ADDED", true)];
    let mut original = None;
    for (status, online) in states {
        let sample = replace(
            &row(),
            &[
                ("status", Val::Text(status.into())),
                ("is_online", Val::Bool(online)),
                ("runnable_tasks_count", Val::Int(0)),
                ("failed_to_create_worker", Val::Bool(true)),
            ],
        );
        let mut reader = FakeRead::new(vec![Ok(fixture_columns()), Ok(vec![sample])]);
        let sample = read(&mut reader, 10).await.unwrap().remove(0);
        assert_eq!(sample.properties["status"], status);
        assert_eq!(sample.properties["is_online"], u8::from(online).to_string());
        assert_eq!(sample.properties["failed_to_create_worker"], "1");
        if let Some(before) = &original {
            assert_eq!(sample.key().unwrap(), *before);
        } else {
            original = Some(sample.key().unwrap());
        }
        assert!(!sample.properties.contains_key("database_id"));
    }
}

#[tokio::test]
async fn metadata_failures_duplicates_and_missing_required_scope_stop_before_the_statistics_query() {
    let mut duplicate = fixture_columns();
    duplicate[0] = duplicate[1].clone();
    for metadata in [vec![], metadata_without(&[IDENTITY_COLUMN]), duplicate] {
        let mut reader = FakeRead::new(vec![Ok(metadata)]);
        assert!(read(&mut reader, 10).await.is_err());
        assert_eq!(reader.calls.len(), 1);
    }
    let mut reader = FakeRead::new(vec![Err(ReadError::Stopped(CollectionStop::TimedOut))]);
    assert_eq!(CollectionStop::from_error(&read(&mut reader, 10).await.unwrap_err()), CollectionStop::TimedOut);
    assert_eq!(reader.calls.len(), 1);
}

#[tokio::test]
async fn overflow_empty_duplicate_or_invalid_statistics_never_return_partial_counts() {
    for statistics in [
        vec![],
        vec![row(), row()],
        vec![row(), replace(&row(), &[(IDENTITY_COLUMN, Val::Int(1)), ("active_workers_count", Val::Int(-1))])],
        vec![replace(&row(), &[("work_queue_count", Val::Float(1.0))])],
        vec![replace(&row(), &[("is_online", Val::Int(2))])],
        vec![replace(&row(), &[(IDENTITY_COLUMN, Val::Null)])],
    ] {
        let mut reader = FakeRead::new(vec![Ok(fixture_columns()), Ok(statistics)]);
        assert!(read(&mut reader, 10).await.is_err());
        assert_eq!(reader.calls.len(), 2);
    }
    let mut reader =
        FakeRead::new(vec![Ok(fixture_columns()), Ok(vec![row(), replace(&row(), &[(IDENTITY_COLUMN, Val::Int(1))])])]);
    assert_eq!(CollectionStop::from_error(&read(&mut reader, 1).await.unwrap_err()), CollectionStop::RowLimit);
    assert_eq!(reader.calls[1].limit, 2);
    let mut reader = FakeRead::new(vec![]);
    assert!(read(&mut reader, 0).await.is_err());
    assert!(reader.calls.is_empty());
}

#[tokio::test]
async fn permission_and_transport_errors_do_not_authorize_a_fallback_or_claim_native_shutdown() {
    for failure in [
        refusal(ErrorCode::PermissionDenied, 300),
        ReadError::Stopped(CollectionStop::TimedOut),
        ReadError::Stopped(CollectionStop::CancellationUnconfirmed),
    ] {
        let stopped = match &failure {
            ReadError::Stopped(reason) => Some(*reason),
            ReadError::Source(_) => None,
        };
        let mut reader = FakeRead::new(vec![Ok(fixture_columns()), Err(failure)]);
        let error = read(&mut reader, 10).await.unwrap_err();
        if let Some(stopped) = stopped {
            assert_eq!(CollectionStop::from_error(&error), stopped);
        } else {
            assert_eq!(error.code, ErrorCode::PermissionDenied);
        }
        assert_eq!(reader.calls.len(), 2);
        assert_eq!(reader.closed, 0, "the borrower must not close or return an unconfirmed reader to a pool");
    }
}

#[tokio::test]
async fn retiring_either_read_leaves_the_existing_owner_responsible_for_confirmed_shutdown() {
    use std::time::Duration;
    for pause in [1, 2] {
        for shutdown in [SourceShutdown::Quiescent, SourceShutdown::Unconfirmed] {
            let mut reader = FakeRead::new(vec![Ok(fixture_columns())]).pause_on_query(pause);
            reader.shutdown = shutdown;
            {
                let work = read(&mut reader, 10);
                tokio::pin!(work);
                assert!(tokio::time::timeout(Duration::from_millis(5), &mut work).await.is_err());
            }
            assert_eq!(reader.calls.len(), pause);
            assert_eq!(reader.closed, 0);
            assert_eq!(reader.close().await, shutdown);
            assert_eq!(reader.closed, 1);
        }
    }
}

#[tokio::test]
async fn canonical_scheduler_contract_accepts_actual_decoder_fields_nulls_and_unavailable_columns() {
    for missing in [vec![], vec!["total_cpu_usage_ms", "ideal_workers_limit"]] {
        let mut raw = row();
        if !missing.is_empty() {
            raw = replace(&raw, &[("total_cpu_usage_ms", Val::Null), ("ideal_workers_limit", Val::Null)]);
        }
        let mut reader = FakeRead::new(vec![Ok(metadata_without(&missing)), Ok(vec![raw])]);
        let samples = read(&mut reader, 10).await.unwrap();
        let point = MssqlSchedulerPoint::from_sample(&samples[0]).unwrap();
        assert_eq!(point.scheduler_id(), "0");
        for field in MSSQL_SCHEDULER_FIELDS {
            match point.field(field).unwrap() {
                MssqlNativeFieldValue::ColumnUnavailable => assert!(missing.contains(&field.name)),
                MssqlNativeFieldValue::NativeNull => assert_eq!(field.name, "failed_to_create_worker"),
                MssqlNativeFieldValue::Observed(_) | MssqlNativeFieldValue::Counter(_) => {
                    assert!(!missing.contains(&field.name))
                }
                MssqlNativeFieldValue::Unqualified { native_value, required_global_trace_flag } => {
                    assert!(matches!(field.kind, MssqlNativeFieldKind::UnqualifiedCounter { .. }));
                    assert_eq!(native_value, "0");
                    assert_eq!(required_global_trace_flag, 8134);
                }
            }
        }
        assert_eq!(reader.calls.len(), 2);
    }
}

#[tokio::test]
async fn sql2019_2022_and_2025_layouts_share_two_bounded_reads_and_no_instrumentation_command() {
    for major in [15, 16, 17] {
        let missing = MSSQL_SCHEDULER_FIELDS
            .iter()
            .filter(|field| field.introduced_in.is_some_and(|since| since > major))
            .map(|field| field.name)
            .collect::<Vec<_>>();
        let mut raw = row();
        let replacements = missing.iter().map(|name| (*name, Val::Null)).collect::<Vec<_>>();
        raw = replace(&raw, &replacements);
        let mut reader = FakeRead::new(vec![Ok(metadata_without(&missing)), Ok(vec![raw])]);
        let samples = read(&mut reader, 10).await.unwrap();
        let point = MssqlSchedulerPoint::from_sample(&samples[0]).unwrap();
        for field in MSSQL_SCHEDULER_FIELDS.iter().filter(|field| field.introduced_in.is_some()) {
            if missing.contains(&field.name) {
                assert!(matches!(point.field(field).unwrap(), MssqlNativeFieldValue::ColumnUnavailable));
            } else if matches!(field.kind, MssqlNativeFieldKind::UnqualifiedCounter { .. }) {
                assert!(matches!(
                    point.field(field).unwrap(),
                    MssqlNativeFieldValue::Unqualified { native_value: "0", required_global_trace_flag: 8134 }
                ));
                assert!(!samples[0].counters.iter().any(|counter| counter.key == field.name));
            } else {
                assert!(matches!(
                    point.field(field).unwrap(),
                    MssqlNativeFieldValue::Observed(_) | MssqlNativeFieldValue::Counter(_)
                ));
            }
        }
        assert_eq!(reader.calls.len(), 2);
        assert_eq!(reader.calls[0].limit, 31, "the exact 30-field descriptor plus lookahead");
        assert!(reader.calls.iter().all(|call| !call.sql.contains("DBCC")
            && !call.sql.contains("TRACEON")
            && !call.sql.contains("TRACESTATUS")));
    }
}

#[tokio::test]
async fn modern_native_nulls_and_nonfinite_or_negative_values_never_become_observed_zero() {
    let fields = MSSQL_SCHEDULER_FIELDS
        .iter()
        .filter(|field| field.introduced_in.is_some())
        .map(|field| field.name)
        .collect::<Vec<_>>();
    let raw = replace(&row(), &fields.iter().map(|name| (*name, Val::Null)).collect::<Vec<_>>());
    let mut reader = FakeRead::new(vec![Ok(fixture_columns()), Ok(vec![raw])]);
    let samples = read(&mut reader, 10).await.unwrap();
    let point = MssqlSchedulerPoint::from_sample(&samples[0]).unwrap();
    for name in &fields {
        assert!(matches!(
            point.field(MSSQL_SCHEDULER_FIELDS.iter().find(|field| field.name == *name).unwrap()).unwrap(),
            MssqlNativeFieldValue::NativeNull
        ));
    }
    for name in fields {
        for invalid in [Val::Int(-1), Val::Float(f64::NAN), Val::Float(f64::INFINITY)] {
            let mut reader = FakeRead::new(vec![Ok(fixture_columns()), Ok(vec![replace(&row(), &[(name, invalid)])])]);
            assert!(read(&mut reader, 10).await.is_err(), "{name}");
        }
    }
}
