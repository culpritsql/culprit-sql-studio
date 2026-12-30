use super::*;
use culprit_model::Counter;
use culprit_model::ErrorCode;
use culprit_model::SourceState;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::catalog::reads::table_memory::TableMemory;
use culprit_mssql::operations::table_memory::{self, TableMemoryCoverage};
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};
use scripted::table_memory as rows;
fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: crate::mssql::selections::about::<TableMemory>(rows::selection()),
        budget: CollectionBudget::default(),
    }
}
fn replies() -> Replies {
    selected_object_replies(rows::target_row(), rows::row())
}

async fn single_page(source: &mut TelemetrySource) -> Vec<TelemetryRecord> {
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("table memory sample page")
    };
    assert!(next_cursor.is_none());
    records
}

#[tokio::test]
async fn original_local_factory_profile_retains_exact_kibibytes_known_role_and_eleven_reader_dispatches() {
    for writable in [true, false] {
        let mut data = replies();
        if !writable {
            for index in [2, 3, 5, 7, 10] {
                let row = data[index].as_ref().unwrap()[0].clone();
                data[index] = Ok(vec![replace(&row, &[("updateability", Val::Text("READ_ONLY".into()))])]);
            }
        }
        let (mut source, closed) = super::source(data, &request(), Some(1));
        let description = source.describe().await.unwrap();
        let records = single_page(source.as_mut()).await;
        let [TelemetryRecord::Operational(row)] = records.as_slice() else { panic!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::mssql::MssqlFact::MssqlTableMemory(point),
        )) = &row.body
        else {
            panic!()
        };
        assert!(table_memory::point_fits_source(point, &description));
        assert_eq!(point.allocated_table_kibibytes, Some(Counter::new(9_007_199_254_740_993)));
        assert_eq!(table_memory::recorded_context(&description).unwrap().database_writable, Some(writable));
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), 11);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(closed.close_count(), 1);
    }
}
#[tokio::test]
async fn missing_dmv_row_preserves_original_selected_header_without_synthetic_memory_zero() {
    let mut data = replies();
    data[5] = Ok(vec![replace(
        &rows::row(),
        &[
            ("row_present", Val::Int(0)),
            ("memory_allocated_for_table_kb", Val::Null),
            ("memory_used_by_table_kb", Val::Null),
            ("memory_allocated_for_indexes_kb", Val::Null),
            ("memory_used_by_indexes_kb", Val::Null),
        ],
    )]);
    let (mut source, _) = super::source(data, &request(), Some(1));
    let description = source.describe().await.unwrap();
    assert!(single_page(source.as_mut()).await.is_empty());
    let SourceObservation::Snapshot {
        snapshot,
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(crate::mssql::MssqlFact::TableMemoryScope {
                target, metadata, ..
            })),
        ..
    } = &description.observation
    else {
        panic!()
    };
    assert_eq!(target.as_ref(), &rows::selection());
    assert!(metadata.available());
    assert_eq!(snapshot.sources[0].state, SourceState::Empty);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 11);
    let _ = source.close().await;
}
#[tokio::test]
async fn unavailable_native_feature_permission_layout_or_disk_table_preserves_scope_and_skips_dmv_work() {
    for (name, value, state) in [
        ("dmv_permission", Val::Int(0), SourceState::Unavailable),
        ("dmv_permission", Val::Null, SourceState::Unavailable),
        ("table_visibility", Val::Int(0), SourceState::Unavailable),
        ("xtp_supported", Val::Int(0), SourceState::Unavailable),
        ("layout_available", Val::Int(0), SourceState::Unavailable),
        ("is_memory_optimized", Val::Int(0), SourceState::NotApplicable),
    ] {
        let mut data = replies();
        for index in [3, 7] {
            let row = data[index].as_ref().unwrap()[0].clone();
            data[index] = Ok(vec![replace(&row, &[(name, value.clone())])]);
        }
        data.drain(4..6);
        let (mut source, _) = super::source(data, &request(), Some(1));
        let description = source.describe().await.unwrap();
        assert!(single_page(source.as_mut()).await.is_empty());
        assert_eq!(description.observation.snapshot().unwrap().sources[0].state, state, "{name}");
        assert!(table_memory::recorded_context(&description).is_ok());
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), 9);
        let _ = source.close().await;
    }
}
#[tokio::test]
async fn native_before_a_frame_b_after_a_role_foreign_database_and_object_reuse_refuse() {
    for (name, value) in [
        ("updateability", Val::Text("READ_ONLY".into())),
        ("updateability", Val::Null),
        ("database_id", Val::Int(8)),
        ("object_id", Val::Int(101)),
        ("created_without_offset", Val::Text("2020-01-02T00:00:00.000".into())),
        ("modified_without_offset", Val::Text("2020-01-02T00:00:00.000".into())),
    ] {
        let mut data = replies();
        data[5] = Ok(vec![replace(&rows::row(), &[(name, value)])]);
        let (mut source, closed) = super::source(data, &request(), Some(1));
        assert!(source.describe().await.is_err(), "{name}");
        assert_eq!(source.query_count(), 6);
        let _ = source.close().await;
        assert_eq!(closed.close_count(), 1);
    }
}
#[tokio::test]
async fn final_native_member_process_database_object_or_role_change_withdraws_original_completion() {
    for change in ["object", "member", "process", "database", "role", "permission", "visibility"] {
        let mut data = replies();
        let index = match change {
            "object" | "permission" => 7,
            "member" => 8,
            "process" => 9,
            _ => 10,
        };
        let row = data[index].as_ref().unwrap()[0].clone();
        let (name, value) = match change {
            "object" => ("modified_without_offset", Val::Text("2020-01-02T00:00:00.000".into())),
            "permission" => ("dmv_permission", Val::Int(0)),
            "member" => ("process_id", Val::Int(43)),
            "process" => ("started_at_ticks", Val::Int(101)),
            "database" => ("database_guid", Val::Text("recreated".into())),
            "visibility" => ("database_wide", Val::Int(0)),
            _ => ("updateability", Val::Text("READ_ONLY".into())),
        };
        data[index] = Ok(vec![replace(&row, &[(name, value)])]);
        let (mut source, _) = super::source(data, &request(), Some(1));
        source.describe().await.unwrap();
        single_page(source.as_mut()).await;
        assert!(!matches!(source.finish().await, Ok(SourceCompletion::Verified)), "{change}");
        let _ = source.close().await;
    }
}
#[tokio::test]
async fn bounded_caller_setup_reservation_cancel_and_deadline_failures_never_start_later_work() {
    assert_eq!(capture_budgets::bounded("mssql.table-memory", &CollectionBudget::upper_limits()).max_queries, 12);
    assert_eq!(
        capture_budgets::after_setup(capture_budgets::bounded("mssql.table-memory", &CollectionBudget::upper_limits()))
            .unwrap()
            .max_queries,
        11
    );
    let mut one = request().budget;
    one.max_queries = 1;
    assert!(capture_budgets::after_setup(capture_budgets::bounded("mssql.table-memory", &one)).is_err());
    for stop in [
        CollectionStop::Cancelled,
        CollectionStop::TimedOut,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::QueryLimit,
    ] {
        let mut data = replies();
        data[5] = Err(ScriptError::Stopped(stop));
        let (mut source, closed) = super::source(data, &request(), Some(1));
        assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), stop);
        assert_eq!(source.query_count(), 6);
        let _ = source.close().await;
        assert_eq!(closed.close_count(), 1);
    }
    let mut request = request();
    request.budget.max_queries = 6;
    let (mut source, _) = super::source(replies(), &request, Some(1));
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), 5);
    let _ = source.close().await;
}
#[tokio::test]
async fn unknown_original_connection_and_oversized_encoded_capture_never_look_empty() {
    let (mut source, _) = super::source(replies(), &request(), None);
    assert!(source.describe().await.is_err());
    assert_eq!(source.query_count(), 3);
    let _ = source.close().await;
    let mut request = request();
    request.budget.page_bytes = 1024;
    request.budget.total_bytes = 1024;
    let (mut source, _) = super::source(replies(), &request, Some(1));
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::ByteLimit);
    let _ = source.close().await;
}

#[tokio::test]
async fn hidden_native_target_and_unsupported_platform_do_not_publish_a_zero_memory_header() {
    let mut data = replies();
    data[3] = Ok(vec![]);
    let (mut source, closed) = super::source(data, &request(), Some(1));
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceUnavailable);
    assert_eq!(source.query_count(), 4);
    let _ = source.close().await;
    assert_eq!(closed.close_count(), 1);
    let mut data = replies();
    let original = data[0].as_ref().unwrap()[0].clone();
    // SQL Server 2014 is the first one that keeps a table in memory.
    data[0] = Ok(vec![replace(&original, &[("major", Val::Text("11".into()))])]);
    let original = data[2].as_ref().unwrap()[0].clone();
    data[2] = Ok(vec![replace(&original, &[("major", Val::Int(11))])]);
    let (mut source, _) = super::source(data, &request(), Some(1));
    assert_eq!(source.describe().await.unwrap_err().code, ErrorCode::Unsupported);
    assert_eq!(source.query_count(), 3);
    let _ = source.close().await;
}
