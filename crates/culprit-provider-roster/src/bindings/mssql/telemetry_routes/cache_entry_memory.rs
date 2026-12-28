//! Composed SQL Server cache-entry-memory tests driven through the installed SQL Server binding.

use culprit_core::telemetry::NativeDataset;
use culprit_core::telemetry::SnapshotInput;
use culprit_model::Counter;
use culprit_mssql_portable::capture::MssqlDataset;

use super::*;
use crate::mssql::{EngineFact, MssqlFact};
use culprit_model::{coverage::SourceState, error_detail::CollectionStop};
use culprit_mssql::plan_cache::memory::CacheEntryMemoryFocus;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};
use culprit_read::ReadBatch;

const AT: &str = "2020-01-01T06:00:00Z";

fn grant_authority(at: &str) -> NativeRow {
    replace(
        &database_context(5),
        &[
            ("observed_at", Val::Text(at.into())),
            ("selected_database_id", Val::Int(5)),
            ("catalog_database_id", Val::Int(5)),
            ("database_name", Val::Text("sample".into())),
            ("catalog_database_name", Val::Text("sample".into())),
            ("incarnation", Val::Text("logical-guid".into())),
            ("physical_incarnation", Val::Text("physical-guid".into())),
        ],
    )
}

fn grant_pressure() -> NativeRow {
    NativeRow::of(&[
        ("sample_at", Val::Text("2020-01-01T05:59:59Z".into())),
        ("engine_edition", Val::Int(5)),
        ("database_edition", Val::Text("General Purpose".into())),
        ("replica_id", Val::Null),
        ("replica_role", Val::Int(0)),
        ("avg_cpu_percent", Val::Float(0.0)),
        ("avg_data_io_percent", Val::Float(10.0)),
        ("avg_log_write_percent", Val::Float(10.0)),
        ("avg_memory_usage_percent", Val::Null),
        ("max_worker_percent", Val::Float(10.0)),
        ("max_session_percent", Val::Float(30.0)),
        ("xtp_storage_percent", Val::Float(0.0)),
        ("avg_instance_cpu_percent", Val::Float(10.0)),
        ("avg_instance_memory_percent", Val::Float(40.0)),
        ("cpu_limit", Val::Float(10.0)),
        ("dtu_limit", Val::Null),
        ("observed_at", Val::Text(AT.into())),
    ])
}

fn grant_columns_row() -> NativeRow {
    NativeRow::of(&[
        ("metadata_visibility", Val::Int(1)),
        ("total_grant_kb", Val::Int(1)),
        ("total_used_grant_kb", Val::Int(1)),
        ("last_grant_kb", Val::Int(1)),
        ("last_used_grant_kb", Val::Int(1)),
        ("min_grant_kb", Val::Int(1)),
        ("min_used_grant_kb", Val::Int(1)),
        ("max_grant_kb", Val::Int(1)),
        ("max_used_grant_kb", Val::Int(1)),
    ])
}

fn base_statement_row(start: i64, end: i64) -> NativeRow {
    let batch = "SELECT 1;SELECT 2";
    NativeRow::of(&[
        ("plan_handle", Val::Bytes(vec![1; 64])),
        ("sql_handle", Val::Bytes(vec![2; 64])),
        ("statement_start_offset", Val::Int(start)),
        ("statement_end_offset", Val::Int(end)),
        ("creation_time", Val::Text("2020-01-01T10:00:00.003".into())),
        ("plan_generation_num", Val::Int(1)),
        ("database_id", Val::Int(5)),
        ("query_hash", Val::Text("0x0123456789ABCDEF".into())),
        ("execution_count", Val::Int(2)),
        ("last_execution", Val::Text("2020-01-01T10:01:00.007".into())),
        ("total_grant_kb", Val::Int(20)),
        ("total_used_grant_kb", Val::Int(10)),
        ("last_grant_kb", Val::Int(12)),
        ("last_used_grant_kb", Val::Int(6)),
        ("min_grant_kb", Val::Int(8)),
        ("min_used_grant_kb", Val::Int(4)),
        ("max_grant_kb", Val::Int(12)),
        ("max_used_grant_kb", Val::Int(6)),
        ("source_text_bytes", Val::Int(batch.len() as i64 * 2)),
        ("text_complete", Val::Int(1)),
        ("text_prefix", Val::Text(batch.into())),
        ("engine_internal", Val::Int(0)),
        ("cloud_internal", Val::Int(0)),
    ])
}

fn statement_row(start: i64, end: i64) -> NativeRow {
    let base = base_statement_row(start, end);
    let mut columns: Vec<(String, Val)> = base.columns().map(|(k, v)| (k.to_owned(), v.clone())).collect();
    columns.extend([("row_kind".into(), Val::Text("statement".into())), ("observed_at".into(), Val::Text(AT.into()))]);
    let refs: Vec<(&str, Val)> = columns.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    NativeRow::of(&refs)
}

fn plan_handle_hex() -> String {
    format!("0x{}", "01".repeat(64))
}

fn sql_handle_hex() -> String {
    format!("0x{}", "02".repeat(64))
}

fn native_rows() -> Vec<NativeRow> {
    vec![
        NativeRow::of(&[("row_kind", Val::Text("clock".into())), ("observed_at", Val::Text(AT.into()))]),
        statement_row(0, 14),
        statement_row(18, -1),
        NativeRow::of(&[
            ("row_kind", Val::Text("entry".into())),
            ("observed_at", Val::Text(AT.into())),
            ("plan_handle", Val::Text(plan_handle_hex())),
            ("sql_handle", Val::Text(sql_handle_hex())),
            ("size_in_bytes", Val::Int(32768)),
            ("cacheobjtype", Val::Text("Compiled Plan".into())),
            ("objtype", Val::Text("Proc".into())),
            ("usecounts", Val::Int(1)),
            ("refcounts", Val::Int(2)),
        ]),
        NativeRow::of(&[
            ("row_kind", Val::Text("key".into())),
            ("plan_handle", Val::Text(plan_handle_hex())),
            ("attribute_name", Val::Text("set_options".into())),
            ("native_type", Val::Text("int".into())),
            ("attribute_value", Val::Text("251".into())),
        ]),
    ]
}

fn replies(final_rows: Vec<NativeRow>, final_owner: NativeRow) -> Replies {
    vec![
        Ok(vec![azure_platform()]),
        Ok(vec![grant_authority(AT)]),
        Ok(native_rows()),
        Ok(final_rows),
        Ok(vec![NativeRow::of(&[
            ("plan_handle", Val::Text(plan_handle_hex())),
            ("sql_handle", Val::Text(sql_handle_hex())),
        ])]),
        Ok(vec![final_owner]),
    ]
}

async fn focus() -> CacheEntryMemoryFocus {
    let grants_request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::StatementGrants,
        ))),
        budget: CollectionBudget { page_rows: 2, max_snapshot_rows: 100, ..Default::default() },
    };
    let script = StreamScript {
        replies: vec![
            Ok(vec![azure_platform()]),
            Ok(vec![grant_authority(AT)]),
            Ok(vec![grant_pressure()]),
            Ok(vec![grant_columns_row()]),
            Ok(vec![grant_pressure()]),
            Ok(vec![grant_authority(AT)]),
        ],
        batches: vec![Ok(ReadBatch {
            rows: vec![base_statement_row(0, 14), base_statement_row(18, -1)],
            complete: true,
        })],
        pause_batches: false,
        unconfirmed_shutdown: false,
        generation: None,
        change_generation_at: None,
    };
    let (mut src, _) = stream_source(script, &grants_request);
    let description = src.describe().await.unwrap();
    let records = drain_stream(src.as_mut(), TelemetryStream::OperationalSamples).await;
    let completion = src.finish().await.unwrap();
    let SourceCompletion::Snapshot { snapshot, .. } = &completion else {
        panic!("expected streamed StatementGrants snapshot completion");
    };
    assert_eq!(snapshot.dataset, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::StatementGrants)));
    assert_eq!(snapshot.records, 2);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);
    let completed = description.completed(completion).unwrap().unwrap();
    let mut context = completed.snapshot_read_context().unwrap();
    context.database_writable = Some(true);
    let statements = records
        .into_iter()
        .map(|record| {
            let TelemetryRecord::Operational(Observation {
                body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlStatementGrants(grant))),
                ..
            }) = record
            else {
                panic!("expected statement grant")
            };
            grant.context
        })
        .collect();
    CacheEntryMemoryFocus { context, statements }
}

fn request(focus: CacheEntryMemoryFocus) -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: crate::mssql::selections::cache_entry_memory_selection(Box::new(focus)),
        budget: CollectionBudget { page_rows: 1, ..CollectionBudget::default() },
    }
}

#[tokio::test]
async fn explicit_valid_construction_is_lazy_and_absent_selectors_never_open_or_read() {
    let mut requested = request(focus().await);
    let (driver, _) = scripted::provider("fixture.invalid", 1433, None, vec![]).unwrap();
    let mut source = MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Ordinary(&requested)).unwrap();
    assert_eq!(source.query_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let CollectionSelection::Snapshot { input: Some(SnapshotInput::Target(target)), .. } = &mut requested.selection
    else {
        panic!()
    };
    let EngineFact::Mssql(MssqlFact::CacheEntryMemorySelection(focus)) = target.as_mut() else { panic!() };
    focus.statements.clear();
    let (driver, _) = scripted::provider("fixture.invalid", 1433, None, vec![]).unwrap();
    assert!(MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Ordinary(&requested)).is_err());
    requested.selection = CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
        MssqlDataset::CacheEntryMemory,
    )));
    let (driver, _) = scripted::provider("fixture.invalid", 1433, None, vec![]).unwrap();
    assert!(MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Ordinary(&requested)).is_err());
}

#[tokio::test]
async fn the_same_selected_source_freezes_one_whole_entry_and_checks_ownership_before_completion() {
    let requested = request(focus().await);
    let mut changed_metrics = native_rows();
    changed_metrics[3] =
        replace(&changed_metrics[3], &[("usecounts", Val::Int(100)), ("size_in_bytes", Val::Int(65536))]);
    let (mut source, _) = source(replies(changed_metrics, grant_authority(AT)), &requested, None);
    let description = source.describe().await.unwrap();
    assert_eq!(description.observation.snapshot().unwrap().sources[0].state, SourceState::Partial);
    assert_eq!(source.query_count(), 3);
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), 3, "paging owns no native work and incomplete paging cannot verify");
    let records = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(records.len(), 1);
    let exported = export_roundtrip(&description, "cache-entry-original", records[0].clone());
    let TelemetryRecord::Operational(row) = &exported.record else { panic!() };
    let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlCacheEntryMemory(entry))) = &row.body else {
        panic!()
    };
    assert_eq!(entry.statements.len(), 2);
    assert_eq!(entry.size_bytes, Counter::new(32_768), "the original point is not overwritten by the recheck");
    assert_eq!(entry.lookup_count, Counter::new(1));
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.query_count(), 6);
}

#[tokio::test]
async fn changed_member_role_clock_binding_and_unknown_role_preserve_exact_semantics() {
    let base_focus = focus().await;
    for (field, value) in [
        ("replica_id", Val::Text("11111111-2222-3333-4444-555555555555".into())),
        ("local_started_ticks", Val::Int(200)),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("observed_at", Val::Text("2020-01-01T05:59:59Z".into())),
    ] {
        let (mut source, _) = source(
            replies(native_rows(), replace(&grant_authority(AT), &[(field, value)])),
            &request(base_focus.clone()),
            None,
        );
        source.describe().await.unwrap();
        assert_eq!(drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await.len(), 1);
        let outcome = source.finish().await;
        if field == "observed_at" {
            assert_eq!(CollectionStop::from_error(&outcome.unwrap_err()), CollectionStop::InvalidPage);
        } else {
            assert_eq!(outcome.unwrap(), SourceCompletion::Changed, "{field}");
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    for future in [false, true] {
        let mut original = base_focus.clone();
        if future {
            original.context.observed_until = "2020-01-01T06:00:01Z".into();
        } else {
            original.context.database_writable = Some(false);
        }
        let (mut source, _) =
            source(vec![Ok(vec![azure_platform()]), Ok(vec![grant_authority(AT)])], &request(original), None);
        assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
        assert_eq!(source.query_count(), 2);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    let mut unknown = base_focus.clone();
    unknown.context.database_writable = None;
    let (mut source, _) = source(replies(native_rows(), grant_authority(AT)), &request(unknown), None);
    let description = source.describe().await.unwrap();
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(EngineFact::Mssql(MssqlFact::CacheEntryMemoryScope { focus: bound_focus, .. })),
        ..
    } = &description.observation
    else {
        panic!()
    };
    assert_eq!(bound_focus.context.database_writable, None);
    drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let mut changed = native_rows();
    changed[4] = replace(&changed[4], &[("attribute_value", Val::Text("252".into()))]);
    let (mut src, _) = super::source(replies(changed, grant_authority(AT)), &request(base_focus.clone()), None);
    src.describe().await.unwrap();
    drain_stream(src.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(src.finish().await.unwrap(), SourceCompletion::Changed);
    assert_eq!(src.query_count(), 4);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);

    let mut bad_binding = replies(native_rows(), grant_authority(AT));
    bad_binding[4] = Ok(vec![NativeRow::of(&[
        ("plan_handle", Val::Text(base_focus.statements[0].identity.plan_handle.for_the_server().unwrap().into())),
        ("sql_handle", Val::Text("0x0304".into())),
    ])]);
    let (mut source, _) = self::source(bad_binding, &request(base_focus), None);
    source.describe().await.unwrap();
    drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(CollectionStop::from_error(&source.finish().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 5);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn query_limits_clamping_and_uncertain_close_survive_both_phases() {
    let original = focus().await;
    let mut limited = request(original.clone());
    limited.budget.max_queries = 4;
    let (mut source, _) = source(replies(native_rows(), grant_authority(AT)), &limited, None);
    source.describe().await.unwrap();
    drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(CollectionStop::from_error(&source.finish().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), 3);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let (mut paused, trace) =
        super::source(replies(native_rows(), grant_authority(AT)), &request(original.clone()), None);
    trace.pause_on_query(4);
    trace.unconfirmed_shutdown();
    paused.describe().await.unwrap();
    drain_stream(paused.as_mut(), TelemetryStream::OperationalSamples).await;
    assert!(tokio::time::timeout(std::time::Duration::from_millis(10), paused.finish()).await.is_err());
    assert_eq!(paused.query_count(), 4);
    assert_eq!(paused.close().await, SourceShutdown::Unconfirmed);
    assert!(paused.finish().await.is_err());
    assert_eq!(paused.query_count(), 4);

    for total in [6, 7, 9, 10, 11] {
        let mut requested = request(original.clone());
        requested.budget.max_queries = total;
        let (mut src, _) = self::source(replies(native_rows(), grant_authority(AT)), &requested, None);
        src.describe().await.unwrap();
        let recorded = drain_stream(src.as_mut(), TelemetryStream::OperationalSamples).await;
        assert_eq!(recorded.len(), 1);
        let completion = src.finish().await;
        if total == 6 {
            assert_eq!(CollectionStop::from_error(&completion.unwrap_err()), CollectionStop::QueryLimit);
            assert_eq!(src.query_count(), 5);
            assert!(!src.finish().await.is_ok_and(|completion| completion.is_verified()));
            assert_eq!(src.query_count(), 5);
        } else {
            assert_eq!(completion.unwrap(), SourceCompletion::Verified);
            assert_eq!(src.query_count(), 6);
        }
        assert_eq!(src.close().await, SourceShutdown::Quiescent);
    }
}
