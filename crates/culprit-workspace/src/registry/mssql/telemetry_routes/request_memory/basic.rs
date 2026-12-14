use super::*;
use culprit_core::facts::{EngineFact, MssqlFact};
use culprit_core::telemetry::NativeDataset;
use culprit_model::{coverage::SourceState, error::ErrorCode};
use culprit_mssql::request_work::memory::ExecutionGrantState;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};

fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::CurrentRequestMemory,
        ))),
        budget: CollectionBudget { page_rows: 1, ..Default::default() },
    }
}

pub(super) fn memory_source(final_context: NativeRow) -> Box<TelemetrySource> {
    let other = replace(
        &grant_row(),
        &[
            ("session_id", Val::Int(43)),
            ("grant_session_id", Val::Int(43)),
            ("grant_granted_without_offset", Val::Null),
            ("grant_granted_memory_kb", Val::Null),
            ("grant_wait_time_ms", Val::Int(30_000)),
        ],
    );
    source(
        vec![
            Ok(vec![azure_platform()]),
            Ok(vec![database_context(5)]),
            Ok(grant_columns()),
            Ok(vec![grant_row(), other]),
            Ok(vec![
                statement_details(42, "SELECT * FROM t WHERE x=42"),
                statement_details(43, "SELECT * FROM t WHERE x=43"),
            ]),
            Ok(vec![final_context]),
        ],
        &request(),
        None,
    )
    .0
}

#[tokio::test]
async fn explicit_request_memory_pages_export_the_same_typed_participants_and_guarded_sql_as_scans() {
    let mut source = memory_source(database_context(5));
    let description = source.describe().await.unwrap();
    let snapshot = description.observation.snapshot().unwrap();
    assert_eq!(snapshot.dataset, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory)));
    assert_eq!(snapshot.records, 2);
    assert_eq!(snapshot.sources[0].state, SourceState::Collected);
    assert_eq!(source.query_count(), 5);
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), 5);
    let mut cursor = None;
    let mut states = Vec::new();
    loop {
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::OperationalSamples, cursor.as_deref()).await.unwrap()
        else {
            panic!("expected operational page")
        };
        assert_eq!(records.len(), 1);
        for record in records {
            let exported = export_roundtrip(&description, "memory-capture", record);
            let TelemetryRecord::Operational(row) = exported.record else { panic!("expected operational record") };
            let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ExecutionGrant(grant))) = row.body else {
                panic!("expected execution grant")
            };
            assert_eq!(grant.request.as_ref().unwrap().client.as_ref().unwrap().application.as_deref(), Some("app"));
            assert!(grant.is_valid());
            states.push(grant.state);
        }
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(states, [ExecutionGrantState::Granted, ExecutionGrantState::Waiting]);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 6);
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn changed_physical_identity_and_wrong_cursors_cannot_verify_or_reopen_a_capture() {
    let mut changed =
        memory_source(replace(&database_context(5), &[("physical_incarnation", Val::Text("new-physical".into()))]));
    changed.describe().await.unwrap();
    drain_stream(changed.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(changed.finish().await.unwrap(), SourceCompletion::Changed);
    assert_eq!(changed.close().await, SourceShutdown::Quiescent);
    let mut wrong = memory_source(database_context(5));
    wrong.describe().await.unwrap();
    assert!(wrong.read_page(TelemetryStream::OperationalSamples, Some("1")).await.is_err());
    assert!(wrong.finish().await.is_err());
    assert_eq!(wrong.query_count(), 5);
    assert_eq!(wrong.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn unsupported_and_readonly_profiles_refuse_and_retire_before_grant_reading() {
    let unsupported = replace(&instance_metadata(), &[("edition", Val::Int(6))]);
    let (mut unsupported_source, _) = source(vec![Ok(vec![unsupported])], &request(), None);
    assert_eq!(unsupported_source.describe().await.unwrap_err().code, ErrorCode::Unsupported);
    assert_eq!(unsupported_source.query_count(), 1);
    assert!(unsupported_source.describe().await.is_err());
    assert_eq!(unsupported_source.query_count(), 1);
    assert_eq!(unsupported_source.close().await, SourceShutdown::Quiescent);

    let readonly = replace(&database_context(5), &[("updateability", Val::Text("READ_ONLY".into()))]);
    let (mut readonly_source, _) = source(vec![Ok(vec![azure_platform()]), Ok(vec![readonly])], &request(), None);
    assert_eq!(readonly_source.describe().await.unwrap_err().code, ErrorCode::Unsupported);
    assert_eq!(readonly_source.query_count(), 2);
    assert!(readonly_source.describe().await.is_err());
    assert_eq!(readonly_source.query_count(), 2);
    assert_eq!(readonly_source.close().await, SourceShutdown::Quiescent);
}
