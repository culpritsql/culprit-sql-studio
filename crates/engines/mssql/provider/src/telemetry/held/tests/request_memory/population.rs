use super::*;
use culprit_model::ErrorCode;
use culprit_mssql_knowledge::activity::reads::held::fixture::details;
use culprit_mssql_knowledge::activity::reads::held::memory::fixture::{columns, context, reader_with_identity, row};
use culprit_mssql_knowledge::request_work::memory::ExecutionGrantState;

fn reader(final_context: Rec) -> GrantReader<FakeRead> {
    let other = replace(
        &row(),
        &[
            ("session_id", Val::Int(43)),
            ("grant_session_id", Val::Int(43)),
            ("grant_granted_without_offset", Val::Null),
            ("grant_granted_memory_kb", Val::Null),
            ("grant_wait_time_ms", Val::Int(30_000)),
        ],
    );
    let reader = reader_with_identity(
        vec![
            Ok(vec![culprit_mssql_knowledge::plan_cache::reads::grants::fixture::platform()]),
            Ok(vec![context()]),
            Ok(columns()),
            Ok(vec![row(), other]),
            Ok(vec![details(42, "SELECT * FROM t WHERE x=42"), details(43, "SELECT * FROM t WHERE x=43")]),
            Ok(vec![final_context]),
        ],
        IdentityDetail::AzureDatabase,
    );
    from_reader(reader, None)
}

#[tokio::test]
async fn explicit_request_memory_frame_returns_the_same_typed_participants_and_guarded_sql_as_scans() {
    let mut source = reader(context());
    let captured = source.observe().await.unwrap();
    assert!(captured.complete_scope);
    assert_eq!(captured.grants.len(), 2);
    assert_eq!(source.query_count(), 5);
    let mut states = Vec::new();
    for grant in &captured.grants {
        assert_eq!(grant.request.as_ref().unwrap().client.as_ref().unwrap().application.as_deref(), Some("app"));
        assert!(grant.is_valid());
        states.push(grant.state);
    }
    assert_eq!(states, [ExecutionGrantState::Granted, ExecutionGrantState::Waiting]);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn changed_physical_identity_cannot_verify_a_capture() {
    let mut changed = reader(replace(&context(), &[("physical_incarnation", Val::Text("new-physical".into()))]));
    changed.observe().await.unwrap();
    assert!(!changed.verify().await.unwrap());
    assert_eq!(changed.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn non_azure_database_profiles_keep_their_original_refusal_before_grant_reading() {
    let native = replace(&crate::instance::test_support::metadata(), &[("edition", Val::Int(8))]);
    let reader = reader_with_identity(
        vec![
            Ok(vec![native]),
            Ok(vec![crate::instance::test_support::epoch(100)]),
            Ok(vec![culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row(8)]),
        ],
        IdentityDetail::AzureDatabase,
    );
    let mut source = from_reader(reader, None);
    assert_eq!(source.observe().await.err().unwrap().code, ErrorCode::Unsupported);
    assert_eq!(source.query_count(), 3);
    assert!(source.observe().await.is_err());
    assert_eq!(source.query_count(), 3);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
