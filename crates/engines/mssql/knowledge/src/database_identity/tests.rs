use super::*;
use crate::query_store::reads::window_sql::fixture::{azure_row, row as window_row};
use crate::query_store::reads::window_sql::metadata_sql;
use crate::row::{Val, replace};
use crate::session::ReadError;
use crate::session::scripted::{FakeRead, refusal};
use culprit_model::ErrorCode;
use culprit_protocol::{CollectionStop, CollectionTarget};

fn telemetry_id(identity: &culprit_model::DatabaseIdentity) -> String {
    CollectionTarget::from(identity.clone()).telemetry_id().unwrap()
}

#[test]
fn logical_database_identity_survives_aliases_without_promoting_physical_or_boxed_generations() {
    let context = DatabaseAuthority::from_window(&azure_row()).unwrap();
    let primary_alias = context.identity("primary.invalid", 1433);
    let replica_alias = context.identity("readonly.invalid", 1433);
    assert_eq!(telemetry_id(&primary_alias), telemetry_id(&replica_alias));
    let moved = DatabaseAuthority::from_window(&replace(
        &azure_row(),
        &[("physical_incarnation", Val::Text("moved-physical-guid".into()))],
    ))
    .unwrap();
    assert_eq!(telemetry_id(&primary_alias), telemetry_id(&moved.identity("primary.invalid", 1433)));
    assert_ne!(context, moved, "physical identity still guards this acquisition");
    let recreated = DatabaseAuthority::from_window(&replace(
        &azure_row(),
        &[("incarnation", Val::Text("another-logical-guid".into()))],
    ))
    .unwrap();
    assert_ne!(telemetry_id(&primary_alias), telemetry_id(&recreated.identity("primary.invalid", 1433)));
    let spelled = DatabaseAuthority::from_window(&replace(
        &azure_row(),
        &[("database_name", Val::Text(" Mixed CASE Database ".into()))],
    ))
    .unwrap();
    assert_eq!(spelled.database, " Mixed CASE Database ", "validation never rewrites a native name");

    let boxed = DatabaseAuthority::from_window(&window_row()).unwrap();
    assert!(boxed.identity("boxed.invalid", 1433).incarnation.is_none());
    assert_ne!(
        telemetry_id(&boxed.identity("boxed.invalid", 1433)),
        telemetry_id(&boxed.identity("another.invalid", 1433))
    );
}

#[test]
fn unknown_or_ambiguous_metadata_never_manufactures_native_identity() {
    let unknown = replace(
        &azure_row(),
        &[("native_identity_rows", Val::Int(0)), ("incarnation", Val::Null), ("physical_incarnation", Val::Null)],
    );
    assert!(DatabaseAuthority::from_window(&unknown).unwrap().incarnation.is_none());
    let ambiguous = replace(&azure_row(), &[("native_identity_rows", Val::Int(2))]);
    assert_eq!(
        CollectionStop::from_error(&DatabaseAuthority::from_window(&ambiguous).unwrap_err()),
        CollectionStop::SourceChanged
    );
    for changes in [
        vec![("native_identity_rows", Val::Int(-1))],
        vec![("database_name", Val::Text(" \t".into()))],
        vec![("physical_incarnation", Val::Null)],
        vec![("incarnation", Val::Null)],
        vec![("native_identity_rows", Val::Int(0))],
        vec![("incarnation", Val::Text(String::new()))],
        vec![("engine_edition", Val::Int(8))],
    ] {
        assert_eq!(
            CollectionStop::from_error(&DatabaseAuthority::from_window(&replace(&azure_row(), &changes)).unwrap_err()),
            CollectionStop::InvalidPage
        );
    }
}

#[test]
fn only_azure_metadata_batches_reference_the_azure_catalog_and_permission_gap_is_narrow() {
    for edition in [2, 3, 4, 8] {
        for verifying in [false, true] {
            let sql = metadata_sql(true, verifying, edition);
            assert!(!sql.contains("sys.dm_user_db_resource_governance"));
            assert!(!sql.contains("logical_database_guid"));
            assert!(!sql.contains("physical_database_guid"));
            assert!(sql.contains("CAST(NULL AS varchar(36)) AS incarnation"));
        }
    }
    for verifying in [false, true] {
        let sql = metadata_sql(true, verifying, 5);
        assert_eq!(sql.matches("sys.dm_user_db_resource_governance").count(), 1);
        assert!(sql.contains("database_id=DB_ID() AND database_name=DB_NAME()"));
        assert!(sql.contains("TOP(2)"));
        assert!(sql.contains(") native OPTION(MAXDOP 1);"));
        assert!(sql.contains(&format!("IF ERROR_NUMBER() NOT IN({MISSING_RIGHT_ERRORS}) THROW;")));
        assert!(sql.contains("sys.query_store_runtime_stats_interval"));
        assert!(sql.contains("sys.database_query_store_options"));
    }
}

#[tokio::test]
async fn collector_identity_stays_strict_and_retains_one_existing_native_read() {
    let mut reader = FakeRead::new(vec![Ok(vec![azure_row()])]);
    let context = read_azure(&mut reader).await.unwrap();
    assert_eq!(context.incarnation.as_deref(), Some("logical-database-guid"));
    assert_eq!(reader.calls.len(), 1);
    assert_eq!(reader.calls[0].limit, 2);
    assert!(
        reader.calls[0]
            .sql
            .contains("sys.dm_user_db_resource_governance WHERE database_id=DB_ID() AND database_name=DB_NAME()")
    );
    assert!(reader.calls[0].sql.ends_with("OPTION(MAXDOP 1)"));
    assert_eq!(reader.closed, 0, "the caller still owns completion and shutdown");

    let mut hidden = FakeRead::new(vec![Ok(vec![])]);
    let missing = read_azure(&mut hidden).await.unwrap_err();
    assert_eq!(missing.code, ErrorCode::NotFound);
    assert_eq!(CollectionStop::from_error(&missing), CollectionStop::SourceUnavailable);
    assert_eq!(hidden.calls.len(), 1);
    assert_eq!(hidden.closed, 0);

    for rows in [
        vec![azure_row(), azure_row()],
        vec![replace(&azure_row(), &[("incarnation", Val::Null), ("physical_incarnation", Val::Null)])],
    ] {
        let mut reader = FakeRead::new(vec![Ok(rows)]);
        let error = read_azure(&mut reader).await.unwrap_err();
        assert_ne!(error.code, ErrorCode::NotFound);
        assert_eq!(reader.calls.len(), 1);
        assert_eq!(reader.closed, 0);
    }
}

#[tokio::test]
async fn terminal_and_permission_errors_propagate_without_a_different_identity_query() {
    for failure in [
        refusal(ErrorCode::PermissionDenied, 300),
        ReadError::Stopped(CollectionStop::TimedOut),
        ReadError::Stopped(CollectionStop::CancellationUnconfirmed),
    ] {
        let expected = CollectionStop::from_error(&match &failure {
            ReadError::Source(error) => error.clone(),
            ReadError::Stopped(stop) => stop.error(),
        });
        let mut reader = FakeRead::new(vec![Err(failure)]);
        let error = read_azure(&mut reader).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), expected);
        assert_eq!(reader.calls.len(), 1);
        assert_eq!(reader.closed, 0);
    }
}
