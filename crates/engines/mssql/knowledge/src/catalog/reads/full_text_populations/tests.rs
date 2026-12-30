use super::fixture::{empty_row, row, selection};
use super::*;
use crate::ID;
use crate::local_source::Context;
use crate::row::replace;
use crate::session::scripted::FakeRead;
use culprit_model::{
    DatabaseIdentity, ErrorCode, NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceState,
};
use culprit_protocol::{CollectionStop, NativeReadContext, SourcePartition};

fn context() -> NativeReadContext {
    NativeReadContext {
        target: DatabaseIdentity::server(ID, "db", "original.invalid", 1433, None).into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: ID,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("machine"),
                native: NativeIdentity::new("instance"),
            }),
            epoch: Some("process-and-db".into()),
        },
        observed_from: "2020-01-01T06:00:00Z".into(),
        observed_until: "2020-01-01T06:00:01Z".into(),
        database_writable: Some(true),
    }
}
#[test]
fn sql_checks_selected_native_identity_and_capability_without_user_data_or_population_control_work() {
    let sql = sql::populations(StatePermission::ServerPerformanceState);
    for required in [
        "TOP(@P1)",
        "p.database_id=DB_ID()",
        "p.table_id=t.object_id",
        "p.catalog_id=ft.fulltext_catalog_id",
        "t.object_id=@P2",
        "ft.fulltext_catalog_id=@P3",
        "ft.unique_index_id=@P4",
        "VIEW SERVER PERFORMANCE STATE",
        "IF (@permission=1 OR 0=1) AND @layout=1",
    ] {
        assert!(sql.contains(required), "{required}");
    }
    for forbidden in [
        "OBJECTPROPERTY(",
        "TableFulltextPendingChanges",
        "dm_fts_population_ranges",
        "memory_address",
        "worker_count",
        "SELECT *",
        "ORDER BY",
        "ALTER FULLTEXT",
        "START",
        "STOP",
    ] {
        assert!(!sql.contains(forbidden), "{forbidden}");
    }
    assert!(sql.ends_with("END;"));
    assert!(!sql.ends_with("END; OPTION(MAXDOP 1)"));
}
#[tokio::test]
async fn original_native_scope_nulls_zero_and_unknown_status_are_retained_without_extra_queries() {
    let selected = selection();
    let context = context();
    for status in [Some(5), Some(7), Some(11), Some(255), Some(-1), None] {
        let native = replace(&row(), &[("status", status.map(Val::Int).unwrap_or(Val::Null))]);
        let mut reader = FakeRead::new(vec![Ok(vec![native])]);
        let (index, found) = read(&mut reader, &selected, 4, StatePermission::ServerPerformanceState).await.unwrap();
        assert_eq!(found.coverage.state, SourceState::Collected);
        let points = found.rows(&context, &selected, &index).unwrap();
        let point = &points[0];
        assert_eq!(point.status, status.map(|value| value as i32));
        assert_eq!(point.outstanding_batch_count, Some(0));
        assert_eq!(point.started_without_offset.as_deref(), Some("2020-01-01T00:00:00.007"));
        assert_eq!(reader.calls.len(), 1);
        assert_eq!(reader.calls[0].parameters.len(), 4);
        assert_eq!(reader.calls[0].limit, 5);
    }
}
#[tokio::test]
async fn permission_layout_unknown_and_empty_keep_distinct_availability_without_a_second_query() {
    for (permission, layout, expected) in [
        (Some(0), Some(1), Some(ErrorCode::PermissionDenied)),
        (Some(1), Some(0), Some(ErrorCode::Unsupported)),
        (None, Some(1), Some(CollectionStop::SourceUnavailable.error().code)),
        (Some(1), Some(1), None),
    ] {
        let native = replace(
            &empty_row(),
            &[
                ("can_read_state", permission.map(Val::Int).unwrap_or(Val::Null)),
                ("layout_available", layout.map(Val::Int).unwrap_or(Val::Null)),
                ("population_present", Val::Int(0)),
            ],
        );
        let mut reader = FakeRead::new(vec![Ok(vec![native])]);
        let (index, result) =
            read(&mut reader, &selection(), 4, StatePermission::ServerPerformanceState).await.unwrap();
        assert_eq!(result.coverage.error_code, expected);
        let named = |right: &culprit_model::MissingRight| *right != culprit_model::MissingRight::NotKnown;
        assert_eq!(result.coverage.missing_right.as_ref().is_some_and(named), permission == Some(0));
        assert!(result.rows(&context(), &selection(), &index).unwrap().is_empty());
        assert_eq!(reader.calls.len(), 1);
    }
}
#[tokio::test]
async fn changed_actual_native_database_catalog_table_index_or_generation_refuses_the_rows() {
    for field in [
        "database_id",
        "object_id",
        "catalog_id",
        "unique_index_id",
        "population_database_id",
        "population_table_id",
        "population_catalog_id",
    ] {
        let mut reader = FakeRead::new(vec![Ok(vec![replace(&row(), &[(field, Val::Int(999))])])]);
        assert!(read(&mut reader, &selection(), 4, StatePermission::ServerPerformanceState).await.is_err(), "{field}");
    }
    for field in ["created_without_offset", "modified_without_offset"] {
        let mut reader =
            FakeRead::new(vec![Ok(vec![replace(&row(), &[(field, Val::Text("2020-01-01T00:00:00.0000001".into()))])])]);
        assert!(read(&mut reader, &selection(), 4, StatePermission::ServerPerformanceState).await.is_err(), "{field}");
    }
}
#[tokio::test]
async fn malformed_counts_time_or_native_description_fail_binding_instead_of_becoming_zero_or_utc() {
    for (field, value) in [
        ("range_count", Val::Int(-1)),
        ("status", Val::Text("5".into())),
        ("started_without_offset", Val::Text("2020-01-01T00:00:00Z".into())),
        ("status_description", Val::Text("hidden\n\u{1b}[31m".into())),
    ] {
        let mut reader = FakeRead::new(vec![Ok(vec![replace(&row(), &[(field, value)])])]);
        let (index, native) =
            read(&mut reader, &selection(), 4, StatePermission::ServerPerformanceState).await.unwrap();
        assert!(native.rows(&context(), &selection(), &index).is_err(), "{field}");
    }
}

#[test]
fn documented_native_permissions_select_one_query_without_a_guessed_azure_tier_or_retry() {
    let legacy = sql::populations(StatePermission::ServerState);
    assert!(legacy.contains("HAS_PERMS_BY_NAME(NULL,NULL,N'VIEW SERVER STATE')"));
    assert!(!legacy.contains("VIEW SERVER PERFORMANCE STATE"));
    let current = sql::populations(StatePermission::ServerPerformanceState);
    assert!(current.contains("HAS_PERMS_BY_NAME(NULL,NULL,N'VIEW SERVER PERFORMANCE STATE')"));
    let azure = sql::populations(StatePermission::AzureDatabase);
    assert!(azure.contains("@permission int=NULL"));
    assert!(azure.contains("OR 1=1) AND @layout=1"));
    for guessed in ["ServiceObjective", "VIEW DATABASE STATE", "IS_SRVROLEMEMBER", "WAITFOR", "RETRY"] {
        assert!(!azure.contains(guessed));
    }
}

#[tokio::test]
async fn contradictory_nonnull_runtime_values_cannot_be_admitted_as_an_empty_or_denied_population() {
    for permission in [0, 1] {
        let row = replace(&row(), &[("population_present", Val::Int(0)), ("can_read_state", Val::Int(permission))]);
        let mut reader = FakeRead::new(vec![Ok(vec![row])]);
        assert!(read(&mut reader, &selection(), 4, StatePermission::ServerPerformanceState).await.is_err());
    }
}

#[tokio::test]
async fn native_platform_permission_policy_preserves_boxed_managed_instance_and_azure_authority() {
    for (edition, major, expected) in [
        (3, 15, StatePermission::ServerState),
        (3, 16, StatePermission::ServerPerformanceState),
        (8, 15, StatePermission::ServerState),
        (8, 16, StatePermission::ServerPerformanceState),
        (5, 12, StatePermission::AzureDatabase),
    ] {
        let platform = replace(
            &crate::instance::fixture::metadata(),
            &[("edition", Val::Int(edition)), ("major", Val::Text(major.to_string()))],
        );
        let frame = replace(
            &crate::activity::reads::held::database_context::fixture::row(edition),
            &[("major", Val::Int(i64::from(major))), ("observed_at", Val::Text("2020-01-01T06:00:00Z".into()))],
        );
        let data = if edition == 5 {
            vec![Ok(vec![platform]), Ok(vec![frame])]
        } else {
            vec![Ok(vec![platform]), Ok(vec![crate::instance::fixture::epoch(100)]), Ok(vec![frame])]
        };
        let mut reader = FakeRead::new(data).with_generation(1);
        let context = Context::read(&mut reader, "original.invalid", 1433).await.unwrap();
        assert!(FullTextPopulations::supports(&context.activity).unwrap(), "edition{edition}/major{major}");
        assert_eq!(StatePermission::of(&context.activity), expected, "edition{edition}/major{major}");
    }
}

#[tokio::test]
async fn only_a_product_that_shows_the_status_of_a_population_is_asked() {
    let mut server = crate::local_source::fixture::local_owner("2020-01-01T06:00:00Z").await.activity;
    let mut supports = |edition, major| {
        (server.edition, server.major) = (edition, major);
        FullTextPopulations::supports(&server).unwrap()
    };
    assert!(supports(3, 11) && supports(ENGINE_EDITION_AZURE_SQL_DATABASE, 12));
    assert!(!supports(3, 10) && !supports(ENGINE_EDITION_AZURE_SQL_DATABASE, 10));
    assert!(!supports(6, 12), "Azure Synapse Analytics");
}

#[tokio::test]
async fn every_row_of_one_answer_shows_the_same_rights_and_the_same_layout() {
    let read_with = |second: NativeRow| async move {
        let mut reader = FakeRead::new(vec![Ok(vec![row(), second])]);
        read(&mut reader, &selection(), 4, StatePermission::ServerPerformanceState).await
    };
    for name in ["can_read_state", "layout_available"] {
        let Err(refused) = read_with(replace(&row(), &[(name, Val::Int(0))])).await else { panic!("{name}") };
        assert_eq!(CollectionStop::from_error(&refused), CollectionStop::SourceChanged, "{name}");
    }
}
