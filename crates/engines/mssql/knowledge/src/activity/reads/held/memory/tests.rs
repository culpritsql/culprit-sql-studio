use super::fixture::{columns, context, reader, row, successful};
use super::*;
use crate::activity::reads::held::ReadOptions;
use crate::activity::reads::held::fixture::details;
use crate::request_work::participant::Place;
use crate::row::{Val, lacks, replace};
use crate::session::scripted::FakeRead;
use culprit_model::coverage::UnfitRow;
use culprit_model::plan::PayloadUnavailable;
use culprit_model::{Counter, Error, ErrorCode};
use culprit_protocol::{CollectionBudget, SourceShutdown};

fn resource_row() -> NativeRow {
    replace(
        &row(),
        &[
            ("resource_pool_id", Val::Int(2)),
            ("resource_resource_semaphore_id", Val::Int(0)),
            ("resource_available_memory_kb", Val::Int(-64)),
            ("resource_granted_memory_kb", Val::Int(9_007_199_254_740_993)),
            ("resource_grantee_count", Val::Int(0)),
            ("resource_waiter_count", Val::Null),
        ],
    )
}

fn resource_reader(columns: Vec<NativeRow>, rows: Vec<NativeRow>) -> ActivityReader<FakeRead> {
    let rows = rows.iter().map(|row| replace(row, &[("edition", Val::Int(3)), ("major", Val::Int(16))])).collect();
    reader(vec![
        Ok(vec![crate::instance::fixture::metadata()]),
        Ok(vec![crate::instance::fixture::epoch(100)]),
        Ok(vec![crate::activity::reads::held::database_context::fixture::row(3)]),
        Ok(columns),
        Ok(rows),
    ])
}

#[tokio::test]
async fn shared_resource_projection_preserves_native_units_and_uses_the_original_grant_reader_once() {
    let mut reader = resource_reader(columns(), vec![resource_row()]);
    let captured = reader.observe_memory(CensusScope::Database).await;
    let shutdown = reader.close().await;
    assert_eq!(shutdown, SourceShutdown::Quiescent);
    let rows = captured.unwrap().into_observations().unwrap();
    let resource = rows[0].resource_observation.as_ref().unwrap();
    assert_eq!(resource.available_kibibytes.as_deref(), Some("-64"));
    assert_eq!(resource.granted_kibibytes, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(resource.grantee_count, Some(Counter::new(0)));
    assert!(resource.waiter_count.is_none());
    assert!(rows[0].native_null_columns.iter().any(|name| name == "resource.waiter_count"));
    assert_eq!(reader.query_count(), 5);
    assert_eq!(reader.session().closed, 1);
    let sql = &reader.session().calls[4].sql;
    assert!(sql.contains("LEFT JOIN sys.dm_exec_query_resource_semaphores rs ON rs.pool_id=mg.pool_id AND rs.resource_semaphore_id=mg.resource_semaphore_id"));
    assert!(reader.session().calls[3].sql.contains("HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER PERFORMANCE STATE')=1"));
    assert!(reader.session().calls[3].sql.contains("TRY_CONVERT(int,SERVERPROPERTY('ProductMajorVersion'))<16"));
}

#[tokio::test]
async fn unavailable_or_incomplete_semaphore_capability_preserves_original_grants_without_a_fallback_query() {
    for missing in ["all", "waiter_count"] {
        let inventory = columns()
            .into_iter()
            .filter(|row| {
                let name = row.string("name");
                if missing == "all" { !name.starts_with("resource.") } else { name != "resource.waiter_count" }
            })
            .collect();
        let mut reader = resource_reader(inventory, vec![row()]);
        let captured = reader.observe_memory(CensusScope::Database).await;
        let shutdown = reader.close().await;
        assert_eq!(shutdown, SourceShutdown::Quiescent);
        let rows = captured.unwrap().into_observations().unwrap();
        assert_eq!(rows[0].granted_kibibytes, Some(Counter::new(65_536)));
        assert!(rows[0].resource_observation.is_none());
        assert!(!reader.session().calls[4].sql.contains("JOIN sys.dm_exec_query_resource_semaphores"));
        assert!(reader.session().calls[4].sql.contains("CAST(NULL AS bigint) AS resource_available_memory_kb"));
        assert_eq!(reader.query_count(), 5);
    }
}

#[tokio::test]
async fn missing_resource_rows_native_nulls_and_zero_remain_three_different_observations() {
    let nulls = replace(&row(), &[("resource_pool_id", Val::Int(2)), ("resource_resource_semaphore_id", Val::Int(0))]);
    let zeros = replace(
        &nulls,
        &[
            ("resource_available_memory_kb", Val::Int(0)),
            ("resource_granted_memory_kb", Val::Int(0)),
            ("resource_grantee_count", Val::Int(0)),
            ("resource_waiter_count", Val::Int(0)),
        ],
    );
    for (native, present, value) in [(row(), false, None), (nulls, true, None), (zeros, true, Some("0"))] {
        let mut reader = resource_reader(columns(), vec![native]);
        let captured = reader.observe_memory(CensusScope::Database).await;
        let shutdown = reader.close().await;
        assert_eq!(shutdown, SourceShutdown::Quiescent);
        let rows = captured.unwrap().into_observations().unwrap();
        assert_eq!(rows[0].resource_observation.is_some(), present);
        assert_eq!(
            rows[0].resource_observation.as_ref().and_then(|sample| sample.available_kibibytes.as_deref()),
            value
        );
        assert_eq!(reader.query_count(), 5);
    }
}

/// A request got its next grant while the server made its list. Nobody can say which of the two it has, and the others count.
#[tokio::test]
async fn a_request_with_two_grants_costs_only_itself() {
    let later = replace(&row(), &[("grant_requested_without_offset", Val::Text("2020-01-01T07:58:02".into()))]);
    let other = [
        ("session_id", Val::Int(43)),
        ("grant_session_id", Val::Int(43)),
        ("session_generation", Val::Text("2020-01-01T07:10:00.0000000".into())),
    ];
    let answers = |rows| {
        let owner = || Ok(vec![context()]);
        reader(vec![Ok(vec![crate::plan_cache::reads::grants::fixture::platform()]), owner(), Ok(columns()), Ok(rows)])
    };
    let mut of_all = answers(vec![row(), replace(&row(), &other), later.clone()]);
    let captured = of_all.observe_memory(CensusScope::Database).await.unwrap().finish().unwrap();
    assert_eq!(captured.observations.len(), 1);
    assert!(captured.observations[0].identity.id.starts_with("43:"));
    assert_eq!(captured.unfit_rows, [UnfitRows { why: UnfitRow::ListedTwice, rows: 2 }]);
    assert!(!captured.complete_scope);
    let refused = answers(vec![row(), later]).observe_memory(CensusScope::Database).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&refused), CollectionStop::InvalidPage);
}

#[tokio::test]
async fn resource_key_mismatch_or_unbound_values_refuse_the_original_read_without_replacement() {
    for changed in [
        vec![("resource_pool_id", Val::Int(3))],
        vec![("resource_resource_semaphore_id", Val::Int(1))],
        vec![("resource_pool_id", Val::Null)],
        vec![("resource_pool_id", Val::Null), ("resource_resource_semaphore_id", Val::Null)],
        vec![("resource_available_memory_kb", Val::Float(64.5))],
    ] {
        let mut reader = resource_reader(columns(), vec![replace(&resource_row(), &changed)]);
        let captured = reader.observe_memory(CensusScope::Database).await;
        let shutdown = reader.close().await;
        assert_eq!(shutdown, SourceShutdown::Quiescent);
        assert_eq!(CollectionStop::from_error(&captured.err().unwrap()), CollectionStop::InvalidPage);
        assert_eq!(reader.query_count(), 5);
        assert_eq!(reader.session().closed, 1);
    }
}

#[tokio::test]
async fn same_resource_values_may_change_across_rows_without_becoming_one_atomic_capacity_sample() {
    let first = resource_row();
    let second = replace(
        &first,
        &[
            ("session_id", Val::Int(43)),
            ("grant_session_id", Val::Int(43)),
            ("resource_available_memory_kb", Val::Int(64)),
        ],
    );
    let mut reader = resource_reader(columns(), vec![first, second]);
    let captured = reader.observe_memory(CensusScope::Database).await;
    let shutdown = reader.close().await;
    assert_eq!(shutdown, SourceShutdown::Quiescent);
    let rows = captured.unwrap().into_observations().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].resource, rows[1].resource);
    assert_ne!(rows[0].resource_observation, rows[1].resource_observation);
    assert_ne!(rows[0].key().unwrap(), rows[1].key().unwrap());
}

#[tokio::test]
async fn tenant_authority_and_zero_resource_identifiers_do_not_qualify_shared_instance_availability() {
    let native = replace(
        &resource_row(),
        &[
            ("grant_pool_id", Val::Int(0)),
            ("grant_semaphore_id", Val::Int(0)),
            ("resource_pool_id", Val::Int(0)),
            ("resource_resource_semaphore_id", Val::Int(0)),
        ],
    );
    let mut reader = reader(vec![
        Ok(vec![crate::plan_cache::reads::grants::fixture::platform()]),
        Ok(vec![context()]),
        Ok(columns()),
        Ok(vec![native]),
    ]);
    let captured = reader.observe_memory(CensusScope::Database).await;
    let shutdown = reader.close().await;
    assert_eq!(shutdown, SourceShutdown::Quiescent);
    let frame = captured.unwrap();
    assert!(frame.complete_scope, "the original Azure grant qualification remains intact");
    let rows = frame.into_observations().unwrap();
    assert!(rows[0].resource_observation.is_none());
    assert_eq!(rows[0].granted_kibibytes, Some(Counter::new(65_536)));
    assert!(!reader.session().calls[3].sql.contains("JOIN sys.dm_exec_query_resource_semaphores"));
    assert!(!reader.session().calls[2].sql.contains("dm_exec_query_resource_semaphores"));
    assert!(!reader.session().calls[2].sql.contains("resource_governor_workload_groups"));
    assert_eq!(reader.query_count(), 4);
}

#[tokio::test]
async fn native_grant_probe_reuses_request_generations_exact_counters_and_guarded_statement_enrichment() {
    let mut reader = successful();
    let captured = reader.capture_memory(CensusScope::Database).await.unwrap();
    assert!(captured.complete_scope);
    let [grant] = captured.observations.as_slice() else { panic!() };
    assert_eq!(grant.state, ExecutionGrantState::Granted);
    assert_eq!(grant.request_association, RequestGrantAssociation::GenerationChecked);
    assert_eq!(grant.requested_kibibytes, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(grant.used_kibibytes, Some(Counter::new(0)));
    assert_eq!(grant.ideal_kibibytes, None);
    assert_eq!(grant.queue.small, Some(false));
    assert_eq!(grant.queue.next_candidate, None);
    assert!(grant.queue.identity.is_none() && grant.queue.position.is_none());
    assert_eq!(grant.native_properties["plan_handle"], Handle::from(format!("0x{}", "CD".repeat(64))).into());
    assert_eq!(grant.statement_relationship, GrantStatementRelationship::ObservedCurrentStatement);
    assert_eq!(grant.request.as_ref().unwrap().key.session.id, "42");
    assert!(
        matches!(&grant.request.as_ref().unwrap().statement,DefinitionPayload::Available{text,..} if !text.contains("42"))
    );
    assert!(reader.verify_memory_context(&captured.owner, &captured.scope).await.unwrap().has_qualified_local_owner());
    assert_eq!(reader.query_count(), 6);
    for index in [2, 3, 4] {
        assert!(
            reader.session().calls[index].sql.replace(", ", ",").contains("OPTION(MAXDOP 1,LOOP JOIN"),
            "columns, grant rows and guarded SQL retain the diagnostic policy"
        );
    }
    let probe = &reader.session().calls[3].sql;
    for disallowed in
        ["ORDER BY", "COUNT(", "COUNT_BIG(", "SUM(", "GROUP BY", "sys.dm_exec_query_plan", "sys.dm_os_memory_objects"]
    {
        assert!(!probe.contains(disallowed), "{disallowed}");
    }
    assert!(probe.contains("r.request_id=mg.request_id"));
    assert!(probe.contains("r.database_id=DB_ID() OR NULLIF(r.database_id,0) IS NULL"));
    assert_eq!(reader.session().calls[3].limit, 501);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn native_nulls_preserve_unknowns_without_inventing_pool_identity() {
    let mut native = row();
    native = replace(
        &native,
        &[
            ("grant_pool_id", Val::Null),
            ("request_group_id", Val::Null),
            ("grant_group_id", Val::Null),
            ("grant_granted_without_offset", Val::Null),
            ("grant_granted_memory_kb", Val::Null),
            ("grant_used_memory_kb", Val::Null),
            ("grant_wait_time_ms", Val::Int(40_000)),
        ],
    );
    let mut reader = reader(vec![
        Ok(vec![crate::plan_cache::reads::grants::fixture::platform()]),
        Ok(vec![context()]),
        Ok(columns()),
        Ok(vec![native]),
    ]);
    let frame = reader.observe_memory(CensusScope::Database).await.unwrap();
    assert!(frame.complete_scope, "a value that the server doesn't know does not imply missing request rows");
    let rows = frame.into_observations().unwrap();
    let grant = &rows[0];
    assert_eq!(grant.state, ExecutionGrantState::Waiting);
    assert!(grant.resource.is_none() && grant.workload_group.is_none());
    assert_eq!(grant.granted_kibibytes, None);
    assert_eq!(grant.used_kibibytes, None);
    assert_eq!(grant.wait_ms, Some(Counter::new(40_000)));
    assert!(grant.native_null_columns.contains(&"pool_id".into()));
    assert_eq!(grant.native_properties["resource_semaphore_id"], "0".into());
    assert!(!grant.native_properties.contains_key("pool_id"));
    assert_eq!(reader.query_count(), 4);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn ungranted_native_null_and_zero_keep_the_same_waiter_but_distinct_granted_metrics_in_the_view() {
    for (native_amount, expected) in [(Val::Null, None), (Val::Int(0), Some(Counter::new(0)))] {
        let native = replace(
            &row(),
            &[
                ("grant_granted_without_offset", Val::Null),
                ("grant_granted_memory_kb", native_amount),
                ("grant_used_memory_kb", Val::Null),
                ("grant_wait_time_ms", Val::Int(40_000)),
                ("wait_type", Val::Text("RESOURCE_SEMAPHORE".into())),
                ("blocking_session_id", Val::Int(0)),
                ("blocker_generation", Val::Null),
            ],
        );
        let mut reader = reader(vec![
            Ok(vec![crate::plan_cache::reads::grants::fixture::platform()]),
            Ok(vec![context()]),
            Ok(columns()),
            Ok(vec![native]),
            Ok(vec![details(0, "SELECT * FROM dbo.orders WHERE id=42")]),
            Ok(vec![context()]),
        ]);
        let observed = async {
            let captured = reader.capture_memory(CensusScope::Database).await?;
            let context = reader.verify_memory_context(&captured.owner, &captured.scope).await?;
            Ok::<_, Error>((captured, context))
        }
        .await;
        let shutdown = reader.close().await;
        let (captured, context) = observed.unwrap();
        assert_eq!(shutdown, SourceShutdown::Quiescent);
        assert_eq!(reader.query_count(), 6);
        assert!(context.has_qualified_local_owner());
        let grant = &captured.observations[0];
        assert_eq!(grant.state, ExecutionGrantState::Waiting);
        assert!(grant.granted_without_offset.is_none());
        assert_eq!(grant.granted_kibibytes, expected);
        assert_eq!(grant.wait_ms, Some(Counter::new(40_000)));
        assert_eq!(grant.request_association, RequestGrantAssociation::GenerationChecked);
        assert_eq!(grant.statement_relationship, GrantStatementRelationship::ObservedCurrentStatement);
        assert_eq!(grant.native_null_columns.iter().any(|name| name == "granted_memory_kb"), expected.is_none());
        assert!(grant.is_valid());
    }
}

#[tokio::test]
async fn queue_fields_keep_exact_zero_large_order_false_and_native_null_without_duplicate_properties() {
    for next in [Val::Int(0), Val::Int(1), Val::Null] {
        let native = replace(
            &row(),
            &[
                ("grant_queue_id", Val::Int(0)),
                ("grant_wait_order", Val::Int(9_007_199_254_740_993)),
                ("grant_is_next_candidate", next.clone()),
                ("grant_is_small", Val::Int(1)),
            ],
        );
        let mut reader = reader(vec![
            Ok(vec![crate::plan_cache::reads::grants::fixture::platform()]),
            Ok(vec![context()]),
            Ok(columns()),
            Ok(vec![native]),
        ]);
        let observations = reader.observe_memory(CensusScope::Database).await.unwrap().into_observations().unwrap();
        let observed = &observations[0];
        assert_eq!(observed.queue.identity, Some(NativeIdentity::new("0")));
        assert_eq!(observed.queue.position, Some(Counter::new(9_007_199_254_740_993)));
        assert_eq!(
            observed.queue.next_candidate,
            match next {
                Val::Int(0) => Some(false),
                Val::Int(1) => Some(true),
                _ => None,
            }
        );
        assert_eq!(observed.queue.small, Some(true));
        for name in ["queue_id", "wait_order", "is_next_candidate", "is_small"] {
            assert!(observed.available_columns.iter().any(|column| column == name));
            assert!(!observed.native_properties.contains_key(name));
        }
        assert_eq!(
            observed.native_null_columns.iter().any(|name| name == "is_next_candidate"),
            observed.queue.next_candidate.is_none()
        );
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn reused_ids_old_handles_and_missing_requests_preserve_unassigned_native_grants() {
    for (changes, expected) in [
        (
            vec![("request_generation", Val::Text("2020-01-01T08:00:00".into()))],
            RequestGrantAssociation::ChangedRequest,
        ),
        (
            vec![("session_generation", Val::Text("2020-01-01T08:00:00".into()))],
            RequestGrantAssociation::ChangedRequest,
        ),
        (
            vec![("grant_observed_without_offset", Val::Text("2020-01-01T07:58:00.9966667".into()))],
            RequestGrantAssociation::InsufficientEvidence,
        ),
        (vec![("request_plan_handle", Val::Text("EF".repeat(64)))], RequestGrantAssociation::ChangedRequest),
        (vec![("request_id", Val::Null)], RequestGrantAssociation::MissingRequest),
        (vec![("grant_plan_handle", Val::Null)], RequestGrantAssociation::InsufficientEvidence),
        (vec![("scope_basis", Val::Int(5))], RequestGrantAssociation::InsufficientEvidence),
    ] {
        let mut reader = reader(vec![
            Ok(vec![crate::plan_cache::reads::grants::fixture::platform()]),
            Ok(vec![context()]),
            Ok(columns()),
            Ok(vec![replace(&row(), &changes)]),
        ]);
        let frame = reader.observe_memory(CensusScope::Database).await.unwrap();
        assert!(!frame.complete_scope);
        let rows = frame.into_observations().unwrap();
        assert_eq!(rows[0].request_association, expected);
        assert!(rows[0].request.is_none() && rows[0].scope.is_none());
        assert_eq!(rows[0].state, ExecutionGrantState::Granted);
        assert_eq!(rows[0].granted_kibibytes, Some(Counter::new(65_536)));
        assert_eq!(reader.query_count(), 4, "unknown ownership never probes a previous batch or broadens the source");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

async fn with_login(login: &str) -> NativeExecutionGrant {
    with(("session_generation", Val::Text(login.into()))).await
}

async fn with(change: (&'static str, Val)) -> NativeExecutionGrant {
    let mut reader = reader(vec![
        Ok(vec![crate::plan_cache::reads::grants::fixture::platform()]),
        Ok(vec![context()]),
        Ok(columns()),
        Ok(vec![replace(&row(), &[change])]),
    ]);
    let rows = reader.observe_memory(CensusScope::Database).await.unwrap().into_observations().unwrap();
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    rows.into_iter().next().unwrap()
}

/// The request starts at 07:58:00.3066667 and asks for memory at 07:58:01. A pool resets the session with its next request, and
/// the server writes the new login time while that one already runs.
#[tokio::test]
async fn a_pooled_connection_that_got_its_login_time_after_its_request_asked_for_memory_keeps_it() {
    for login in ["2020-01-01T07:58:00.3100000", "2020-01-01T07:58:01.1466667", "2020-01-01T07:59:59.9966667"] {
        let grant = with_login(login).await;
        assert_eq!(grant.request_association, RequestGrantAssociation::GenerationChecked, "{login}");
        assert_eq!(grant.request.unwrap().key.session.generation, login);
    }
}

/// It asks for memory at 07:58:01, and the server can write a later start for it.
#[tokio::test]
async fn a_request_that_seems_to_have_asked_for_memory_before_it_began_keeps_it() {
    for start in ["2020-01-01T07:58:01.0033333", "2020-01-01T07:58:01.0166667"] {
        let grant = with(("request_generation", Val::Text(start.into()))).await;
        assert_eq!(grant.request_association, RequestGrantAssociation::GenerationChecked, "{start}");
        assert_eq!(grant.request.unwrap().key.request.unwrap().generation, start);
    }
}

#[tokio::test]
async fn somebody_who_signed_in_while_the_server_was_read_never_gets_the_memory_of_an_earlier_request() {
    for login in ["2020-01-01T08:00:00", "2020-01-01T08:00:00.0033333"] {
        let grant = with_login(login).await;
        assert_eq!(grant.request_association, RequestGrantAssociation::ChangedRequest, "{login}");
        assert!(grant.request.is_none() && grant.scope.is_none());
    }
}

#[tokio::test]
async fn different_native_resources_and_waiting_requests_do_not_establish_a_holder_waiter_causal_edge() {
    let other = replace(
        &row(),
        &[
            ("session_id", Val::Int(43)),
            ("grant_session_id", Val::Int(43)),
            ("grant_pool_id", Val::Int(3)),
            ("grant_granted_without_offset", Val::Null),
            ("grant_granted_memory_kb", Val::Null),
            ("grant_wait_time_ms", Val::Int(30_000)),
        ],
    );
    let mut reader = reader(vec![
        Ok(vec![crate::plan_cache::reads::grants::fixture::platform()]),
        Ok(vec![context()]),
        Ok(columns()),
        Ok(vec![row(), other]),
    ]);
    let frame = reader.observe_memory(CensusScope::Database).await.unwrap();
    let rows = frame.into_observations().unwrap();
    assert_eq!(rows[0].state, ExecutionGrantState::Granted);
    assert_eq!(rows[1].state, ExecutionGrantState::Waiting);
    assert_ne!(rows[0].resource, rows[1].resource);
    assert!(rows.iter().all(|row| row.statement_relationship == GrantStatementRelationship::Unresolved));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn hidden_visibility_or_required_metadata_never_reads_grants_or_reports_empty_success() {
    let denied = replace(&context(), &[("database_wide", Val::Int(0))]);
    let mut denied = reader(vec![Ok(vec![crate::plan_cache::reads::grants::fixture::platform()]), Ok(vec![denied])]);
    assert_eq!(denied.observe_memory(CensusScope::Database).await.err().unwrap().code, ErrorCode::PermissionDenied);
    assert_eq!(denied.query_count(), 2);
    let without_a_worker_count =
        columns().into_iter().filter(|row| row.string("name") != "used_worker_count").collect();
    for inventory in [vec![], without_a_worker_count] {
        let platform = vec![crate::plan_cache::reads::grants::fixture::platform()];
        let mut hidden = reader(vec![Ok(platform), Ok(vec![context()]), Ok(inventory)]);
        assert_eq!(
            CollectionStop::from_error(&hidden.observe_memory(CensusScope::Database).await.err().unwrap()),
            CollectionStop::SourceUnavailable
        );
        assert_eq!(hidden.query_count(), 3);
    }
}

#[tokio::test]
async fn empty_visible_native_grants_and_unavailable_optional_sql_keep_different_meanings() {
    let mut values = context().columns().map(|(key, value)| (key.to_owned(), value.clone())).collect::<Vec<_>>();
    values.push(("grant_session_id".into(), Val::Null));
    let empty = NativeRow::of(&values.iter().map(|(key, value)| (key.as_str(), value.clone())).collect::<Vec<_>>());
    let mut empty = reader(vec![
        Ok(vec![crate::plan_cache::reads::grants::fixture::platform()]),
        Ok(vec![context()]),
        Ok(columns()),
        Ok(vec![empty]),
    ]);
    let captured = empty.capture_memory(CensusScope::Database).await.unwrap();
    assert!(captured.complete_scope && captured.observations.is_empty());
    assert_eq!(empty.query_count(), 4, "no SQL enrichment is requested for native absence");
    let mut denied = reader(vec![
        Ok(vec![crate::plan_cache::reads::grants::fixture::platform()]),
        Ok(vec![context()]),
        Ok(columns()),
        Ok(vec![row()]),
        Err(Error::new(ErrorCode::PermissionDenied, "fixture SQL denied").into()),
    ]);
    let captured = denied.capture_memory(CensusScope::Database).await.unwrap();
    assert!(captured.complete_scope);
    assert_eq!(captured.observations.len(), 1);
    let grant = &captured.observations[0];
    assert_eq!(grant.request_association, RequestGrantAssociation::GenerationChecked);
    assert_eq!(grant.statement_relationship, GrantStatementRelationship::Unresolved);
    assert!(matches!(
        grant.request.as_ref().unwrap().statement,
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted }
    ));
    assert_eq!(denied.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn overflow_terminal_enrichment_and_retired_calls_never_reopen_or_verify_native_work() {
    let platform = crate::plan_cache::reads::grants::fixture::platform();
    let refused = ReadError::Source(Error::new(ErrorCode::PermissionDenied, "fixture list failed"));
    let mut overflow =
        reader(vec![Ok(vec![platform]), Ok(vec![context()]), Ok(columns()), Ok(vec![row(), row()]), Err(refused)]);
    overflow.fixture_options_mut().budget.max_snapshot_rows = 1;
    assert_eq!(overflow.observe_memory(CensusScope::Database).await.err().unwrap().code, ErrorCode::PermissionDenied);
    assert_eq!(overflow.query_count(), 5, "without the list nobody can choose whom to describe");
    let ends_it = |code| (ReadError::Source(Error::new(code, "fixture enrichment failed")), code);
    let over = (ReadError::Stopped(CollectionStop::TimedOut), CollectionStop::TimedOut.error().code);
    for (error, code) in
        [ends_it(ErrorCode::Timeout), ends_it(ErrorCode::ConnectionFailed), ends_it(ErrorCode::AuthFailed), over]
    {
        let mut reader = reader(vec![
            Ok(vec![crate::plan_cache::reads::grants::fixture::platform()]),
            Ok(vec![context()]),
            Ok(columns()),
            Ok(vec![row()]),
            Err(error),
        ]);
        assert_eq!(reader.capture_memory(CensusScope::Database).await.err().unwrap().code, code);
        assert!(reader.capture_memory(CensusScope::Database).await.is_err());
        assert_eq!(reader.query_count(), 5);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
    let mut retired = ActivityReader::new(
        FakeRead::new(vec![]).pause_on_query(1),
        ReadOptions { budget: CollectionBudget::default(), identity: IdentityDetail::Endpoint },
        "fixture.invalid".into(),
        1433,
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(1), retired.observe_memory(CensusScope::Database))
            .await
            .is_err()
    );
    assert!(retired.observe_memory(CensusScope::Database).await.is_err());
    assert_eq!(retired.query_count(), 1);
    assert_eq!(retired.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn decoded_output_wait_and_shared_request_reference_keep_the_same_native_generation_without_another_read() {
    let native = replace(
        &row(),
        &[
            ("wait_type", Val::Text("ASYNC_NETWORK_IO".into())),
            ("blocking_session_id", Val::Int(0)),
            ("blocker_generation", Val::Null),
        ],
    );
    let mut reader = reader(vec![
        Ok(vec![crate::plan_cache::reads::grants::fixture::platform()]),
        Ok(vec![context()]),
        Ok(columns()),
        Ok(vec![native]),
        Ok(vec![details(0, "SELECT * FROM dbo.orders WHERE id=42")]),
        Ok(vec![context()]),
    ]);
    let captured = reader.capture_memory(CensusScope::Database).await.unwrap();
    let context = reader.verify_memory_context(&captured.owner, &captured.scope).await.unwrap();
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(reader.query_count(), 6);
    assert!(context.has_qualified_local_owner());
    let grant = &captured.observations[0];
    assert!(grant.is_valid());
    assert!(grant.is_admission_participant(Place::Database("shop")));
    assert_eq!(grant.request.as_ref().unwrap().wait.as_ref().unwrap().native_type.as_deref(), Some("ASYNC_NETWORK_IO"));
    let mut unresourced = grant.clone();
    unresourced.resource = None;
    assert!(unresourced.is_valid());
    assert!(unresourced.is_admission_participant(Place::Database("shop")));
    assert!(!unresourced.shares_admission_resource(grant, Place::Database("shop")));
}

/// One grant with an impossible number doesn't hide the others, and what isn't kept isn't counted.
#[tokio::test]
async fn a_number_that_a_kept_grant_lacks_is_named_and_costs_only_itself() {
    let bad = |id| {
        let own = [("grant_session_id", Val::Int(id)), ("session_id", Val::Int(id))];
        let row = replace(&resource_row(), &own);
        replace(&row, &[("resource_granted_memory_kb", Val::Int(-1)), ("request_cpu_ms", Val::Int(-1))])
    };
    for (kept, expected) in [
        (3, vec![lacks("request_cpu_ms", 2), lacks("resource_granted_memory_kb", 2)]),
        (2, vec![lacks("request_cpu_ms", 1), lacks("resource_granted_memory_kb", 1)]),
        (1, vec![]),
    ] {
        let mut reader = resource_reader(columns(), vec![resource_row(), bad(43), bad(44)]);
        let mut frame = reader.observe_memory(CensusScope::Database).await.unwrap();
        assert_eq!(frame.grants().len(), 3);
        assert_eq!(frame.grants[1].resource_observation.as_ref().unwrap().granted_kibibytes, None);
        frame.grants.truncate(kept);
        assert_eq!(frame.finish().unwrap().unread_counts, expected);
    }
}
