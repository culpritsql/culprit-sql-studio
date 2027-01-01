//! Composed SQL Server live activity, census, replica partitioning and measured-profile tests through `MssqlBinding`.

use culprit_core::telemetry::CapturedActivity;
use culprit_mssql::activity::reads::held::fixture::details;
use culprit_mssql::activity::session_context::MssqlIdleSessionConnection;

use super::*;
use crate::QuerySession;
use crate::baseline_profile::baseline_profile_expectation;
use culprit_model::error_detail::CollectionStop;
use culprit_model::{coverage::SourceState, error::ErrorCode, wait_resources::WaitResourceKind};
use culprit_protocol::SessionStatementContext;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, CollectionTarget, SourcePartition, SourceShutdown, TelemetryStream,
    collector_fleet::ActivityPolicy,
};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};

const OTHER_REPLICA: &str = "91487244-730d-4b83-8e49-d482241c7289";

fn azure_platform() -> NativeRow {
    culprit_mssql_provider::native_test_support::scripted::azure_metadata()
}

fn azure_row(id: i64) -> NativeRow {
    NativeRow::of(&[
        ("edition", Val::Int(5)),
        ("major", Val::Int(12)),
        ("server_version", Val::Text("12.0.2000.8".into())),
        ("compatibility_level", Val::Int(150)),
        ("reader_login", Val::Text("monitor".into())),
        ("reader_user", Val::Text("monitor".into())),
        ("database_wide", Val::Int(1)),
        ("database_name", Val::Text("shop".into())),
        ("incarnation", Val::Text("logical-guid".into())),
        ("physical_incarnation", Val::Text("physical-guid".into())),
        ("replica_id", Val::Text("91487244-730d-4b83-8e49-d482241c7288".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("native_observed_at", Val::Text("2020-01-01T08:00:00".into())),
        ("session_id", Val::Int(id)),
        ("session_generation", Val::Text("2020-01-01T07:00:00.1533333".into())),
        ("request_id", Val::Int(0)),
        ("request_generation", Val::Text("2020-01-01T07:58:00.3066667".into())),
        ("no_current_request", Val::Int(0)),
        ("scope_basis", Val::Int(1)),
        ("session_database", Val::Text("shop".into())),
        ("command", Val::Text("SELECT".into())),
        ("state", Val::Text("suspended".into())),
        ("program_name", Val::Text("app".into())),
        ("login_name", Val::Text("app_user".into())),
        ("host_name", Val::Text("app_host".into())),
        ("open_transaction_count", Val::Int(1)),
        ("transaction_id", Val::Int(123)),
        ("transaction_start", Val::Text("2020-01-01T07:58:30".into())),
        ("elapsed_ms", Val::Int(100_000)),
        ("last_request_start", Val::Text("2020-01-01T07:55:00".into())),
        ("last_request_end", Val::Text("2020-01-01T07:59:00".into())),
        ("session_cpu_ms", Val::Int(1000)),
        ("session_logical_reads", Val::Int(9_007_199_254_740_993)),
        ("session_physical_reads", Val::Int(100)),
        ("session_writes", Val::Int(200)),
        ("request_cpu_ms", Val::Int(10)),
        ("request_logical_reads", Val::Int(20)),
        ("request_physical_reads", Val::Int(30)),
        ("request_writes", Val::Int(40)),
        ("wait_type", Val::Text("LCK_M_X".into())),
        ("wait_resource", Val::Null),
        ("wait_ms", Val::Int(40_000)),
        ("blocking_session_id", Val::Int(55)),
        ("blocker_generation", Val::Text("2020-01-01T07:00:00.1533333".into())),
        ("query_hash", Val::Text("0123456789ABCDEF".into())),
        ("sql_handle", Val::Text("AB".repeat(64))),
        ("statement_start", Val::Int(0)),
        ("statement_end", Val::Int(-1)),
        ("request_database_id", Val::Int(7)),
    ])
}

fn with_fields(row: &NativeRow, extra: &[(&str, Val)]) -> NativeRow {
    let mut columns = row
        .columns()
        .filter(|(name, _)| !extra.iter().any(|(changed, _)| name == changed))
        .map(|(name, value)| (name, value.clone()))
        .collect::<Vec<_>>();
    columns.extend_from_slice(extra);
    NativeRow::of(&columns)
}

fn census_row(id: i64, request: Option<i64>, native_state: &str) -> NativeRow {
    let row = with_fields(
        &azure_row(id),
        &[
            ("session_context_collected", Val::Int(1)),
            ("session_database_id", Val::Int(7)),
            ("session_database_name", Val::Text("shop".into())),
            ("native_session_state", Val::Text(native_state.into())),
            ("client_interface_name", Val::Text("owned driver library".into())),
            ("host_process_id", Val::Int(0)),
            ("client_version", Val::Null),
            ("session_elapsed_ms", Val::Int(123_456)),
            ("request_transaction_id", Val::Int(123)),
            ("request_nest_level", Val::Int(0)),
            ("request_statement_handle", Val::Null),
            ("request_statement_context", Val::Null),
            ("request_plan_hash", Val::Null),
            ("request_plan_handle", Val::Null),
            ("request_reserved_pages", if request.is_some() { Val::Int(0) } else { Val::Null }),
            ("transaction_opened_by_user", Val::Bool(true)),
            ("transaction_log_bytes", Val::Null),
            (
                "request_connection_id",
                if request.is_some() { Val::Text("a8a44410-5033-4db1-9e90-79354ab31702".into()) } else { Val::Null },
            ),
        ],
    );
    if let Some(request) = request {
        return replace(&row, &[("request_id", Val::Int(request))]);
    }
    replace(
        &row,
        &[
            ("request_id", Val::Null),
            ("request_database_id", Val::Null),
            ("request_generation", Val::Null),
            ("no_current_request", Val::Int(1)),
            ("scope_basis", Val::Int(3)),
            ("state", Val::Text("sleeping".into())),
            ("command", Val::Null),
            ("open_transaction_count", Val::Int(0)),
            ("transaction_id", Val::Null),
            ("transaction_start", Val::Null),
            ("elapsed_ms", Val::Null),
            ("wait_type", Val::Null),
            ("wait_ms", Val::Null),
            ("blocking_session_id", Val::Null),
            ("query_hash", Val::Null),
            ("sql_handle", Val::Null),
            ("statement_start", Val::Null),
            ("statement_end", Val::Null),
        ],
    )
}

fn azure_census_replies(context: NativeRow, rows: Vec<NativeRow>) -> Replies {
    vec![Ok(vec![azure_platform()]), Ok(vec![context.clone()]), Ok(rows), Ok(vec![context])]
}

fn plain_activity_request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: culprit_mssql_host::native::capture_budgets::bounded("mssql.activity", &CollectionBudget::default()),
    }
}

fn observations(records: Vec<TelemetryRecord>) -> Vec<ActivityObservation> {
    records
        .into_iter()
        .map(|record| {
            let TelemetryRecord::Activity(row) = record else { panic!("expected activity observation") };
            *row
        })
        .collect()
}

#[tokio::test]
async fn bound_live_projects_current_prior_quiet_page_waits_and_detail_notes() {
    let last = "UPDATE dbo.orders SET status=N'previous-batch-canary'";
    let idle_blocker = replace(
        &azure_row(55),
        &[
            ("request_id", Val::Null),
            ("request_generation", Val::Null),
            ("no_current_request", Val::Int(1)),
            ("scope_basis", Val::Int(2)),
            ("command", Val::Null),
            ("state", Val::Text("sleeping".into())),
            ("elapsed_ms", Val::Null),
            ("request_cpu_ms", Val::Null),
            ("request_logical_reads", Val::Null),
            ("request_physical_reads", Val::Null),
            ("request_writes", Val::Null),
            ("wait_type", Val::Null),
            ("wait_ms", Val::Null),
            ("blocking_session_id", Val::Int(0)),
            ("blocker_generation", Val::Null),
            ("query_hash", Val::Null),
            ("sql_handle", Val::Null),
            ("statement_start", Val::Null),
            ("statement_end", Val::Null),
            ("request_database_id", Val::Null),
        ],
    );
    let (driver, trace) = scripted::provider_in_environment(
        "fixture.invalid",
        1433,
        culprit_model::Environment::Production,
        Some(1),
        vec![Ok(vec![azure_row(42), idle_blocker]), Ok(vec![details(0, last), details(1, "SELECT 1")])],
    )
    .unwrap();
    let live = MssqlBinding::bind(driver).live().await.unwrap();
    assert_eq!(trace.close_count(), 1);
    let active = live.sessions.iter().find(|session| session.id == "42").unwrap();
    assert_eq!(active.sql.as_deref(), Some("SELECT 1"));
    assert_eq!(active.sql_context, Some(SessionStatementContext::CurrentRequest));
    let sleeper = live.sessions.iter().find(|session| session.id == "55").unwrap();
    assert_eq!(sleeper.sql.as_deref(), Some(last));
    assert_eq!(sleeper.sql_context, Some(SessionStatementContext::PriorSessionBatch));
    assert_eq!(sleeper.elapsed_ms, None);
    assert_eq!(sleeper.transaction_ms, Some(90_000.0));
    assert_eq!(sleeper.cpu_ms, Some(1000.0));

    let (driver, _) = scripted::provider_in_environment(
        "fixture.invalid",
        1433,
        culprit_model::Environment::Production,
        Some(1),
        vec![Ok(vec![census_row(55, None, "Sleeping")])],
    )
    .unwrap();
    let live = MssqlBinding::bind(driver).live().await.unwrap();
    let session = &live.sessions[0];
    assert!(session.sql.is_none() && session.elapsed_ms.is_none() && session.sql_context.is_none());
    let read = live.activity_census.unwrap();
    assert!(read.is_valid());
    let point = &read.observations[0];
    assert!(
        point.idle
            && point
                .conditions_for_engine(&ActivityPolicy::default(), &culprit_portable_roster::engine_ids::MSSQL)
                .is_empty()
    );
    let SessionNativeContext::Mssql(native) = point.session_context.as_ref().unwrap().native.as_deref().unwrap() else {
        panic!("MSSQL test context")
    };
    assert_eq!(native.elapsed_ms.as_deref(), Some("123456"));

    for (wait, kind) in [("PAGELATCH_EX", WaitResourceKind::MemoryPage), ("PAGEIOLATCH_SH", WaitResourceKind::PageIo)] {
        let row = replace(
            &azure_row(42),
            &[
                ("wait_type", Val::Text(wait.into())),
                ("wait_resource", Val::Text("5:1:4144".into())),
                ("blocking_session_id", Val::Int(-5)),
                ("blocker_generation", Val::Null),
            ],
        );
        let (driver, _) = scripted::provider_in_environment(
            "fixture.invalid",
            1433,
            culprit_model::Environment::Production,
            Some(1),
            vec![Ok(vec![row]), Ok(vec![details(0, "SELECT id FROM dbo.orders")])],
        )
        .unwrap();
        let live = MssqlBinding::bind(driver).live().await.unwrap();
        let session = &live.sessions[0];
        let targets = session.wait_resources.as_ref().unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].kind, kind);
        assert_eq!(targets[0].native.id, "5:1:4144");
        assert!(session.blocked_by.is_none());
    }

    let (driver, trace) = scripted::provider_in_environment(
        "fixture.invalid",
        1433,
        culprit_model::Environment::Production,
        Some(1),
        vec![Ok(vec![azure_row(42)]), Err(scripted::refusal(ErrorCode::PermissionDenied, 300))],
    )
    .unwrap();
    let live = MssqlBinding::bind(driver).live().await.unwrap();
    assert_eq!(live.sessions.len(), 1);
    assert_eq!(live.sessions[0].reads, Some(20.0));
    assert!(live.sessions[0].sql.is_none());
    assert_eq!(live.notes.len(), 1);
    assert_eq!(trace.close_count(), 1);
}

/// SQL Server uses ids below zero for an owner that isn't a session. The live row names every owner that blocks, so what
/// Live counts from its rows can't miss a wait that the census saw.
#[tokio::test]
async fn the_live_row_names_a_blocker_exactly_when_the_census_has_one() {
    for (id, blocks) in [(-2, true), (-3, true), (-4, false), (-5, false), (-6, false)] {
        let row = replace(&azure_row(42), &[("blocking_session_id", Val::Int(id)), ("blocker_generation", Val::Null)]);
        let replies = vec![Ok(vec![row]), Ok(vec![details(0, "SELECT id FROM dbo.orders")])];
        let production = culprit_model::Environment::Production;
        let (driver, _) =
            scripted::provider_in_environment("fixture.invalid", 1433, production, Some(1), replies).unwrap();
        let live = MssqlBinding::bind(driver).live().await.unwrap();
        let census = live.activity_census.unwrap();
        let owners = &census.observations[0].wait.as_ref().unwrap().owners;
        assert_eq!((owners.len(), owners[0].is_blocker()), (1, blocks), "{id}");
        assert_eq!(live.sessions[0].blocked_by, blocks.then(|| id.to_string()), "{id}");
    }
}

#[tokio::test]
async fn bound_activity_census_preserves_selection_mars_and_idle_connection_evidence() {
    let unknown = replace(
        &azure_row(43),
        &[
            ("elapsed_ms", Val::Int(100)),
            ("wait_type", Val::Text("ASYNC_DISKPOOL_LOCK".into())),
            ("wait_ms", Val::Int(40_000)),
            ("blocking_session_id", Val::Int(-5)),
            ("blocker_generation", Val::Null),
        ],
    );
    let request = plain_activity_request();
    let (mut source, _) = open_source(azure_census_replies(database_context(5), vec![unknown]), &request, Some(1));
    let description = source.describe().await.unwrap();
    let rows = observations(drain(source.as_mut(), TelemetryStream::ActivityObservations).await);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let selected = ActivityEvidence::select_for_engine(
        &rows,
        &ActivityPolicy::default(),
        &culprit_portable_roster::engine_ids::MSSQL,
    )
    .unwrap();
    assert!(selected.observations.is_empty() && selected.blocking.is_empty());
    assert!(ActivityCensusRead::new(description, rows, true).unwrap().is_valid());

    let a = replace(
        &census_row(42, Some(0), "Running"),
        &[("session_database_id", Val::Int(4)), ("session_database_name", Val::Text("session-default".into()))],
    );
    let b = replace(
        &a,
        &[
            ("request_id", Val::Int(1)),
            ("request_connection_id", Val::Text("b8a44410-5033-4db1-9e90-79354ab31702".into())),
        ],
    );
    let (mut source, _) = open_source(azure_census_replies(database_context(5), vec![a, b]), &request, Some(1));
    let description = source.describe().await.unwrap();
    let rows = observations(drain(source.as_mut(), TelemetryStream::ActivityObservations).await);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let ids = rows
        .iter()
        .map(|row| {
            let SessionNativeContext::Mssql(native) = row.session_context.as_ref().unwrap().native.as_deref().unwrap()
            else {
                panic!("MSSQL test context")
            };
            native.request_connection_id.as_deref().unwrap()
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(ids.len(), 2);
    assert!(ActivityCensusRead::new(description, rows, true).unwrap().is_valid());

    let idle_conn = with_fields(
        &census_row(55, None, "Sleeping"),
        &[
            ("idle_connection_scope", Val::Bool(true)),
            ("idle_connection_visibility", Val::Bool(true)),
            ("idle_connection_candidates", Val::Int(1)),
            ("idle_connection_id", Val::Text("a8a44410-5033-4db1-9e90-79354ab31702".into())),
            ("idle_connected_without_offset", Val::Text("2019-01-01T00:00:00".into())),
        ],
    );
    let (mut source, _) = open_source(azure_census_replies(database_context(5), vec![idle_conn]), &request, Some(1));
    let description = source.describe().await.unwrap();
    let rows = observations(drain(source.as_mut(), TelemetryStream::ActivityObservations).await);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(
        rows[0]
            .conditions_for_engine(&ActivityPolicy::default(), &culprit_portable_roster::engine_ids::MSSQL)
            .is_empty()
    );
    let SessionNativeContext::Mssql(native) = rows[0].session_context.as_ref().unwrap().native.as_deref().unwrap()
    else {
        panic!("MSSQL test context")
    };
    assert!(matches!(native.idle_connection, Some(MssqlIdleSessionConnection::Observed { .. })));
    assert!(ActivityCensusRead::new(description, rows, true).unwrap().is_valid());
}

#[tokio::test]
async fn bound_replica_members_process_restarts_and_missing_authority_preserve_logical_scope_rules() {
    let request = plain_activity_request();
    let capture = |context: NativeRow, row: NativeRow| {
        let request = request.clone();
        async move {
            let (mut source, _) = open_source(azure_census_replies(context, vec![row]), &request, Some(1));
            let description = source.describe().await.unwrap();
            let rows = observations(drain(source.as_mut(), TelemetryStream::ActivityObservations).await);
            assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
            (description, rows)
        }
    };

    let (primary, _) = capture(database_context(5), azure_row(42)).await;
    let (secondary, _) = capture(
        replace(&database_context(5), &[("updateability", Val::Text("READ_ONLY".into()))]),
        replace(&azure_row(42), &[("updateability", Val::Text("READ_ONLY".into()))]),
    )
    .await;
    assert_eq!(primary.target, secondary.target);
    assert_eq!(primary.partition, secondary.partition);
    assert_eq!(primary.logical_source_id().unwrap(), secondary.logical_source_id().unwrap());
    assert_eq!(secondary.observation.activity().unwrap().database_writable, Some(false));

    let (other, _) = capture(
        replace(&database_context(5), &[("replica_id", Val::Text(OTHER_REPLICA.into()))]),
        replace(&azure_row(42), &[("replica_id", Val::Text(OTHER_REPLICA.into()))]),
    )
    .await;
    assert_eq!(primary.target, other.target);
    assert!(!primary.partition.same_member(&other.partition));
    assert_ne!(primary.logical_source_id().unwrap(), other.logical_source_id().unwrap());
    assert_ne!(primary.captured_range().unwrap().scope_id, other.captured_range().unwrap().scope_id);
    let takes_writes = |poll: &CollectionDescription| poll.diagnostic_scope().unwrap().only_writer;
    assert!(takes_writes(&primary) && takes_writes(&other) && !takes_writes(&secondary));

    let (restarted, _) =
        capture(replace(&database_context(5), &[("local_started_ticks", Val::Int(200))]), azure_row(42)).await;
    assert!(primary.partition.same_member(&restarted.partition));
    assert_eq!(primary.logical_source_id().unwrap(), restarted.logical_source_id().unwrap());
    assert_ne!(primary.captured_range().unwrap().scope_id, restarted.captured_range().unwrap().scope_id);
    assert_ne!(primary.observation.activity().unwrap().epoch, restarted.observation.activity().unwrap().epoch);
    assert!(restarted.server_started_at().is_some(), "the poll of the new process ends what lived in the old one");

    for missing in ["member", "process", "role"] {
        let context = match missing {
            "member" => replace(&database_context(5), &[("replica_id", Val::Null)]),
            "role" => replace(&database_context(5), &[("updateability", Val::Null)]),
            _ => replace(
                &database_context(5),
                &[
                    ("local_process_id", Val::Null),
                    ("local_started_ticks", Val::Null),
                    ("local_started_without_offset", Val::Null),
                ],
            ),
        };
        let row = match missing {
            "member" => replace(&azure_row(42), &[("replica_id", Val::Null)]),
            "role" => replace(&azure_row(42), &[("updateability", Val::Null)]),
            _ => azure_row(42),
        };
        let (description, rows) = capture(context, row).await;
        assert_eq!(rows.len(), 1);
        assert!(!description.is_partition_qualified(), "{missing}");
        assert_eq!(description.server_started_at(), None, "{missing}");
        assert!(description.partition_is_consistent());
        let native = description.observation.activity().unwrap();
        assert!(native.epoch.is_none());
        if missing == "process" {
            // The copy says which one it is, so its sessions can be followed. The poll only says what stays open.
            assert_eq!((native.coverage.state, native.coverage.complete_scope), (SourceState::Collected, true));
            assert_eq!(native.coverage.stopped, None);
            let hidden = native.coverage.hidden_start.as_ref().unwrap();
            assert_eq!(hidden.answer.right.as_deref(), Some("##MS_ServerStateReader##"));
            continue;
        }
        assert_eq!(native.coverage.state, SourceState::Partial);
        assert!(!native.coverage.complete_scope);
        assert_eq!(native.coverage.stopped, Some(CollectionStop::SourceUnavailable));
        assert_eq!(native.coverage.hidden_start, None);
    }
}

#[tokio::test]
async fn bound_measured_profile_admission_enforces_exact_owner_and_retirement_through_binding() {
    let request = plain_activity_request();
    let baseline_context = |writable: bool| {
        let request = request.clone();
        async move {
            let role = if writable { "READ_WRITE" } else { "READ_ONLY" };
            let context = replace(&database_context(5), &[("updateability", Val::Text(role.into()))]);
            let row = replace(&azure_row(42), &[("updateability", Val::Text(role.into()))]);
            let (mut source, _) = open_source(azure_census_replies(context, vec![row]), &request, Some(1));
            let description = source.describe().await.unwrap();
            let _ = drain(source.as_mut(), TelemetryStream::ActivityObservations).await;
            assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
            description.activity_read_context().unwrap()
        }
    };

    for writable in [true, false] {
        let expected = baseline_context(writable).await;
        let active = Arc::new(AtomicBool::new(true));
        let flag = active.clone();
        let admission = baseline_profile_expectation(&request, &expected, move || flag.load(Ordering::Acquire));
        let role = if writable { "READ_WRITE" } else { "READ_ONLY" };
        let context = replace(&database_context(5), &[("updateability", Val::Text(role.into()))]);
        let row = replace(&azure_row(42), &[("updateability", Val::Text(role.into()))]);
        let (driver, trace) =
            scripted::provider("fixture.invalid", 1433, Some(1), azure_census_replies(context, vec![row])).unwrap();
        let mut source = MssqlBinding::bind(driver)
            .telemetry_source(TelemetryRequest::Profiled { request: &request, profile: &admission })
            .unwrap();
        let description = source.describe().await.unwrap();
        assert_eq!(description.observation.activity().unwrap().database_writable, Some(writable));
        let _ = drain(source.as_mut(), TelemetryStream::ActivityObservations).await;
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), 5);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }

    let expected_rw = baseline_context(true).await;
    for field in ["database", "member", "epoch", "role", "unknown-role"] {
        let mut expected = expected_rw.clone();
        match field {
            "database" => {
                let CollectionTarget::Database(db) = &mut expected.target else { unreachable!() };
                db.incarnation = Some("foreign-original-logical-db".into());
            }
            "member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut expected.partition else {
                    unreachable!()
                };
                member.native.id = "foreign-original-member".into();
            }
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut expected.partition else { unreachable!() };
                *epoch = Some("foreign-original-epoch".into());
            }
            "role" => expected.database_writable = Some(false),
            _ => (),
        }
        let admission = baseline_profile_expectation(&request, &expected, || true);
        let context = if field == "unknown-role" {
            replace(&database_context(5), &[("updateability", Val::Null)])
        } else {
            database_context(5)
        };
        let (driver, _) =
            scripted::provider("fixture.invalid", 1433, Some(1), azure_census_replies(context, vec![azure_row(42)]))
                .unwrap();
        let mut source = MssqlBinding::bind(driver)
            .telemetry_source(TelemetryRequest::Profiled { request: &request, profile: &admission })
            .unwrap();
        let error = source.describe().await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{field}");
        assert_eq!(source.query_count(), 2, "{field}: no population or final query");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    let active = Arc::new(AtomicBool::new(false));
    let flag = active.clone();
    let admission = baseline_profile_expectation(&request, &expected_rw, move || flag.load(Ordering::Acquire));
    let (driver, trace) = scripted::provider(
        "fixture.invalid",
        1433,
        Some(1),
        azure_census_replies(database_context(5), vec![azure_row(42)]),
    )
    .unwrap();
    let Err(error) = MssqlBinding::bind(driver)
        .telemetry_source(TelemetryRequest::Profiled { request: &request, profile: &admission })
    else {
        panic!("retired profile must be refused before opening a source");
    };
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert!(trace.calls().is_empty());
    assert_eq!(trace.close_count(), 0);

    let active = Arc::new(AtomicBool::new(true));
    let flag = active.clone();
    let admission = baseline_profile_expectation(&request, &expected_rw, move || flag.load(Ordering::Acquire));
    let (driver, trace) = scripted::provider(
        "fixture.invalid",
        1433,
        Some(1),
        azure_census_replies(database_context(5), vec![azure_row(42)]),
    )
    .unwrap();
    let mut source = MssqlBinding::bind(driver)
        .telemetry_source(TelemetryRequest::Profiled { request: &request, profile: &admission })
        .unwrap();
    active.store(false, Ordering::Release);
    let error = source.describe().await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
}
