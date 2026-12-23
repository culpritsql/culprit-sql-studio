mod managed_instance;
use super::super::*;
use crate::instance::test_support::{epoch, metadata};
use crate::read::ReadResult;
use crate::resources::test_support::refusal;
use crate::resources::test_support::{FakeRead, replace};
use crate::telemetry::frozen;
use crate::telemetry::frozen::FrozenCapture;
use crate::value::{Rec, Val};
use culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row;
use culprit_mssql_knowledge::{
    catalog::reads::settings::capture::SettingsRequest,
    resources::counter_capture::{CounterRead, CounterRows},
    session::Opening,
};

fn budget() -> CollectionBudget {
    CollectionBudget::default()
}
fn authority(at: &str) -> Rec {
    replace(
        &culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row(3),
        &[("observed_at", Val::Text(at.into()))],
    )
}
fn control() -> Rec {
    Rec::of(&[
        ("culprit_settings_frame", Val::Int(1)),
        ("culprit_settings_database_id", Val::Int(7)),
        ("culprit_settings_database_name", Val::Text("shop".into())),
        ("culprit_settings_updateability", Val::Text("READ_WRITE".into())),
    ])
}
fn framed_with(row: Rec, control: Rec) -> Rec {
    let columns = control.columns().chain(row.columns()).map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    Rec::of(&columns)
}
fn framed(row: Rec) -> Rec {
    framed_with(row, control())
}

fn properties() -> Rec {
    replace(
        &culprit_mssql_knowledge::catalog::reads::settings::fixture::database(),
        &[
            ("selected_database_id", Val::Int(7)),
            ("catalog_database_id", Val::Int(7)),
            ("local_role_catalog_id", Val::Int(7)),
            ("database_name", Val::Text("shop".into())),
            ("selected_database", Val::Text("shop".into())),
        ],
    )
}
fn server() -> Rec {
    Rec::of(&[
        ("name", Val::Text("max degree of parallelism".into())),
        ("value", Val::Text("8".into())),
        ("value_in_use", Val::Text("0".into())),
    ])
}
pub(in crate::telemetry) fn replies() -> Vec<ReadResult<Vec<Rec>>> {
    let mut rows = vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(3))])]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:00Z")]),
        Ok(vec![super::super::tests::clock(true, "2020-01-01T06:00:00Z")]),
    ];
    for row in [
        properties(),
        culprit_mssql_knowledge::catalog::reads::settings::fixture::scoped(),
        server(),
        culprit_mssql_knowledge::catalog::reads::settings::fixture::options(),
    ] {
        rows.push(Ok(vec![instance_pressure_row()]));
        rows.push(Ok(vec![framed(row)]));
    }
    rows.extend([
        Ok(vec![super::super::tests::clock(true, "2020-01-01T06:02:01Z")]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![authority("2020-01-01T06:02:02Z")]),
    ]);
    rows
}
struct SettingsFixture {
    source: FrozenCapture<SettingsRequest>,
    trace: Arc<crate::resources::test_support::traced::ReadTrace>,
}
impl std::ops::Deref for SettingsFixture {
    type Target = dyn NativeFrozenCapture<Frame = culprit_mssql_knowledge::catalog::settings::SettingsFrame, Work = SourceReadMetrics>;
    fn deref(&self) -> &Self::Target {
        &*self.source
    }
}
impl std::ops::DerefMut for SettingsFixture {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut *self.source
    }
}

fn reader(rows: Vec<ReadResult<Vec<Rec>>>, budget: &CollectionBudget) -> FakeRead {
    FakeRead::new(rows).with_generation(1).with_query_limit(super::bounded_budget(budget).max_queries)
}

async fn settings_approval(mut original: FakeRead) -> crate::activity::ActivityApproval {
    use crate::telemetry::subject::DatabaseAuthority;
    use culprit_mssql_knowledge::database_identity::GovernanceProjection;
    let owner = DatabaseAuthority::LocalDatabase
        .read(&mut original, "fixture.invalid", 1433, GovernanceProjection::Identity)
        .await
        .unwrap()
        .identity;
    crate::telemetry::scripted_profile::builtin(owner.target(), owner.partition().unwrap(), Some(true), || true)
}

fn fixture(
    io: FakeRead,
    budget: &CollectionBudget,
    approval: Option<crate::activity::ActivityApproval>,
) -> SettingsFixture {
    let (reader, trace) = io.traced();
    let approval = approval.as_ref().map(crate::activity::ActivityApproval::binding);
    let opening = Opening { approval, ..frozen::tests::opening(CollectionSubject::Database, budget.clone()) };
    let source = frozen::on_session(reader, SettingsRequest, opening).unwrap();
    SettingsFixture { source, trace }
}
fn settings_source(rows: Vec<ReadResult<Vec<Rec>>>, budget: &CollectionBudget) -> SettingsFixture {
    fixture(reader(rows, budget), budget, None)
}

#[tokio::test]
async fn boxed_settings_reuse_four_native_families_with_local_authority_and_exact_distinct_scopes() {
    let mut source = settings_source(replies(), &budget());
    let frame = source.observe().await.unwrap();
    assert!(frame.context.has_qualified_local_owner());
    assert!(frame.context.target.database().unwrap().incarnation.is_none());
    assert_eq!(frame.coverage.len(), 4);
    assert!(frame.coverage.iter().all(|source| source.state == SourceState::Collected));
    let mut baseline = FakeRead::new(
        [
            properties(),
            culprit_mssql_knowledge::catalog::reads::settings::fixture::scoped(),
            server(),
            culprit_mssql_knowledge::catalog::reads::settings::fixture::options(),
        ]
        .into_iter()
        .map(|row| Ok(vec![row]))
        .collect(),
    );
    let mut expected = Vec::new();
    for kind in crate::settings::Kind::ALL {
        expected.extend(crate::settings::read(&mut baseline, kind, 512).await.unwrap());
    }
    assert_eq!(frame.values, expected, "local qualification must not alter the canonical native decoder values");
    let server = frame.values.iter().find(|value| value.catalog.namespace() == "sys.configurations").unwrap();
    assert_eq!(server.catalog.scope(), MeasurementScope::Server);
    assert_eq!(server.value.as_deref(), Some("8"));
    assert_eq!(server.value_in_use.as_deref(), Some("0"));
    let scoped =
        frame.values.iter().find(|value| value.catalog.namespace() == "sys.database_scoped_configurations").unwrap();
    assert_eq!(scoped.catalog.scope(), MeasurementScope::Database);
    assert_eq!(scoped.value.as_deref(), Some("9007199254740993"));
    assert_eq!(scoped.value_for_secondary, None);
    assert!(
        frame
            .values
            .iter()
            .all(|value| !value.name.contains("culprit_settings_frame") && !value.name.contains("database_id"))
    );
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 17);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.trace.closed.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(
        source.trace.calls.lock().unwrap().iter().filter(|call| call.sql.contains("AS culprit_settings_frame")).count(),
        4
    );
    assert!(source.trace.calls.lock().unwrap().iter().all(|call| !call.sql.contains("dm_user_db_resource_governance")));
}

#[tokio::test]
async fn changed_frame_database_name_id_or_role_stops_siblings_even_when_final_authority_would_match() {
    for (field, value) in [
        ("culprit_settings_database_id", Val::Int(8)),
        ("culprit_settings_database_name", Val::Text("foreign".into())),
        ("culprit_settings_updateability", Val::Text("READ_ONLY".into())),
    ] {
        let mut rows = replies();
        rows[8] = Ok(vec![framed_with(
            culprit_mssql_knowledge::catalog::reads::settings::fixture::scoped(),
            replace(&control(), &[(field, value)]),
        )]);
        let mut source = settings_source(rows, &budget());
        assert_eq!(
            CollectionStop::from_error(&source.observe().await.err().unwrap()),
            CollectionStop::SourceChanged,
            "{field}"
        );
        assert_eq!(source.query_count(), 9);
        assert!(source.verify().await.is_err());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn missing_unknown_or_duplicate_frame_withholds_only_that_completed_family_without_control_columns_becoming_settings()
 {
    for rows in [
        vec![culprit_mssql_knowledge::catalog::reads::settings::fixture::scoped()],
        vec![framed_with(
            culprit_mssql_knowledge::catalog::reads::settings::fixture::scoped(),
            replace(&control(), &[("culprit_settings_updateability", Val::Null)]),
        )],
        vec![framed_with(framed(culprit_mssql_knowledge::catalog::reads::settings::fixture::scoped()), control())],
        vec![],
    ] {
        let mut responses = replies();
        responses[8] = Ok(rows);
        let mut source = settings_source(responses, &budget());
        let frame = source.observe().await.unwrap();
        assert_eq!(frame.coverage[1].state, SourceState::Unavailable);
        assert!(!frame.coverage[1].complete_scope);
        assert_eq!(frame.coverage[2].state, SourceState::Collected);
        assert!(frame.values.iter().all(|value| value.catalog.namespace() != "sys.database_scoped_configurations"));
        assert!(source.verify().await.unwrap());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn native_permission_failure_preserves_independent_configuration_and_measurement_meanings() {
    let mut rows = replies();
    rows[12] = Err(refusal(ErrorCode::PermissionDenied, 300));
    let mut source = settings_source(rows, &budget());
    let frame = source.observe().await.unwrap();
    assert_eq!(frame.coverage[3].state, SourceState::Unavailable);
    assert_eq!(frame.coverage[3].error_code, Some(ErrorCode::PermissionDenied));
    assert_eq!(frame.coverage[2].state, SourceState::Collected);
    assert!(frame.values.iter().any(|value| value.catalog.namespace() == "sys.configurations"));
    assert!(source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn cancelled_or_unconfirmed_original_read_stops_without_dispatching_sibling_batches() {
    for stop in [
        CollectionStop::Cancelled,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::TimedOut,
        CollectionStop::Pressure,
    ] {
        let mut rows = replies();
        rows[8] = Err(ReadError::Stopped(stop));
        let mut io = reader(rows, &budget());
        let expected = if stop == CollectionStop::CancellationUnconfirmed {
            SourceShutdown::Unconfirmed
        } else {
            SourceShutdown::Quiescent
        };
        io.shutdown = expected;
        let mut source = fixture(io, &budget(), None);
        assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), stop);
        assert_eq!(source.query_count(), 9);
        assert_eq!(source.close().await, expected);
        assert_eq!(source.trace.closed.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
#[tokio::test]
async fn missing_or_nonprimary_owner_and_unsupported_platform_never_read_settings() {
    for (field, value) in [
        ("database_guid", Val::Null),
        ("recovery_fork_guid", Val::Null),
        ("updateability", Val::Null),
        ("updateability", Val::Text("READ_ONLY".into())),
    ] {
        let mut rows = replies();
        rows[3] = Ok(vec![replace(&authority("2020-01-01T06:00:00Z"), &[(field, value)])]);
        let mut source = settings_source(rows, &budget());
        assert!(source.observe().await.is_err(), "{field}");
        assert_eq!(source.query_count(), 4);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    for (edition, major) in [(2, 12), (3, 12), (4, 12)] {
        let mut rows = replies();
        rows[0] = Ok(vec![Rec::of(&[("edition", Val::Int(edition))])]);
        rows[1] =
            Ok(vec![replace(&metadata(), &[("edition", Val::Int(edition)), ("major", Val::Text(major.to_string()))])]);
        rows[3] = Ok(vec![replace(
            &authority("2020-01-01T06:00:00Z"),
            &[("edition", Val::Int(edition)), ("major", Val::Int(major))],
        )]);
        let mut source = settings_source(rows, &budget());
        assert!(source.observe().await.is_err());
        assert_eq!(source.query_count(), 4);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    let mut source = fixture(FakeRead::new(replies()).without_generation(), &budget(), None);
    assert!(source.observe().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn final_database_process_socket_role_and_clock_change_withdraw_completion() {
    for (field, value) in [
        ("database_guid", Val::Text("changed".into())),
        ("selected_database_id", Val::Int(8)),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("observed_at", Val::Text("2019-01-01T00:00:00Z".into())),
    ] {
        let mut rows = replies();
        rows[16] = Ok(vec![replace(&authority("2020-01-01T06:02:02Z"), &[(field, value)])]);
        let mut source = settings_source(rows, &budget());
        source.observe().await.unwrap();
        assert!(!matches!(source.verify().await, Ok(true)), "{field}");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    let mut rows = replies();
    rows[15] = Ok(vec![epoch(101)]);
    let mut source = settings_source(rows, &budget());
    source.observe().await.unwrap();
    assert!(!matches!(source.verify().await, Ok(true)));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let mut source = fixture(reader(replies(), &budget()).change_generation_at(15), &budget(), None);
    source.observe().await.unwrap();
    assert!(!matches!(source.verify().await, Ok(true)));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn operational_uses_its_own_local_file_owner_while_unrelated_plan_cache_remains_azure_only() {
    for operational in [true, false] {
        let budget = budget();
        let mut replies = vec![Ok(vec![Rec::of(&[("edition", Val::Int(3))])])];
        let (expected, queries) = if operational {
            replies.push(Err(refusal(ErrorCode::PermissionDenied, 300)));
            (ErrorCode::PermissionDenied, 2)
        } else {
            (ErrorCode::Unsupported, 1)
        };
        let io = FakeRead::new(replies).with_generation(1);
        let trace = if operational {
            let mut source = super::super::operational(io, &CollectionSubject::Database, &budget).unwrap();
            assert_eq!(source.observe().await.err().unwrap().code, expected);
            assert_eq!(source.query_count(), queries);
            assert!(source.verify().await.is_err(), "no failed owner can verify a Settings or file census");
            assert_eq!(source.query_count(), queries, "failed ownership adds no population or final dispatch");
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
            source.trace
        } else {
            let mut source = crate::telemetry::frozen::tests::scripted(
                "mssql.plan-cache-summary",
                io,
                crate::QueryPlanPoint::CacheSummary,
                &CollectionSubject::Database,
                &budget,
                None,
            )
            .unwrap();
            assert_eq!(source.observe().await.err().unwrap().code, expected);
            assert_eq!(source.query_count(), queries);
            assert!(source.verify().await.is_err(), "no failed owner can verify a Settings or file census");
            assert_eq!(source.query_count(), queries, "failed ownership adds no population or final dispatch");
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
            source.trace
        };
        assert!(trace.calls.lock().unwrap().iter().all(|call| !call.sql.contains("culprit_settings_frame")));
    }
}
#[test]
fn settings_limits_intersect_every_independent_caller_bound() {
    let upper = super::bounded_budget(&CollectionBudget::upper_limits());
    assert_eq!(upper.max_queries, 18);
    assert_eq!(upper.max_snapshot_rows, 512);
    assert_eq!(upper.page_rows, 64);
    assert_eq!(upper.statement_timeout_ms, 1000);
    assert_eq!(upper.total_timeout_ms, 15000);
    let requested = CollectionBudget {
        max_queries: 7,
        max_snapshot_rows: 4,
        page_rows: 1,
        page_bytes: 1024,
        total_bytes: 2048,
        max_pages: 3,
        statement_timeout_ms: 20,
        total_timeout_ms: 40,
        ..Default::default()
    };
    assert_eq!(super::bounded_budget(&requested), requested);
}
#[tokio::test]
async fn smaller_query_cap_cannot_skip_the_original_final_authority_check() {
    let mut budget = budget();
    budget.max_queries = 16;
    let mut source = settings_source(replies(), &budget);
    source.observe().await.unwrap();
    assert_eq!(CollectionStop::from_error(&source.verify().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), 16);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_valid_foreign_database_property_row_cannot_borrow_the_batch_authority() {
    let mut rows = replies();
    rows[6] = Ok(vec![framed(culprit_mssql_knowledge::catalog::reads::settings::fixture::database())]);
    let mut source = settings_source(rows, &budget());
    assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 7);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_changed_held_connection_cannot_dispatch_the_catalog_batch_under_the_old_owner() {
    let mut source = fixture(reader(replies(), &budget()).change_generation_at(6), &budget(), None);
    assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn an_actual_property_role_cannot_contradict_the_original_batch_role() {
    let mut rows = replies();
    rows[6] = Ok(vec![framed(replace(&properties(), &[("updateability", Val::Text("READ_ONLY".into()))]))]);
    let mut source = settings_source(rows, &budget());
    assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 7);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_later_catalog_row_cannot_borrow_the_first_rows_native_authority() {
    let mut rows = replies();
    rows[8] = Ok(vec![
        framed(culprit_mssql_knowledge::catalog::reads::settings::fixture::scoped()),
        framed_with(
            culprit_mssql_knowledge::catalog::reads::settings::fixture::scoped(),
            replace(&control(), &[("culprit_settings_database_id", Val::Int(8))]),
        ),
    ]);
    let mut source = settings_source(rows, &budget());
    assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 9);
    assert!(source.verify().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn profiled_settings_bind_builtin_safety_emit_snapshot_acquisition_and_refuse_untested_major() {
    use std::sync::atomic::Ordering;
    let bounded = super::bounded_budget(&budget());
    let approve = || settings_approval(reader(replies(), &bounded));

    let mut source = fixture(reader(replies(), &bounded), &bounded, Some(approve().await));
    let frame = source.observe().await.unwrap();
    let version = frame.version.as_ref().unwrap();
    assert!(!version.managed_instance);
    assert_eq!(version.major, 16);
    assert_eq!(frame.context.database_writable, Some(true));
    assert!(!frame.values.is_empty());
    assert!(source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let mut retired = fixture(reader(replies(), &bounded), &bounded, Some(approve().await));
    retired.observe().await.unwrap();
    let dispatches = retired.query_count();
    retired.trace.retired.store(true, Ordering::SeqCst);
    assert_eq!(CollectionStop::from_error(&retired.check_lifetime().unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(retired.query_count(), dispatches, "a buffered page cannot renew the retired socket");
    assert_eq!(retired.close().await, SourceShutdown::Quiescent);

    // SQL Server 2019 (major 15) is refused before reading setting catalogs under builtin safety.
    let mut sql15 = replies();
    sql15[1] = Ok(vec![replace(&metadata(), &[("major", Val::Text("15".into()))])]);
    sql15[3] = Ok(vec![replace(&authority("2020-01-01T06:00:00Z"), &[("major", Val::Int(15))])]);
    let mut refused = fixture(reader(sql15, &bounded), &bounded, Some(approve().await));
    assert_eq!(CollectionStop::from_error(&refused.observe().await.err().unwrap()), CollectionStop::SourceChanged);
    assert_eq!(refused.query_count(), 4);
    assert_eq!(refused.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn profiled_azure_sql_settings_and_waits_bind_the_same_database_and_verify_completion() {
    let azure_identity = Rec::of(&[
        ("database_name", Val::Text("sample".into())),
        ("incarnation", Val::Text("logical-guid".into())),
        ("physical_incarnation", Val::Text("physical-guid".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
    ]);
    // 1. Settings under Standard profile on Azure SQL Database (edition = 5).
    let settings_budget = super::bounded_budget(&budget());
    let original = reader(
        vec![Ok(vec![Rec::of(&[("edition", Val::Int(5))])]), Ok(vec![azure_identity.clone()])],
        &settings_budget,
    );
    let approval = settings_approval(original).await;
    let mut settings_rows = vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![azure_identity.clone()]),
        Ok(vec![super::super::tests::clock(true, "2020-01-01T06:02:00Z")]),
    ];
    for row in [
        culprit_mssql_knowledge::catalog::reads::settings::fixture::database(),
        culprit_mssql_knowledge::catalog::reads::settings::fixture::scoped(),
        culprit_mssql_knowledge::catalog::reads::settings::fixture::options(),
    ] {
        settings_rows.extend([Ok(vec![super::super::tests::pressure(false)]), Ok(vec![row])]);
    }
    settings_rows
        .extend([Ok(vec![super::super::tests::clock(true, "2020-01-01T06:02:01Z")]), Ok(vec![azure_identity.clone()])]);
    let mut settings_src = fixture(reader(settings_rows, &settings_budget), &settings_budget, Some(approval));
    let frame = settings_src.observe().await.unwrap();
    assert_eq!(frame.context.partition, SourcePartition::Target);
    assert_eq!(frame.context.target.database().unwrap().incarnation.as_deref(), Some("logical-guid"));
    assert!(!frame.values.is_empty());
    assert!(settings_src.verify().await.unwrap());
    assert_eq!(settings_src.close().await, SourceShutdown::Quiescent);

    // 2. WaitCounters under Standard profile on Azure SQL Database (edition = 5).
    let waits_budget = culprit_mssql_knowledge::resources::counter_capture::wait_budget(&CollectionBudget::default());
    let approval = crate::telemetry::scripted_profile::builtin(
        frame.context.target.clone(),
        frame.context.partition.clone(),
        Some(true),
        || true,
    );
    let waits_rows = vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![azure_identity.clone()]),
        Ok(vec![super::super::tests::clock(false, "2020-01-01T06:02:00Z")]),
        Ok(vec![super::super::tests::pressure(false)]),
        Ok(vec![culprit_mssql_knowledge::activity::reads::waits::fixture::row("WRITELOG", 91)]),
        Ok(vec![super::super::tests::clock(false, "2020-01-01T06:02:01Z")]),
        Ok(vec![azure_identity]),
    ];
    let mut waits_src = crate::telemetry::frozen::tests::scripted(
        "mssql.wait-counters",
        FakeRead::new(waits_rows).with_generation(1),
        CounterRead::Waits,
        &CollectionSubject::Database,
        &waits_budget,
        Some(approval),
    )
    .unwrap();
    let waits_frame = waits_src.observe().await.unwrap();
    assert_eq!(waits_frame.context.target, frame.context.target);
    assert_eq!(waits_frame.context.partition, SourcePartition::Target);
    let Some(CounterRows::Waits(records)) = waits_frame.rows else { panic!("native wait counter") };
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].name, "WRITELOG");
    assert_eq!(records[0].wait_time_ms.get(), 91);
    assert!(waits_src.verify().await.unwrap());
    assert_eq!(waits_src.close().await, SourceShutdown::Quiescent);
}
