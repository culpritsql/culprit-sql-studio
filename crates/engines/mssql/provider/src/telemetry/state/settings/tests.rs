use culprit_core::telemetry::MssqlDataset;
mod managed_instance;
use super::super::*;
use crate::{
    instance::test_support::{epoch, metadata},
    read::ReadResult,
    resources::test_support::{FakeRead, instance_pressure_row, replace},
    value::{Rec, Val},
};
use culprit_core::{Error, ErrorCode, MeasurementScope, SourceState};

fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Settings),
        budget: CollectionBudget::default(),
    }
}
fn authority(at: &str) -> Rec {
    replace(&crate::activity::database_context::tests::row(3), &[("observed_at", Val::Text(at.into()))])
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
        &crate::settings::tests::database(),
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
fn replies() -> Vec<ReadResult<Vec<Rec>>> {
    let mut rows = vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(3))])]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:00Z")]),
        Ok(vec![super::super::tests::clock(true, "2020-01-01T06:00:00Z")]),
    ];
    for row in [properties(), crate::settings::tests::scoped(), server(), crate::settings::tests::options()] {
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
type BoundSource = culprit_core::read_adapter::FrozenSource<
    culprit_core::read_adapter::BoundFrozenReader<
        culprit_mssql_knowledge::catalog::settings::SettingsFrame,
        crate::SourceReadMetrics,
    >,
>;
struct SettingsFixture {
    source: BoundSource,
    trace: Arc<crate::resources::test_support::traced::ReadTrace>,
}
impl std::ops::Deref for SettingsFixture {
    type Target = BoundSource;
    fn deref(&self) -> &Self::Target {
        &self.source
    }
}
impl std::ops::DerefMut for SettingsFixture {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.source
    }
}

fn reader(rows: Vec<ReadResult<Vec<Rec>>>, request: &CollectionRequest) -> FakeRead {
    FakeRead::new(rows).with_generation(1).with_query_limit(super::bounded_budget(&request.budget).max_queries)
}

fn fixture(io: FakeRead, request: &CollectionRequest, admission: Option<&SourceProfileAdmission>) -> SettingsFixture {
    let (reader, trace) = io.traced();
    let approval = admission.map(|admission| {
        culprit_core::facts::mssql::activity_read_approval(request, admission, crate::verify_builtin_safety).unwrap()
    });
    let capture =
        crate::telemetry::settings::from_reader(reader, "fixture.invalid".into(), 1433, &request.budget, approval);
    let source = culprit_core::facts::mssql::bind_settings_capture(
        capture,
        request,
        culprit_core::facts::mssql::bind_reader_work,
    )
    .unwrap();
    SettingsFixture { source, trace }
}
fn settings_source(rows: Vec<ReadResult<Vec<Rec>>>, request: &CollectionRequest) -> SettingsFixture {
    fixture(reader(rows, request), request, None)
}
async fn drain(source: &mut BoundSource) -> Vec<TelemetryRecord> {
    let mut rows = vec![];
    let mut cursor = None;
    loop {
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::SettingObservations, cursor.as_deref()).await.unwrap()
        else {
            panic!("original Settings pages")
        };
        rows.extend(records);
        cursor = next_cursor;
        if cursor.is_none() {
            return rows;
        }
    }
}

#[tokio::test]
async fn boxed_settings_reuse_four_native_families_with_local_authority_and_exact_distinct_scopes() {
    let roster = crate::native_roster();
    let mut source = settings_source(replies(), &request());
    let description = source.describe().await.unwrap();
    let context = description.snapshot_read_context().unwrap();
    assert!(context.has_qualified_local_owner());
    assert!(description.target.database().unwrap().incarnation.is_none());
    let snapshot = description.observation.snapshot().unwrap();
    assert_eq!(snapshot.sources.len(), 4);
    assert!(snapshot.sources.iter().all(|source| source.state == SourceState::Collected));
    let rows = drain(&mut source).await;
    let mut baseline = FakeRead::new(
        [properties(), crate::settings::tests::scoped(), server(), crate::settings::tests::options()]
            .into_iter()
            .map(|row| Ok(vec![row]))
            .collect(),
    );
    let mut expected = Vec::new();
    for kind in crate::settings::Kind::ALL {
        expected.extend(
            crate::settings::read(&mut baseline, kind, 512)
                .await
                .unwrap()
                .into_iter()
                .map(|value| TelemetryRecord::Setting(value.into())),
        );
    }
    assert_eq!(rows, expected, "local qualification must not alter the canonical native decoder values");
    assert_eq!(snapshot.records, rows.len() as u32);
    let values = rows
        .iter()
        .map(|row| match row {
            TelemetryRecord::Setting(value) => value,
            _ => unreachable!(),
        })
        .collect::<Vec<_>>();
    let server = values.iter().find(|value| value.namespace == "sys.configurations").unwrap();
    assert_eq!(server.scope, MeasurementScope::Server);
    assert_eq!(server.value.as_deref(), Some("8"));
    assert_eq!(server.value_in_use.as_deref(), Some("0"));
    let scoped = values.iter().find(|value| value.namespace == "sys.database_scoped_configurations").unwrap();
    assert_eq!(scoped.scope, MeasurementScope::Database);
    assert_eq!(scoped.value.as_deref(), Some("9007199254740993"));
    assert_eq!(scoped.value_for_secondary, None);
    assert!(
        values
            .iter()
            .all(|value| !value.name.contains("culprit_settings_frame") && !value.name.contains("database_id"))
    );
    let capture = CaptureIdentity { observation_id: "local-settings".into(), revision: None };
    for row in rows {
        let original =
            ExportedRecord::new_in(&description, &capture, row, roster.require(&description.target.engine()).unwrap())
                .unwrap();
        assert_eq!(
            serde_json::from_str::<ExportedRecord>(&serde_json::to_string(&original).unwrap()).unwrap(),
            original
        );
    }
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 17);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.trace.closed.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(
        source.trace.sql.lock().unwrap().iter().filter(|call| call.contains("AS culprit_settings_frame")).count(),
        4
    );
    assert!(source.trace.sql.lock().unwrap().iter().all(|call| !call.contains("dm_user_db_resource_governance")));
}

#[tokio::test]
async fn changed_frame_database_name_id_or_role_stops_siblings_even_when_final_authority_would_match() {
    for (field, value) in [
        ("culprit_settings_database_id", Val::Int(8)),
        ("culprit_settings_database_name", Val::Text("foreign".into())),
        ("culprit_settings_updateability", Val::Text("READ_ONLY".into())),
    ] {
        let mut rows = replies();
        rows[8] = Ok(vec![framed_with(crate::settings::tests::scoped(), replace(&control(), &[(field, value)]))]);
        let mut source = settings_source(rows, &request());
        assert_eq!(
            CollectionStop::from_error(&source.describe().await.unwrap_err()),
            CollectionStop::SourceChanged,
            "{field}"
        );
        assert_eq!(source.query_count(), 9);
        assert!(source.read_page(TelemetryStream::SettingObservations, None).await.is_err());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn missing_unknown_or_duplicate_frame_withholds_only_that_completed_family_without_control_columns_becoming_settings()
 {
    for rows in [
        vec![crate::settings::tests::scoped()],
        vec![framed_with(
            crate::settings::tests::scoped(),
            replace(&control(), &[("culprit_settings_updateability", Val::Null)]),
        )],
        vec![framed_with(framed(crate::settings::tests::scoped()), control())],
        vec![],
    ] {
        let mut responses = replies();
        responses[8] = Ok(rows);
        let mut source = settings_source(responses, &request());
        let description = source.describe().await.unwrap();
        let coverage = &description.observation.snapshot().unwrap().sources;
        assert_eq!(coverage[1].state, SourceState::Unavailable);
        assert!(!coverage[1].complete_scope);
        assert_eq!(coverage[2].state, SourceState::Collected);
        assert!(drain(&mut source).await.iter().all(|row|!matches!(row,TelemetryRecord::Setting(value) if value.namespace=="sys.database_scoped_configurations")));
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn native_permission_failure_preserves_independent_configuration_and_measurement_meanings() {
    let mut rows = replies();
    rows[12] = Err(ReadError::Source(Error::new(ErrorCode::PermissionDenied, "fixture denied")));
    let mut source = settings_source(rows, &request());
    let description = source.describe().await.unwrap();
    let coverage = &description.observation.snapshot().unwrap().sources;
    assert_eq!(coverage[3].state, SourceState::Unavailable);
    assert_eq!(coverage[3].error_code, Some(ErrorCode::PermissionDenied));
    assert_eq!(coverage[2].state, SourceState::Collected);
    assert!(
        drain(&mut source)
            .await
            .iter()
            .any(|row| matches!(row,TelemetryRecord::Setting(value) if value.namespace=="sys.configurations"))
    );
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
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
        let mut io = reader(rows, &request());
        let expected = if stop == CollectionStop::CancellationUnconfirmed {
            SourceShutdown::Unconfirmed
        } else {
            SourceShutdown::Quiescent
        };
        io.shutdown = expected;
        let mut source = fixture(io, &request(), None);
        assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), stop);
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
        let mut source = settings_source(rows, &request());
        assert!(source.describe().await.is_err(), "{field}");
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
        let mut source = settings_source(rows, &request());
        assert!(source.describe().await.is_err());
        assert_eq!(source.query_count(), 4);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    let mut source = fixture(FakeRead::new(replies()), &request(), None);
    assert!(source.describe().await.is_err());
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
        let mut source = settings_source(rows, &request());
        source.describe().await.unwrap();
        drain(&mut source).await;
        assert!(!matches!(source.finish().await, Ok(SourceCompletion::Verified)), "{field}");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    let mut rows = replies();
    rows[15] = Ok(vec![epoch(101)]);
    let mut source = settings_source(rows, &request());
    source.describe().await.unwrap();
    drain(&mut source).await;
    assert!(!matches!(source.finish().await, Ok(SourceCompletion::Verified)));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let mut source = fixture(reader(replies(), &request()).change_generation_at(15), &request(), None);
    source.describe().await.unwrap();
    drain(&mut source).await;
    assert!(!matches!(source.finish().await, Ok(SourceCompletion::Verified)));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn operational_uses_its_own_local_file_owner_while_unrelated_plan_cache_remains_azure_only() {
    for dataset in [SnapshotDataset::Operational, SnapshotDataset::Mssql(MssqlDataset::PlanCacheSummary)] {
        let mut request = request();
        request.selection = CollectionSelection::plain_snapshot(dataset);
        let authority = subject::DatabaseAuthority::for_source(dataset, &request.subject).unwrap();
        let mut replies = vec![Ok(vec![Rec::of(&[("edition", Val::Int(3))])])];
        let (expected, queries) = if dataset == SnapshotDataset::Operational {
            assert!(matches!(authority, subject::DatabaseAuthority::LocalFiles));
            replies
                .push(Err(ReadError::Source(Error::new(ErrorCode::PermissionDenied, "fixture native owner denied"))));
            (ErrorCode::PermissionDenied, 2)
        } else {
            assert!(matches!(authority, subject::DatabaseAuthority::AzureOnly));
            (ErrorCode::Unsupported, 1)
        };
        let (reader, trace) =
            FakeRead::new(replies).with_generation(1).with_query_limit(native_budget(&request).max_queries).traced();
        let mut source: Box<dyn TelemetrySource> = if dataset == SnapshotDataset::Operational {
            Box::new(StateSource::with_io(reader, &request, "fixture.invalid".into(), 1433).unwrap())
        } else {
            let point = crate::QueryPlanPoint::CacheSummary;
            let native = crate::telemetry::query_plan::from_reader(
                reader,
                point,
                request.budget.max_snapshot_rows,
                "fixture.invalid".into(),
                1433,
            );
            Box::new(
                culprit_core::facts::mssql::bind_query_plan_capture(
                    native,
                    point,
                    &request,
                    culprit_core::facts::mssql::bind_reader_work,
                )
                .unwrap(),
            )
        };
        assert_eq!(source.describe().await.unwrap_err().code, expected);
        assert_eq!(source.query_count(), queries);
        assert!(source.finish().await.is_err(), "no failed owner can verify a Settings or file census");
        assert_eq!(source.query_count(), queries, "failed ownership adds no population or final dispatch");
        assert!(trace.sql.lock().unwrap().iter().all(|call| !call.contains("culprit_settings_frame")));
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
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
    let mut request = request();
    request.budget.max_queries = 16;
    let mut source = settings_source(replies(), &request);
    source.describe().await.unwrap();
    drain(&mut source).await;
    assert_eq!(CollectionStop::from_error(&source.finish().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), 16);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_valid_foreign_database_property_row_cannot_borrow_the_batch_authority() {
    let mut rows = replies();
    rows[6] = Ok(vec![framed(crate::settings::tests::database())]);
    let mut source = settings_source(rows, &request());
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 7);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_changed_held_connection_cannot_dispatch_the_catalog_batch_under_the_old_owner() {
    let mut source = fixture(reader(replies(), &request()).change_generation_at(6), &request(), None);
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn an_actual_property_role_cannot_contradict_the_original_batch_role() {
    let mut rows = replies();
    rows[6] = Ok(vec![framed(replace(&properties(), &[("updateability", Val::Text("READ_ONLY".into()))]))]);
    let mut source = settings_source(rows, &request());
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 7);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_later_catalog_row_cannot_borrow_the_first_rows_native_authority() {
    let mut rows = replies();
    rows[8] = Ok(vec![
        framed(crate::settings::tests::scoped()),
        framed_with(
            crate::settings::tests::scoped(),
            replace(&control(), &[("culprit_settings_database_id", Val::Int(8))]),
        ),
    ]);
    let mut source = settings_source(rows, &request());
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 9);
    assert!(source.read_page(TelemetryStream::SettingObservations, None).await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn profiled_settings_bind_builtin_safety_emit_snapshot_acquisition_and_refuse_untested_major() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let recipe = crate::telemetry::recipes().into_iter().find(|r| r.id == "mssql.settings").unwrap();
    let RecipeAdmission::BuiltinSafety(policy) = recipe.admission else { panic!() };
    let mut bounded = request();
    bounded.budget = recipe.budget.clone();
    let active = Arc::new(AtomicBool::new(true));
    let flag = active.clone();
    let admission = SourceProfileAdmission::for_builtin(
        digest(b"mssql-settings-route"),
        *policy,
        None,
        bounded.budget.clone(),
        move || flag.load(Ordering::Acquire),
    )
    .unwrap();

    let mut source = fixture(reader(replies(), &bounded), &bounded, Some(&admission));
    let description = source.describe().await.unwrap();
    assert!(description.partition_is_consistent());
    assert_eq!(
        description.observation.snapshot_settings_context(),
        Some(&NativeSettingsContext { format: NativeSettingsFormat::MssqlSettings, version: "16".into() })
    );
    assert_eq!(description.observation.snapshot_acquisition_context().unwrap().database_writable, Some(true));
    let rows = drain(&mut source).await;
    assert!(!rows.is_empty());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let mut retired = fixture(reader(replies(), &bounded), &bounded, Some(&admission));
    retired.describe().await.unwrap();
    let dispatches = retired.query_count();
    retired.trace.retired.store(true, Ordering::SeqCst);
    assert_eq!(
        CollectionStop::from_error(&retired.read_page(TelemetryStream::SettingObservations, None).await.unwrap_err()),
        CollectionStop::SourceChanged
    );
    assert_eq!(retired.query_count(), dispatches, "a buffered page cannot renew the retired socket");
    assert_eq!(retired.close().await, SourceShutdown::Quiescent);

    // SQL Server 2019 (major 15) is refused before reading setting catalogs under builtin safety.
    let mut sql15 = replies();
    sql15[1] = Ok(vec![replace(&metadata(), &[("major", Val::Text("15".into()))])]);
    sql15[3] = Ok(vec![replace(&authority("2020-01-01T06:00:00Z"), &[("major", Val::Int(15))])]);
    let mut refused = fixture(reader(sql15, &bounded), &bounded, Some(&admission));
    assert_eq!(CollectionStop::from_error(&refused.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(refused.query_count(), 4);
    assert_eq!(refused.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn profiled_azure_sql_settings_operational_and_waits_bind_target_authority_and_verify_completion() {
    let azure_identity = Rec::of(&[
        ("database_name", Val::Text("sample".into())),
        ("incarnation", Val::Text("logical-guid".into())),
        ("physical_incarnation", Val::Text("physical-guid".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
    ]);
    // 1. Settings under Standard profile on Azure SQL Database (edition = 5).
    let settings_recipe = crate::telemetry::recipes().into_iter().find(|r| r.id == "mssql.settings").unwrap();
    let RecipeAdmission::BuiltinSafety(settings_policy) = settings_recipe.admission else { panic!() };
    let settings_req = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Settings),
        budget: settings_recipe.budget.clone(),
    };
    let settings_admission = SourceProfileAdmission::for_builtin(
        digest(b"azure-settings-route"),
        *settings_policy,
        None,
        settings_req.budget.clone(),
        || true,
    )
    .unwrap();
    let mut settings_rows = vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![azure_identity.clone()]),
        Ok(vec![super::super::tests::clock(true, "2020-01-01T06:02:00Z")]),
    ];
    for row in [crate::settings::tests::database(), crate::settings::tests::scoped(), crate::settings::tests::options()]
    {
        settings_rows.extend([Ok(vec![super::super::tests::pressure(false)]), Ok(vec![row])]);
    }
    settings_rows
        .extend([Ok(vec![super::super::tests::clock(true, "2020-01-01T06:02:01Z")]), Ok(vec![azure_identity.clone()])]);
    let mut settings_src = fixture(reader(settings_rows, &settings_req), &settings_req, Some(&settings_admission));
    let desc = settings_src.describe().await.unwrap();
    assert_eq!(desc.partition, SourcePartition::Target);
    assert_eq!(desc.target.database().unwrap().incarnation.as_deref(), Some("logical-guid"));
    assert!(!drain(&mut settings_src).await.is_empty());
    assert_eq!(settings_src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(settings_src.close().await, SourceShutdown::Quiescent);

    // 2. WaitCounters under Standard profile on Azure SQL Database (edition = 5).
    let waits_recipe = crate::telemetry::recipes().into_iter().find(|r| r.id == "mssql.wait-counters").unwrap();
    let RecipeAdmission::BuiltinSafety(waits_policy) = waits_recipe.admission else { panic!() };
    let waits_req = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::WaitCounters)),
        budget: waits_recipe.budget.clone(),
    };
    let waits_admission = SourceProfileAdmission::for_builtin(
        digest(b"azure-waits-route"),
        *waits_policy,
        None,
        waits_req.budget.clone(),
        || true,
    )
    .unwrap();
    let waits_rows = vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![azure_identity.clone()]),
        Ok(vec![super::super::tests::clock(false, "2020-01-01T06:02:00Z")]),
        Ok(vec![super::super::tests::pressure(false)]),
        Ok(vec![]),
        Ok(vec![super::super::tests::clock(false, "2020-01-01T06:02:01Z")]),
        Ok(vec![azure_identity]),
    ];
    let mut waits_src =
        StateSource::with_io(FakeRead::new(waits_rows).with_generation(1), &waits_req, "fixture.invalid".into(), 1433)
            .unwrap();
    let guard = culprit_core::read_adapter::SourceProfileGuard::new(&waits_req, &waits_admission).unwrap();
    waits_src.builtin_policy = guard.builtin_policy().cloned();
    waits_src.profile = Some(guard);
    let waits_desc = waits_src.describe().await.unwrap();
    assert_eq!(waits_desc.partition, SourcePartition::Target);
    waits_src.read_page(TelemetryStream::WaitCounterSamples, None).await.unwrap();
    assert_eq!(waits_src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(waits_src.close().await, SourceShutdown::Quiescent);
}
