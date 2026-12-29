//! Exercise the native Hyperscale log-components reader and its host binding on standalone and source-read scopes.

use crate::mssql::telemetry::{EngineSignal, MssqlDiagnosticSignal};
use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::diagnostic_signal::WaitingRequest;
use culprit_mssql_portable::capture::MssqlQuestion;

use super::*;
use crate::mssql::captures::LogicalBinding;
use culprit_core::telemetry::BuiltinCaptureFiles;
use culprit_model::{
    CaptureIdentity, CaptureRevision, coverage::StateSourceCoverage, plan::digest, time::SourceContinuity,
};
use culprit_mssql_host::native::{LogicalCapture, LogicalRead::HyperscaleLogComponents};
use culprit_protocol::{
    ActivityPopulation, ActivitySnapshotDescription, ActivityWaitClass, CollectionBudget, CollectionSubject,
    DiagnosticEvidenceRef, LocalResourceReadScope, SourcePartition, SourceShutdown,
};
use culprit_read::{ReadBatch, SnapshotSource};
use scripted::{StreamScript, cache as cache_rows};

const STANDALONE_QUERY_COUNT: u32 = 8;

type Source = SnapshotSource<BuiltinCaptureFiles, LogicalCapture, LogicalBinding>;

fn layout_row() -> NativeRow {
    NativeRow::of(&[
        ("edition", Val::Int(5)),
        ("database_edition", Val::Text("Hyperscale".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("database_id", Val::Int(5)),
        ("performance_visibility", Val::Int(1)),
        ("supported_columns", Val::Int(10)),
        ("configured_rate_columns", Val::Int(1)),
    ])
}

fn native_row() -> NativeRow {
    NativeRow::of(&[
        ("database_id", Val::Int(5)),
        ("replica_id", Val::Null),
        ("file_id", Val::Int(1)),
        ("component_id", Val::Text("00000001-2222-3333-4444-555555555555".into())),
        ("role", Val::Int(1)),
        ("role_desc", Val::Null),
        ("current_max_log_rate_bps", Val::Int(9_007_199_254_740_993)),
        ("catchup_rate_bps", Val::Int(0)),
        ("catchup_distance_bytes", Val::Int(i64::MAX)),
        ("last_reported_time_without_offset", Val::Null),
        ("configured_max_log_rate_bps", Val::Int(9_007_199_254_740_995)),
    ])
}

fn bind(request: &CollectionRequest, script: StreamScript) -> (Source, Arc<ReadTrace>) {
    let (binding, focus) = LogicalBinding::admit(request, HyperscaleLogComponents).unwrap();
    let (native, trace) = script.hyperscale(&request.budget, focus).unwrap();
    (SnapshotSource::new(native, binding, request).unwrap(), trace)
}

fn standalone_source(final_layout: NativeRow) -> (Source, Arc<ReadTrace>) {
    let script = StreamScript {
        replies: vec![
            Ok(vec![NativeRow::of(&[("edition", Val::Int(5))])]),
            Ok(vec![cache_rows::grant_authority("2020-01-01T06:02:00Z")]),
            Ok(vec![cache_rows::pressure()]),
            Ok(vec![layout_row()]),
            Ok(vec![cache_rows::pressure()]),
            Ok(vec![final_layout]),
            Ok(vec![cache_rows::grant_authority("2020-01-01T06:02:01Z")]),
        ],
        batches: vec![Ok(ReadBatch { rows: vec![native_row()], complete: true })],
        ..Default::default()
    };
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::HyperscaleLogComponents,
        ))),
        budget: capture_budgets::bounded("mssql.hyperscale-log-components", &CollectionBudget::upper_limits()),
    };
    bind(&request, script)
}

#[tokio::test]
async fn one_native_stream_preserves_exact_components_and_full_eight_query_roster_before_quiet_close() {
    let roster = culprit_portable_roster::builtin_roster();
    let (mut source, trace) = standalone_source(layout_row());
    let initial = source.describe().await.unwrap();
    assert_eq!(source.query_count(), 4);
    let rows = drain(&mut source).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(source.query_count(), 6);
    let completion = source.finish().await.unwrap();
    let completed = initial.completed(completion).unwrap().unwrap();
    assert_eq!(source.query_count(), STANDALONE_QUERY_COUNT);
    let TelemetryRecord::Operational(row) = &rows[0] else { panic!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::mssql::MssqlFact::HyperscaleLogComponent(point),
    )) = &row.body
    else {
        panic!()
    };
    assert_eq!(point.current_max_log_rate_bps, Counter::new(9_007_199_254_740_993));
    assert_eq!(point.catchup_rate_bps, Counter::new(0));
    assert_eq!(point.catchup_distance_bytes, Counter::new(i64::MAX as u64));
    assert!(point.replica_id.is_none());
    assert!(point.role_desc.is_none());
    assert!(point.last_reported_time_without_offset.is_none());
    let capture = CaptureIdentity { observation_id: "held-native-hs-log-components".into(), revision: None };
    assert!(
        ExportedRecord::new_in(
            &completed,
            &capture,
            rows[0].clone(),
            roster.require(&completed.target.engine()).unwrap()
        )
        .is_ok()
    );
    let calls = trace.calls();
    assert_eq!(calls.iter().filter(|call| call.sql.contains("supported_columns")).count(), 2);
    assert_eq!(calls.iter().filter(|call| call.sql.contains("FROM sys.dm_hs_database_log_rate(")).count(), 1);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.query_count(), STANDALONE_QUERY_COUNT);
}

#[tokio::test]
async fn final_schema_permission_and_profile_changes_withhold_success_without_native_followup() {
    for (field, value) in [
        ("database_id", Val::Int(6)),
        ("supported_columns", Val::Int(9)),
        ("performance_visibility", Val::Int(0)),
        ("database_edition", Val::Text("GeneralPurpose".into())),
        ("updateability", Val::Text("READ_ONLY".into())),
    ] {
        let (mut source, _) = standalone_source(replace(&layout_row(), &[(field, value)]));
        source.describe().await.unwrap();
        drain(&mut source).await;
        assert!(source.finish().await.is_err(), "{field}");
        assert_eq!(source.query_count(), 7, "final authority must not run after failed layout: {field}");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

fn log_rate_request() -> CollectionRequest {
    let roster = culprit_portable_roster::builtin_roster();
    let original = super::compilation::original_focus();
    let mut actor = original.original;
    actor.wait = Some(ActivityWait {
        class: Some(ActivityWaitClass::LogRateGovernance),
        native_type: Some("LOG_RATE_GOVERNOR".into()),
        identified_resources: vec![],
        elapsed_ms: Some(Counter::new(1)),
        owners: vec![],
        resources: None,
    });
    let source = CollectionDescription {
        target: original.target,
        partition: original.partition,
        source: original.source.clone(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            database_writable: original.database_writable,
            epoch: Some(original.epoch),
            at: original.original_observed_at.clone(),
            observed_from: original.original_observed_at.clone(),
            observed_until: original.original_observed_at.clone(),
            population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
            scope: culprit_model::MeasurementScope::Database,
            native_rows: 1,
            counted: Default::default(),
            observations: 1,
            coverage: StateSourceCoverage::observed(original.source, 1, true),
        }),
    };
    let row = ExportedRecord::new_in(
        &source,
        &CaptureIdentity {
            observation_id: "controlled-native-log-rate-wait".into(),
            revision: Some(CaptureRevision {
                outbox_id: "controlled-log-rate-outbox".into(),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        },
        TelemetryRecord::Activity(Box::new(actor.clone())),
        roster.require(&source.target.engine()).unwrap(),
    )
    .unwrap();
    let basis = DiagnosticEvidenceRef::from_export(&source, &digest(b"controlled original log-rate manifest"), &row, 0)
        .unwrap();
    let episode = DiagnosticEpisode::start(
        source.diagnostic_scope().unwrap(),
        DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::LogRateGovernance(WaitingRequest {
            key: actor.key,
            statement_identity: actor.statement_identity,
            code: None,
        }))),
        culprit_model::UtcInstant::try_from(original.original_observed_at).unwrap(),
        basis,
    )
    .unwrap();
    let focus =
        episode.source_read_focus(SourceReadQuestion::Mssql(MssqlQuestion::HyperscaleLogComponents)).unwrap().unwrap();
    let execution = LocalResourceReadScope::from_context(&source.activity_read_context().unwrap()).unwrap();
    assert!(focus.matches_basis(&source, &row, &execution.clone().into()));
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution.into()) },
        budget: CollectionBudget {
            max_queries: 9,
            ..capture_budgets::bounded("mssql.hyperscale-log-components", &CollectionBudget::upper_limits())
        },
    }
}

pub(crate) fn question() -> (CollectionRequest, StreamScript) {
    let before = replace(&database_context(5), &[("observed_at", Val::Text("2020-01-01T08:01:00Z".into()))]);
    let after = replace(&database_context(5), &[("observed_at", Val::Text("2020-01-01T08:01:01Z".into()))]);
    let layout = replace(&layout_row(), &[("database_id", Val::Int(7))]);
    let component = replace(&native_row(), &[("database_id", Val::Int(7))]);
    let script = StreamScript {
        replies: vec![
            Ok(vec![NativeRow::of(&[("edition", Val::Int(5))])]),
            Ok(vec![before]),
            Ok(vec![cache_rows::pressure()]),
            Ok(vec![layout.clone()]),
            Ok(vec![cache_rows::pressure()]),
            Ok(vec![layout]),
            Ok(vec![after]),
        ],
        batches: vec![Ok(ReadBatch { rows: vec![component], complete: true })],
        ..Default::default()
    };
    (log_rate_request(), script)
}

#[tokio::test]
async fn source_read_uses_the_same_native_stream_with_separate_logical_and_execution_scopes_and_eight_queries() {
    let (request, script) = question();
    let (mut source, trace) = bind(&request, script);
    let initial = source.describe().await.unwrap();
    assert_eq!(source.query_count(), 4);
    assert_eq!(initial.partition, SourcePartition::Target);
    assert!(initial.observation.execution_context().unwrap().has_qualified_local_owner());
    let rows = drain(&mut source).await;
    assert_eq!(source.query_count(), 6);
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    assert_eq!(source.query_count(), 8);
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&completed.target.engine()).unwrap();
    let identity = CaptureIdentity { observation_id: "source-read-hs-log-components".into(), revision: None };
    for (ordinal, record) in rows.iter().enumerate() {
        let exported = ExportedRecord::new_in(&completed, &identity, record.clone(), owner).unwrap();
        culprit_protocol::captured_snapshot::CapturedSnapshotPosition::from_export(&exported, ordinal as u32).unwrap();
    }
    let observations: Vec<_> = rows
        .into_iter()
        .map(|row| {
            let TelemetryRecord::Operational(row) = row else { panic!() };
            row
        })
        .collect();
    let context = completed.snapshot_read_context().unwrap();
    assert_eq!(context.partition, SourcePartition::Target);
    assert!(context.database_writable.is_none());
    assert!(completed.observation.execution_context().unwrap().database_writable == Some(true));
    assert!(
        culprit_core::retained_synthesis::operational_reports::explain_rows(
            culprit_core::EngineReportKind::Mssql(culprit_mssql::own_reports::MssqlReportKind::HyperscaleLogComponents),
            &completed,
            &observations,
            true,
        )
        .is_ok()
    );
    let [row] = observations.as_slice() else { panic!("one native component") };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::mssql::MssqlFact::HyperscaleLogComponent(point),
    )) = &row.body
    else {
        panic!("native component")
    };
    assert_eq!(point.database_id, "7");
    let calls = trace.calls();
    let expected_queries = [
        culprit_mssql::query_store::reads::catalog_sql::EDITION,
        "AS selected_database_id",
        "sys.dm_db_resource_stats",
        "AS supported_columns",
        "sys.dm_db_resource_stats",
        "FROM sys.dm_hs_database_log_rate(",
        "AS supported_columns",
        "AS selected_database_id",
    ];
    assert_eq!(calls.len(), expected_queries.len());
    for (position, (call, expected)) in calls.iter().zip(expected_queries).enumerate() {
        assert!(call.sql.contains(expected), "query {} must retain {expected}", position + 1);
    }
    assert_eq!(calls.iter().filter(|call| call.sql.contains("supported_columns")).count(), 2);
    assert_eq!(calls.iter().filter(|call| call.sql.contains("FROM sys.dm_hs_database_log_rate(")).count(), 1);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
