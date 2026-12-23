//! Composed telemetry-source and analysis tests driven through the installed SQL Server binding.

use culprit_model::{CaptureIdentity, CaptureRevision, plan::digest};
use culprit_protocol::{CollectionBudget, CollectionSubject, DiagnosticEvidenceRef, SourceShutdown, TelemetryStream};
mod activity;
mod backup_history;
mod blocking;
mod cache_entry_memory;
mod change_capture;
mod cleanup;
mod compiler_admission;
mod events;
mod page_waits;
mod pool_settings;
mod query_history;
mod query_plan;
mod readable_secondary_recovery;
mod request_memory;
mod resources;
mod state;
mod task_space;
mod worker_starvation;

use super::MssqlBinding;
use crate::{SourceProfileAdmission, TelemetryProvider, TelemetryRequest};
use culprit_core::{Observation, ObservationBody, telemetry::*};
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql_provider::native_test_support::scripted::{
    self, ReadTrace, ScriptError, StreamScript, database_context, instance_epoch, instance_metadata, instance_pressure,
    pool_member, replace,
};
use culprit_portable_roster::engine_ids;
use std::sync::Arc;

type Replies = Vec<std::result::Result<Vec<NativeRow>, ScriptError>>;

fn source(
    data: Replies,
    request: &CollectionRequest,
    generation: Option<u64>,
) -> (Box<TelemetrySource>, Arc<ReadTrace>) {
    let (driver, trace) = scripted::provider("fixture.invalid", 1433, generation, data).unwrap();
    (MssqlBinding(driver).telemetry_source(TelemetryRequest::Ordinary(request)).unwrap(), trace)
}

fn trace_sql(trace: &ReadTrace) -> Vec<String> {
    trace.calls().into_iter().map(|call| call.sql).collect()
}

fn stream_source(script: StreamScript, request: &CollectionRequest) -> (Box<TelemetrySource>, Arc<ReadTrace>) {
    let (driver, trace) = script.provider("fixture.invalid", 1433).unwrap();
    (MssqlBinding(driver).telemetry_source(TelemetryRequest::Ordinary(request)).unwrap(), trace)
}

fn safety_source(
    data: Replies,
    request: &CollectionRequest,
    profile: &SourceProfileAdmission,
    generation: Option<u64>,
) -> (Box<TelemetrySource>, Arc<ReadTrace>) {
    let (driver, trace) = scripted::provider("fixture.invalid", 1433, generation, data).unwrap();
    (MssqlBinding(driver).telemetry_source(TelemetryRequest::Profiled { request, profile }).unwrap(), trace)
}

async fn drain_stream(source: &mut TelemetrySource, stream: TelemetryStream) -> Vec<TelemetryRecord> {
    let mut cursor = None;
    let mut records = Vec::new();
    loop {
        let CollectionRead::Page { records: page, next_cursor } =
            source.read_page(stream, cursor.as_deref()).await.unwrap()
        else {
            panic!("complete telemetry page");
        };
        records.extend(page);
        cursor = next_cursor;
        if cursor.is_none() {
            return records;
        }
    }
}

fn export_roundtrip(
    description: &CollectionDescription,
    observation_id: &str,
    record: TelemetryRecord,
) -> ExportedRecord {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&description.target.engine()).unwrap();
    let capture = CaptureIdentity { observation_id: observation_id.into(), revision: None };
    let exported = ExportedRecord::new_in(description, &capture, record, owner).unwrap();
    let encoded = serde_json::to_vec(&exported).unwrap();
    assert_eq!(serde_json::from_slice::<ExportedRecord>(&encoded).unwrap(), exported);
    exported
}

fn builtin_admission(
    request: &CollectionRequest,
    active: impl Fn() -> bool + Send + Sync + 'static,
) -> SourceProfileAdmission {
    let registration = crate::registry::registration(engine_ids::MSSQL).unwrap();
    let recipe = registration.telemetry_recipes().iter().find(|recipe| recipe.accepts(request)).unwrap();
    let RecipeAdmission::BuiltinSafety(policy) = &recipe.admission else {
        panic!("expected builtin recipe safety");
    };
    let scope = match &request.selection {
        CollectionSelection::SourceRead { execution, .. } => {
            Some(RecipeCostScope::NativeRead(execution.as_ref().clone()))
        }
        _ => None,
    };
    SourceProfileAdmission::for_builtin(
        digest(b"mssql-telemetry-routes"),
        *policy.clone(),
        scope,
        request.budget.clone(),
        active,
    )
    .unwrap()
}

/// Some of these reads bind their approval themselves, before the first row. The source around them binds it once more
/// from the description, and both must agree.
#[tokio::test]
async fn an_approved_source_question_answers_over_the_connection_it_bound() {
    for (id, mut request, replies) in [
        readable_secondary_recovery::question().await,
        request_memory::output::question().await,
        task_space::question().await,
        worker_starvation::question().await,
    ] {
        let registration = crate::registry::registration(engine_ids::MSSQL).unwrap();
        let recipe = registration.telemetry_recipes().iter().find(|recipe| recipe.accepts(&request)).unwrap();
        assert_eq!(recipe.id, id);
        request.budget = recipe.budget.clone();
        let profile = builtin_admission(&request, || true);
        let (mut source, _) = safety_source(replies, &request, &profile, Some(1));
        let description = source.describe().await.unwrap_or_else(|error| panic!("{id} refused itself: {error:?}"));
        description.matches_request(&request).unwrap();
        let described = description.observation.snapshot().unwrap().records;
        let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
        assert!(!rows.is_empty() && rows.len() == described as usize, "{id}: {} of {described} rows", rows.len());
        assert!(source.finish().await.is_ok(), "{id}");
        assert_eq!(source.close().await, SourceShutdown::Quiescent, "{id}");
    }
}

fn azure_platform() -> NativeRow {
    replace(&instance_metadata(), &[("edition", Val::Int(5))])
}

fn activity_metadata_row(id: i64) -> NativeRow {
    NativeRow::of(&[
        ("edition", Val::Int(5)),
        ("major", Val::Int(16)),
        ("server_version", Val::Text("16.0.1234.5".into())),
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

async fn activity_focus(
    waiter_row: NativeRow,
    observation_id: &str,
    manifest_tag: &[u8],
) -> (CollectionDescription, ActivityRequestFocus) {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::Activity { focus: None },
        budget: CollectionBudget::default(),
    };
    let (mut source, _) = source(
        vec![
            Ok(vec![azure_platform()]),
            Ok(vec![database_context(5)]),
            Ok(vec![waiter_row]),
            Ok(vec![database_context(5)]),
            Ok(vec![database_context(5)]),
        ],
        &request,
        Some(1),
    );
    let description = source.describe().await.unwrap();
    let records = drain_stream(source.as_mut(), TelemetryStream::ActivityObservations).await;
    assert_eq!(records.len(), 1);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let capture = CaptureIdentity {
        observation_id: observation_id.into(),
        revision: Some(CaptureRevision {
            outbox_id: "sealed-native-fixture".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let roster = culprit_portable_roster::builtin_roster();
    let exported = ExportedRecord::new_in(
        &description,
        &capture,
        records.into_iter().next().unwrap(),
        roster.require(&description.target.engine()).unwrap(),
    )
    .unwrap();
    let parent = DiagnosticEvidenceRef::from_export(&description, &digest(manifest_tag), &exported, 0).unwrap();
    let TelemetryRecord::Activity(original) = exported.record else { panic!("expected activity observation") };
    let activity = description.observation.activity().unwrap();
    let focus = ActivityRequestFocus {
        parent,
        target: description.target.clone(),
        partition: description.partition.clone(),
        database_writable: activity.database_writable,
        source: description.source.clone(),
        epoch: activity.epoch.clone().unwrap(),
        original_observed_at: activity.at.clone(),
        statement_identity: original.statement_identity.clone().unwrap(),
        original: *original,
    };
    assert!(focus.matches_parent(&description, &focus.original, &focus.parent));
    (description, focus)
}
