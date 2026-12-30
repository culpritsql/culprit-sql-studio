//! Composed telemetry-source and analysis tests driven through the installed SQL Server binding.

use culprit_model::{CaptureIdentity, CaptureRevision, plan::digest};
use culprit_protocol::{
    CaptureFileDomain, CollectionBudget, CollectionSubject, DiagnosticEvidenceRef, SourceShutdown, TelemetryStream,
};
mod activity;
mod backup_history;
pub(super) mod blocking;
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
pub(super) mod recorded;
mod request_memory;
mod resources;
pub(super) mod scheduled;
mod state;
mod task_space;
mod worker_starvation;

use super::MssqlBinding;
use crate::mssql::telemetry::*;
use crate::{SourceProfileAdmission, TelemetryProvider, TelemetryRequest};
use culprit_core::{Observation, ObservationBody};
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_mssql_provider::native_test_support::scripted::{
    self, ReadTrace, ScriptError, StreamScript, database_context, instance_epoch, instance_metadata, instance_pressure,
    pool_member, replace,
};
use std::sync::Arc;

type Replies = Vec<std::result::Result<Vec<NativeRow>, ScriptError>>;

fn source(
    data: Replies,
    request: &CollectionRequest,
    generation: Option<u64>,
) -> (Box<TelemetrySource>, Arc<ReadTrace>) {
    let (driver, trace) = scripted::provider("fixture.invalid", 1433, generation, data).unwrap();
    (MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Ordinary(request)).unwrap(), trace)
}

fn trace_sql(trace: &ReadTrace) -> Vec<String> {
    trace.calls().into_iter().map(|call| call.sql).collect()
}

fn stream_source(script: StreamScript, request: &CollectionRequest) -> (Box<TelemetrySource>, Arc<ReadTrace>) {
    let (driver, trace) = script.provider("fixture.invalid", 1433).unwrap();
    (MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Ordinary(request)).unwrap(), trace)
}

fn safety_source(
    data: Replies,
    request: &CollectionRequest,
    profile: &SourceProfileAdmission,
    generation: Option<u64>,
) -> (Box<TelemetrySource>, Arc<ReadTrace>) {
    let (driver, trace) = scripted::provider("fixture.invalid", 1433, generation, data).unwrap();
    (MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Profiled { request, profile }).unwrap(), trace)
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

pub(super) fn builtin_admission(
    request: &CollectionRequest,
    active: impl Fn() -> bool + Send + Sync + 'static,
) -> SourceProfileAdmission {
    let declared = crate::mssql::declaration();
    let recipe = declared.recipes.iter().find(|recipe| recipe.accepts(request)).unwrap();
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

/// Open a read as the collector schedules it: only a declared one, and the source ends with its approval.
pub(super) fn scheduled_source(
    provider: &MssqlBinding,
    request: &CollectionRequest,
    profile: &SourceProfileAdmission,
) -> culprit_model::Result<Box<TelemetrySource>> {
    let declared = crate::mssql::declaration().recipes;
    assert!(declared.iter().any(|read| read.is_approved_baseline() && read.selector == profile.selector()));
    let source = provider.telemetry_source(TelemetryRequest::Profiled { request, profile })?;
    Ok(profile.watch_source(source))
}

/// A case that asks `question`, with what a server answers. A new question doesn't compile until it has one here.
async fn case_of(question: MssqlQuestion) -> (CollectionRequest, StreamScript) {
    let replies =
        |(_, request, replies): (&'static str, CollectionRequest, Replies)| (request, scripted_replies(replies));
    match question {
        MssqlQuestion::CompilationHistory => crate::mssql::scripted::compilation::question(),
        MssqlQuestion::HyperscaleLogComponents => crate::mssql::scripted::hyperscale_log_components::question(),
        MssqlQuestion::TemporarySpaceContributors => replies(task_space::question().await),
        MssqlQuestion::WorkerStarvation => replies(worker_starvation::question().await),
        MssqlQuestion::RelationalInputContext => crate::mssql::scripted::cache::selected::plan_question().await,
        MssqlQuestion::CurrentExecutionProfile => {
            let (request, replies) = crate::mssql::activity_live_routes::current_execution_profile::question().await;
            (request, scripted_replies(replies))
        }
        MssqlQuestion::OutputGrantRetention => replies(request_memory::output::question().await),
        MssqlQuestion::StatementDefinitions => crate::mssql::scripted::cache::selected::statements_question().await,
    }
}

fn scripted_replies(replies: Replies) -> StreamScript {
    StreamScript { replies, ..Default::default() }
}

/// The collector compares what the source says of its answer with the question twice, before the first row and after the
/// last one, and keeps nothing if they differ. An approved read binds its approval once more from that description.
#[tokio::test]
async fn every_question_of_a_case_gets_an_answer_that_the_collector_keeps() {
    let declared = crate::mssql::declaration();
    for question in MssqlQuestion::ALL.iter().map(|question| Some(*question)).chain([None]) {
        let asked = async || match question {
            Some(question) => case_of(question).await,
            None => {
                let (_, request, replies) = readable_secondary_recovery::question().await;
                (request, scripted_replies(replies))
            }
        };
        let (mut request, _) = asked().await;
        let recipe = declared.recipes.iter().find(|recipe| recipe.accepts(&request)).unwrap();
        request.budget = recipe.budget.clone();
        let approved = matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_));
        let profile = approved.then(|| builtin_admission(&request, || true));
        for profile in std::iter::once(None).chain(profile.as_ref().map(Some)) {
            let id = format!("{}, {}", recipe.id, if profile.is_some() { "approved" } else { "asked for" });
            // An approval holds for one connection, so the server has to say which one it is.
            let script = StreamScript { generation: Some(1), ..asked().await.1 };
            let (driver, _) = script.provider("fixture.invalid", 1433).unwrap();
            let asked = match profile {
                Some(profile) => TelemetryRequest::Profiled { request: &request, profile },
                None => TelemetryRequest::Ordinary(&request),
            };
            let mut source = MssqlBinding::bind(driver).telemetry_source(asked).unwrap();
            let first = source.describe().await.unwrap_or_else(|error| panic!("{id} refused itself: {error:?}"));
            first.matches_request(&request).unwrap_or_else(|error| panic!("{id}, before the first row: {error:?}"));
            let mut rows = 0;
            for stream in <BuiltinCaptureFiles as CaptureFileDomain>::streams(&request) {
                rows += drain_stream(source.as_mut(), *stream).await.len();
            }
            assert!(rows > 0, "{id} has no answer");
            let completion = source.finish().await.unwrap_or_else(|error| panic!("{id} didn't finish: {error:?}"));
            let completed = first.completed(completion).unwrap().unwrap_or_else(|| panic!("{id} changed"));
            completed.matches_request(&request).unwrap_or_else(|error| panic!("{id}, after the last row: {error:?}"));
            assert!(completed.observation.covers_request(), "{id}");
            assert_eq!(source.close().await, SourceShutdown::Quiescent, "{id}");
        }
    }
}

fn azure_platform() -> NativeRow {
    scripted::azure_metadata()
}

fn activity_metadata_row(id: i64) -> NativeRow {
    scripted::activity_metadata(id)
}

async fn activity_focus(
    waiter_row: NativeRow,
    observation_id: &str,
    manifest_tag: &[u8],
) -> (CollectionDescription, ActivityRequestFocus) {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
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
        statement_identity: original.statement_identity.clone(),
        original: *original,
    };
    assert!(focus.matches_parent(&description, &focus.original, &focus.parent));
    (description, focus)
}
