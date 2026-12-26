//! Composed SQL Server activity and live-read tests routed through the installed `MssqlBinding`.

use culprit_model::{CaptureIdentity, CaptureRevision, plan::digest};
use culprit_protocol::{CollectionBudget, CollectionSubject, DiagnosticEvidenceRef, SourceShutdown, TelemetryStream};
mod activity;
mod blocking;
pub(super) mod current_execution_profile;
mod current_request_work;

use super::MssqlBinding;
use culprit_core::telemetry::*;
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql_provider::native_test_support::scripted::{
    self, ReadTrace, ScriptError, database_context, instance_epoch, instance_metadata, replace,
};
use culprit_provider_contract::{TelemetryProvider, TelemetryRequest};
use std::sync::Arc;

type Replies = Vec<std::result::Result<Vec<NativeRow>, ScriptError>>;

fn authority(at: &str, role: Option<&str>) -> NativeRow {
    replace(
        &database_context(3),
        &[
            ("observed_at", Val::Text(at.into())),
            ("updateability", role.map(|value| Val::Text(value.into())).unwrap_or(Val::Null)),
        ],
    )
}

fn open_source(
    replies: Replies,
    request: &CollectionRequest,
    generation: Option<u64>,
) -> (Box<TelemetrySource>, Arc<ReadTrace>) {
    let (driver, trace) = scripted::provider("fixture.invalid", 1433, generation, replies).unwrap();
    (MssqlBinding(driver).telemetry_source(TelemetryRequest::Ordinary(request)).unwrap(), trace)
}

async fn drain(source: &mut TelemetrySource, stream: TelemetryStream) -> Vec<TelemetryRecord> {
    let mut cursor = None;
    let mut output = Vec::new();
    loop {
        let CollectionRead::Page { records, next_cursor } = source.read_page(stream, cursor.as_deref()).await.unwrap()
        else {
            panic!("expected telemetry page for {stream:?}")
        };
        output.extend(records);
        cursor = next_cursor;
        if cursor.is_none() {
            return output;
        }
    }
}

fn active_census_row(writable: bool, begin: u32, wait_type: Option<&str>) -> NativeRow {
    let role = if writable { "READ_WRITE" } else { "READ_ONLY" };
    let base = replace(
        &authority("2020-01-01T05:59:58.7Z", Some(role)),
        &[
            ("native_observed_at", Val::Text("2020-01-01T05:59:58.7000000".into())),
            ("session_id", Val::Int(42)),
            ("session_generation", Val::Text("2020-01-01T04:00:00.0030000".into())),
            ("request_id", Val::Int(0)),
            ("request_generation", Val::Text("2020-01-01T05:59:00.0030000".into())),
            ("no_current_request", Val::Int(0)),
            ("scope_basis", Val::Int(1)),
            ("state", Val::Text(if wait_type.is_some() { "suspended" } else { "running" }.into())),
            ("open_transaction_count", Val::Int(0)),
            ("transaction_id", Val::Null),
            ("transaction_start", Val::Null),
            ("elapsed_ms", Val::Int(60_000)),
            ("last_request_start", Val::Text("2020-01-01T05:55:00".into())),
            ("last_request_end", Val::Text("2020-01-01T05:58:00".into())),
            ("wait_type", wait_type.map(|value| Val::Text(value.into())).unwrap_or(Val::Null)),
            ("wait_ms", if wait_type.is_some() { Val::Int(1_000) } else { Val::Null }),
            ("blocking_session_id", Val::Int(0)),
            ("blocker_generation", Val::Null),
            ("sql_handle", Val::Text("AABB".into())),
            ("statement_start", Val::Int(i64::from(begin))),
            ("statement_end", Val::Int(-1)),
            ("request_database_id", Val::Int(7)),
        ],
    );
    let mut columns = base.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    columns.extend([
        ("session_context_collected", Val::Int(1)),
        ("session_database_id", Val::Int(7)),
        ("session_database_name", Val::Text("shop".into())),
        ("native_session_state", Val::Text("Running".into())),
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
        ("request_reserved_pages", Val::Int(0)),
        ("transaction_opened_by_user", Val::Bool(true)),
        ("transaction_log_bytes", Val::Null),
        ("request_connection_id", Val::Text("a8a44410-5033-4db1-9e90-79354ab31702".into())),
    ]);
    NativeRow::of(&columns)
}

/// Capture a genuine parent activity census through `MssqlBinding` and derive an `ActivityRequestFocus`.
async fn census_request_focus(
    writable: bool,
    begin: u32,
    wait_type: Option<&str>,
) -> (CollectionDescription, ExportedRecord, ActivityRequestFocus) {
    let role = if writable { "READ_WRITE" } else { "READ_ONLY" };
    let replies = vec![
        Ok(vec![replace(&instance_metadata(), &[("observed_at", Val::Text("2020-01-01T05:59:58.4Z".into()))])]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority("2020-01-01T05:59:58.5Z", Some(role))]),
        Ok(vec![active_census_row(writable, begin, wait_type)]),
        Ok(vec![replace(&instance_metadata(), &[("observed_at", Val::Text("2020-01-01T05:59:58.9Z".into()))])]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority("2020-01-01T05:59:59Z", Some(role))]),
    ];
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget::default(),
    };
    let (mut source, trace) = open_source(replies, &request, Some(1));
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    let records = drain(&mut *source, TelemetryStream::ActivityObservations).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    assert_eq!(records.len(), 1);

    let TelemetryRecord::Activity(original) = records[0].clone() else {
        panic!("expected bound ActivityObservation from census")
    };
    let capture = CaptureIdentity {
        observation_id: "scripted-census-parent".into(),
        revision: Some(CaptureRevision {
            outbox_id: "scripted-census-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let engine = culprit_portable_roster::builtin_roster().require(&description.target.engine()).unwrap();
    let exported = ExportedRecord::new_in(&description, &capture, records[0].clone(), engine).unwrap();
    let parent =
        DiagnosticEvidenceRef::from_export(&description, &digest(b"scripted-census-manifest"), &exported, 0).unwrap();
    let snapshot = description.observation.activity().unwrap();
    let focus = ActivityRequestFocus {
        parent,
        target: description.target.clone(),
        partition: description.partition.clone(),
        database_writable: snapshot.database_writable,
        source: description.source.clone(),
        epoch: snapshot.epoch.clone().unwrap(),
        original_observed_at: snapshot.at.clone(),
        statement_identity: original.statement_identity.clone(),
        original: *original,
    };
    assert!(focus.matches_parent(&description, &focus.original, &focus.parent));
    (description, exported, focus)
}
