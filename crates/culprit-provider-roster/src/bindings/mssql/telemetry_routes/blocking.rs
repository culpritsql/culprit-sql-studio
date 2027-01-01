//! Composed SQL Server focused blocking tests driven through the installed SQL Server binding.

use super::*;
use culprit_model::{
    CaptureIdentity, CaptureRevision, MeasurementScope, error_detail::CollectionStop, identity::SessionLifecycle,
    plan::digest,
};
use culprit_mssql::activity::blocking::SOURCE as BLOCKING_SOURCE;
use culprit_mssql::activity::reads::held::blocking::fixture::Answers;
use culprit_mssql::activity::reads::held::fixture::details;
use culprit_mssql::activity::reads::roster::fixture::position;
use culprit_mssql::resources::reads::history::fixture::instance_pressure_row;
use culprit_protocol::{
    ActivityPopulation, CollectionBudget, CollectionSubject, DiagnosticEvidenceRef, SourceShutdown, TelemetryStream,
};

fn waiter() -> NativeRow {
    replace(&activity_metadata_row(42), &[("edition", Val::Int(3)), ("major", Val::Int(16)), ("replica_id", Val::Null)])
}

fn owner() -> NativeRow {
    replace(
        &activity_metadata_row(55),
        &[
            ("edition", Val::Int(3)),
            ("major", Val::Int(16)),
            ("replica_id", Val::Null),
            ("request_id", Val::Null),
            ("request_generation", Val::Null),
            ("state", Val::Text("sleeping".into())),
            ("no_current_request", Val::Int(1)),
            ("wait_type", Val::Null),
            ("wait_ms", Val::Null),
            ("blocking_session_id", Val::Int(0)),
            ("blocker_generation", Val::Null),
        ],
    )
}

fn bound() -> Replies {
    vec![
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![replace(&database_context(3), &[("replica_id", Val::Null)])]),
    ]
}

fn participant(ordinal: i64, row: &NativeRow) -> NativeRow {
    let field = |name: &str| row.columns().find(|(k, _)| *k == name).map(|(_, v)| v.clone()).unwrap();
    NativeRow::of(&[
        ("ordinal", Val::Int(ordinal)),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("checked_plan_handle", Val::Text("CD".repeat(64))),
        ("checked_plan_hash", Val::Text("FEDCBA9876543210".into())),
        ("checked_session_id", field("session_id")),
        ("checked_session_generation", field("session_generation")),
        ("checked_request_id", field("request_id")),
        ("checked_request_generation", field("request_generation")),
        ("checked_sql_handle", field("sql_handle")),
        ("checked_begin", field("statement_start")),
        ("checked_end", field("statement_end")),
        ("checked_database_id", field("request_database_id")),
        ("checked_wait_type", field("wait_type")),
        ("checked_wait_resource", field("wait_resource")),
        ("checked_query_hash", field("query_hash")),
    ])
}

fn blocking_replies(rows: Vec<NativeRow>, observed: bool, enrich: bool) -> Replies {
    let check = observed.then(|| Ok(vec![participant(position(&rows, "42") as i64, &waiter())]));
    Answers {
        server: bound,
        load: Ok(vec![instance_pressure_row()]),
        sessions: Ok(rows),
        locks: Vec::new(),
        check,
        parts: enrich.then(|| Ok(vec![details(0, "SELECT * FROM dbo.orders WHERE id=42")])).into_iter().collect(),
    }
    .in_order()
}

async fn blocking_focus() -> ActivityRequestFocus {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget::default(),
    };
    let mut values = bound();
    values.push(Ok(vec![waiter(), owner()]));
    values.extend(bound());
    let (mut source, _) = source(values, &request, Some(1));
    let description = source.describe().await.unwrap();
    let records = drain_stream(source.as_mut(), TelemetryStream::ActivityObservations).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let capture = CaptureIdentity {
        observation_id: "original-native-lock-wait".into(),
        revision: Some(CaptureRevision {
            outbox_id: "sealed-blocking-fixture".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let roster = culprit_portable_roster::builtin_roster();
    let waiter_record = records
        .into_iter()
        .find(|row| matches!(row, TelemetryRecord::Activity(actor) if actor.key.session.id == "42"))
        .unwrap();
    let exported = ExportedRecord::new_in(
        &description,
        &capture,
        waiter_record,
        roster.require(&description.target.engine()).unwrap(),
    )
    .unwrap();
    let parent =
        DiagnosticEvidenceRef::from_export(&description, &digest(b"original native lock manifest"), &exported, 0)
            .unwrap();
    let TelemetryRecord::Activity(original) = exported.record else { panic!("expected activity") };
    let native = description.observation.activity().unwrap();
    ActivityRequestFocus {
        parent,
        target: description.target.clone(),
        partition: description.partition.clone(),
        database_writable: native.database_writable,
        source: description.source.clone(),
        epoch: native.epoch.clone(),
        original_observed_at: native.at.clone(),
        statement_identity: original.statement_identity.clone(),
        original: *original,
    }
}

#[tokio::test]
async fn the_real_frozen_adapter_pages_once_and_reuses_its_completed_native_final_bound() {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_blocking(blocking_focus().await),
        budget: CollectionBudget { page_rows: 1, ..Default::default() },
    };
    let (mut source, _) = source(blocking_replies(vec![waiter(), owner()], true, true), &request, Some(1));
    assert_eq!(source.query_count(), 0);
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    let captured_queries = source.query_count();
    assert_eq!(captured_queries, 11);
    let mut cursor = None;
    let mut observed = Vec::new();
    loop {
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::ActivityObservations, cursor.as_deref()).await.unwrap()
        else {
            panic!()
        };
        assert!(records.len() <= 1);
        observed.extend(records);
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(observed.len(), 2);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), captured_queries, "paging/finalization cannot start a second native read");
    assert!(source.describe().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

fn declared() -> RecipeDescriptor {
    let recipes = crate::mssql::declaration().recipes;
    recipes.iter().find(|recipe| recipe.id == "mssql.blocking").unwrap().clone()
}

/// What the collector approves before it asks about the chain of a waiting request.
pub(in crate::bindings::mssql) fn admission(request: &CollectionRequest) -> Option<SourceProfileAdmission> {
    let CollectionSelection::Activity { focus: Some(focus), .. } = &request.selection else { return None };
    let scope = DiagnosticScope {
        native_epoch: focus.epoch.clone(),
        target: focus.target.clone(),
        partition: focus.partition.clone(),
        source: focus.source.clone(),
        population: DiagnosticPopulation::Activity {
            population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
        },
        measurement_scope: MeasurementScope::Database,
        only_writer: false,
        hidden_start: None,
    };
    let recipe = declared();
    let RecipeAdmission::BuiltinSafety(policy) = &recipe.admission else {
        panic!("expected builtin safety policy for mssql.blocking");
    };
    let execution = RecipeExecutionAdmission::for_scope(
        &recipe,
        RecipeCostScope::from_diagnostic(&scope, &recipe.selector),
        &request.budget,
    )
    .unwrap();
    let admission = SourceProfileAdmission::for_builtin(
        digest(b"mssql-blocking-focused-safety"),
        *policy.clone(),
        Some(execution.scope().clone()),
        request.budget.clone(),
        || true,
    );
    Some(admission.unwrap())
}

#[tokio::test]
async fn focused_safety_profile_checks_the_selected_source_and_the_original_connection_generation() {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_blocking(blocking_focus().await),
        budget: declared().budget,
    };
    for change_connection in [false, true] {
        let admission = admission(&request).unwrap();
        let (mut source, trace) =
            safety_source(blocking_replies(vec![waiter(), owner()], true, true), &request, &admission, Some(1));
        if change_connection {
            trace.change_generation_at(6);
        }
        let result = source.describe().await;
        if change_connection {
            assert_eq!(CollectionStop::from_error(&result.unwrap_err()), CollectionStop::SourceChanged);
        } else {
            let source_header = result.unwrap();
            assert_eq!(source_header.source, BLOCKING_SOURCE);
            assert!(source_header.matches_request(&request).is_ok());
            let CollectionRead::Page { records, next_cursor } =
                source.read_page(TelemetryStream::ActivityObservations, None).await.unwrap()
            else {
                panic!()
            };
            assert_eq!(records.len(), 2);
            assert!(next_cursor.is_none());
            assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
            assert_eq!(source.query_count(), 11);
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn tighter_allowance_and_incomplete_final_proof_never_publish_a_verified_capture() {
    let focus = blocking_focus().await;
    let mut capped = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_blocking(focus.clone()),
        budget: CollectionBudget { max_queries: 9, ..Default::default() },
    };
    capped.budget = culprit_mssql_host::native::capture_budgets::bounded("mssql.blocking", &capped.budget);
    let (mut source, _) = source(blocking_replies(vec![waiter(), owner()], true, true), &capped, Some(1));
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), 8);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_blocking(focus),
        budget: CollectionBudget::default(),
    };
    // The last proof of the server, and the texts behind it.
    for unconfirmed in [8, 9] {
        let mut values = blocking_replies(vec![waiter(), owner()], true, true);
        values[unconfirmed] = Err(ScriptError::Stopped(CollectionStop::CancellationUnconfirmed));
        let (mut source, trace) = self::source(values, &request, Some(1));
        trace.unconfirmed_shutdown();
        assert_eq!(
            CollectionStop::from_error(&source.describe().await.unwrap_err()),
            CollectionStop::CancellationUnconfirmed
        );
        // Two queries read the sessions, and one reply answers both.
        assert_eq!(source.query_count() as usize, unconfirmed + 2, "nothing follows a stop that nobody confirmed");
        assert!(source.finish().await.is_err());
        assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    }
}

#[tokio::test]
async fn a_recorded_prelogin_or_pool_reset_withdraws_original_generation_authority_before_any_read() {
    let mut focus = blocking_focus().await;
    focus.original.session_context = Some(Box::new(ActivitySessionContext {
        lifecycle: SessionLifecycle::PoolResetPrelogin,
        login_age_ms: None,
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: None,
    }));
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_blocking(focus),
        budget: CollectionBudget::default(),
    };
    let (driver, trace) = scripted::provider("fixture.invalid", 1433, None, vec![]).unwrap();
    assert!(MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Ordinary(&request)).is_err());
    assert!(trace.calls().is_empty());
}
