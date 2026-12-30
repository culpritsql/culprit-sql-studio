//! Composed SQL Server focused blocking, metadata-lock queue and output-context tests routed through `MssqlBinding`.

mod statements;

use super::*;
use culprit_core::blocking::{OutputBlockingDependency, output_blocking};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{
    CaptureIdentity, CaptureRevision,
    error_detail::CollectionStop,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership, SessionLifecycle},
    plan::digest,
};
use culprit_model::{
    blocking::{MetadataQueueIssue, MetadataQueueStatus, OutputBlockingStatus},
    error::ErrorCode,
    identity::DatabaseIdentity,
};
use culprit_mssql::activity::reads::held::blocking::fixture::{Answers, SESSIONS};
use culprit_mssql::activity::reads::held::fixture::{details, with_session};
use culprit_mssql::activity::reads::roster::{self, fixture::position};
use culprit_mssql::resources::reads::history::fixture::instance_pressure_row;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, DiagnosticEvidenceRef, SourceShutdown, TelemetryStream,
    activity::{AskedChain, BlockingClosureStatus, ChainAnswer, ChainMember, LockTaker},
    derived_diagnosis::participants::DerivedUnproven,
};
use serde_json::json;

fn row_field(row: &NativeRow, name: &str) -> Val {
    row.columns().find(|(column, _)| *column == name).unwrap().1.clone()
}

fn fields(row: &NativeRow, changes: &[(&str, Val)]) -> NativeRow {
    let mut columns = row
        .columns()
        .filter(|(name, _)| !changes.iter().any(|(changed, _)| name == changed))
        .map(|(name, value)| (name, value.clone()))
        .collect::<Vec<_>>();
    columns.extend_from_slice(changes);
    NativeRow::of(&columns)
}

fn blocking_authority() -> NativeRow {
    replace(&database_context(3), &[("replica_id", Val::Null)])
}

fn waiter() -> NativeRow {
    replace(&database_context(3), &[("session_id", Val::Int(42)), ("replica_id", Val::Null)])
}

fn owner() -> NativeRow {
    replace(
        &waiter(),
        &[
            ("session_id", Val::Int(55)),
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

fn participant(ordinal: usize, row: &NativeRow) -> NativeRow {
    let mut values = vec![
        ("ordinal", Val::Int(ordinal as i64)),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("checked_plan_handle", Val::Text("CD".repeat(64))),
        ("checked_plan_hash", Val::Text("FEDCBA9876543210".into())),
    ];
    for (output, input) in [
        ("checked_session_id", "session_id"),
        ("checked_session_generation", "session_generation"),
        ("checked_request_id", "request_id"),
        ("checked_request_generation", "request_generation"),
        ("checked_sql_handle", "sql_handle"),
        ("checked_begin", "statement_start"),
        ("checked_end", "statement_end"),
        ("checked_database_id", "request_database_id"),
        ("checked_wait_type", "wait_type"),
        ("checked_wait_resource", "wait_resource"),
        ("checked_query_hash", "query_hash"),
    ] {
        values.push((output, row_field(row, input)));
    }
    NativeRow::of(&values)
}

fn bound() -> Replies {
    vec![Ok(vec![instance_metadata()]), Ok(vec![instance_epoch(100)]), Ok(vec![blocking_authority()])]
}

fn blocking_replies(rows: Vec<NativeRow>, observed: bool, enrich: bool) -> Replies {
    let check = observed.then(|| Ok(vec![participant(position(&rows, "42"), &waiter())]));
    Answers {
        server: bound,
        load: Ok(vec![instance_pressure_row()]),
        sessions: Ok(if rows.is_empty() { vec![blocking_authority()] } else { rows }),
        locks: Vec::new(),
        check,
        parts: enrich.then(|| Ok(vec![details(0, "SELECT * FROM dbo.orders WHERE id=42")])).into_iter().collect(),
    }
    .in_order()
}

/// The answer to the last question, which asks for the texts that the sessions themselves don't show any more.
fn text_of(ordinal: i64, sql: &str) -> NativeRow {
    NativeRow::of(&[
        ("ordinal", Val::Int(ordinal)),
        ("missing", Val::Null),
        ("encrypted", Val::Null),
        ("bytes", Val::Int(sql.len() as i64 * 2)),
        ("payload", Val::Text(sql.into())),
        ("module_name", Val::Null),
        ("last_handle", Val::Null),
        ("last_database", Val::Null),
    ])
}

/// How a question can end without an answer while the connection stays in order.
fn lost_answers() -> [(ScriptError, PayloadUnavailable); 3] {
    [
        (scripted::refusal(ErrorCode::PermissionDenied, 300), PayloadUnavailable::Restricted),
        (scripted::refusal(ErrorCode::QueryFailed, 8180), PayloadUnavailable::SourceUnavailable),
        (ScriptError::Stopped(CollectionStop::TimedOut), PayloadUnavailable::NotInTime),
    ]
}

fn unavailable(reason: PayloadUnavailable) -> DefinitionPayload {
    DefinitionPayload::Unavailable { reason }
}

fn about<'a>(answers: &'a [ChainAnswer], session: &str) -> &'a ChainAnswer {
    answers.iter().find(|answer| answer.key.session.id == session).unwrap()
}

async fn blocking_focus() -> ActivityRequestFocus {
    chain_of(vec![waiter(), owner()]).await.0
}

/// The question that a poll of these sessions leads to: about the request of session 42, and the others beside it.
async fn chain_of(sessions: Vec<NativeRow>) -> (ActivityRequestFocus, AskedChain) {
    let mut values = bound();
    values.push(Ok(sessions));
    values.extend(bound());
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget::default(),
    };
    let (mut source, trace) = open_source(values, &request, Some(1));
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    let records = drain(&mut *source, TelemetryStream::ActivityObservations).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    let capture = CaptureIdentity {
        observation_id: "scripted-blocking-parent".into(),
        revision: Some(CaptureRevision {
            outbox_id: "scripted-blocking-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let engine = culprit_portable_roster::builtin_roster().require(&description.target.engine()).unwrap();
    let recorded = records.into_iter().enumerate().map(|(ordinal, record)| {
        let row = ExportedRecord::new_in(&description, &capture, record.clone(), engine).unwrap();
        let manifest = digest(b"scripted-blocking-manifest");
        let parent = DiagnosticEvidenceRef::from_export(&description, &manifest, &row, ordinal as u32).unwrap();
        let TelemetryRecord::Activity(original) = record else { panic!("expected activity record") };
        (parent, *original)
    });
    let (asked, others): (Vec<_>, Vec<_>) = recorded.partition(|(_, row)| row.key.session.id == "42");
    let [(parent, current)] = <[_; 1]>::try_from(asked).unwrap();
    let snapshot = description.observation.activity().unwrap();
    let focus = ActivityRequestFocus {
        parent,
        target: description.target.clone(),
        partition: description.partition.clone(),
        database_writable: snapshot.database_writable,
        source: description.source.clone(),
        epoch: snapshot.epoch.clone().unwrap(),
        original_observed_at: snapshot.at.clone(),
        statement_identity: current.statement_identity.clone(),
        original: current,
    };
    assert!(focus.matches_parent(&description, &focus.original, &focus.parent));
    let chain = AskedChain::of(others.iter().map(|(_, row)| ChainMember::of(row)));
    (focus, chain)
}

fn blocking_request(focus: ActivityRequestFocus, budget: CollectionBudget) -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_blocking(focus),
        budget,
    }
}

fn activity_observations(records: &[TelemetryRecord]) -> Vec<&ActivityObservation> {
    records
        .iter()
        .map(|record| {
            let TelemetryRecord::Activity(row) = record else { panic!("expected activity record") };
            row.as_ref()
        })
        .collect()
}

fn explain_blocking(description: &CollectionDescription, records: &[TelemetryRecord]) -> culprit_core::BlockingReport {
    let observations = activity_observations(records);
    let rows = observations
        .into_iter()
        .map(|observation| ActivityFrameRow { observation, reference: None })
        .collect::<Vec<_>>();
    culprit_core::analysis::focused_blocking::explain_in_roster(
        description,
        &rows,
        true,
        &culprit_portable_roster::builtin_roster(),
    )
    .unwrap()
}

#[tokio::test]
async fn bound_blocking_closure_proves_owner_and_sql_through_installed_binding() {
    let original = blocking_focus().await;
    let request = blocking_request(original.clone(), CollectionBudget::default());
    let (mut source, trace) = open_source(blocking_replies(vec![waiter(), owner()], true, true), &request, Some(1));
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    let records = drain(&mut *source, TelemetryStream::ActivityObservations).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 11);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);

    let (snapshot, result) = description.observation.focused_blocking_result().unwrap();
    assert_eq!(result.focus, original);
    assert_eq!(result.binding, FocusedRequestBinding::Matched);
    assert_eq!(result.request_end, BlockingRequestState::SameStatement);
    assert_eq!(result.membership, FocusedRequestMembership::Observed);
    assert_eq!(result.closure.status, BlockingClosureStatus::Observed);
    assert!(!snapshot.coverage.complete_scope);
    assert_eq!(snapshot.observations, 2);

    let observations = activity_observations(&records);
    let report = explain_blocking(&description, &records);
    assert_eq!(report.relationships.len(), 1);
    assert!(report.relationships[0].owner_observed);
    assert!(observations.iter().find(|row| row.key.session.id == "42").unwrap().statement.is_available());
    assert!(!observations.iter().find(|row| row.key.session.id == "55").unwrap().statement.is_available());
}

/// Session 55 works in another database. The details of a poll have no request of that database, but its list has one.
#[tokio::test]
async fn whoever_waits_in_another_database_is_not_reported_as_the_end_of_the_chain() {
    let by_now = fields(&owner(), &[("session_database", Val::Text("warehouse".into()))]);
    for (waits_for, may_go_on) in [(77, true), (0, false)] {
        let elsewhere =
            [("session_id", Val::Int(55)), ("scope_basis", Val::Int(6)), ("session_database_id", Val::Int(9))];
        let waits = [("wait_type", Val::Null), ("blocking_session_id", Val::Int(waits_for))];
        let listed = fields(&fields(&waiter(), &elsewhere), &waits);
        let mut replies = blocking_replies(vec![waiter(), by_now.clone()], true, true);
        replies.insert(SESSIONS, Ok(vec![roster::fixture::of(&[waiter(), listed])]));
        let request = blocking_request(blocking_focus().await, CollectionBudget::default());
        let (mut source, _) = open_source(replies, &request, Some(1));
        let description = source.describe().await.unwrap();
        let records = drain(&mut *source, TelemetryStream::ActivityObservations).await;
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        let blocking = explain_blocking(&description, &records).blocking.unwrap();
        let chain = &blocking.chains[0];
        assert_eq!(chain.head, "55");
        assert_eq!(chain.tree.context.as_ref().unwrap().database.as_deref(), Some("warehouse"));
        let says = chain.headline.contains("Whether it was waiting itself isn't known.");
        assert_eq!(says, may_go_on, "{}", chain.headline);
    }
}

#[tokio::test]
async fn bound_missing_or_changed_blocking_participant_and_unverified_owner_keep_distinct_outcomes() {
    let original = blocking_focus().await;
    for changed in [
        None,
        Some(vec![("session_generation", Val::Text("2020-01-01T07:00:01".into()))]),
        Some(vec![("request_generation", Val::Text("2020-01-01T07:58:01".into()))]),
        Some(vec![("statement_start", Val::Int(2))]),
    ] {
        let values = changed.as_ref().map(|changes| vec![replace(&waiter(), changes)]).unwrap_or_default();
        let request = blocking_request(original.clone(), CollectionBudget::default());
        let answered = (Ok(vec![text_of(0, "SELECT 1 FROM dbo.first")]), None);
        let lost = lost_answers().into_iter().map(|(error, reason)| (Err(error), Some(reason)));
        for (text, missing) in std::iter::once(answered).chain(lost) {
            let mut replies = blocking_replies(values.clone(), false, false);
            replies.push(text);
            let (mut source, trace) = open_source(replies, &request, Some(1));
            let description = source.describe().await.unwrap();
            let records = drain(&mut *source, TelemetryStream::ActivityObservations).await;
            assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified, "{missing:?}");
            assert_eq!(source.query_count(), 10);
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
            assert_eq!(trace.close_count(), 1);
            let (_, result) = description.observation.focused_blocking_result().unwrap();
            assert_eq!(
                result.binding,
                if changed.is_none() {
                    FocusedRequestBinding::ParticipantMissing
                } else {
                    FocusedRequestBinding::ParticipantChanged
                }
            );
            assert_eq!(result.membership, FocusedRequestMembership::NotObserved);
            assert_eq!(result.request_end, BlockingRequestState::NotRead);
            assert_eq!(result.closure.status, BlockingClosureStatus::NotRead);
            assert!(records.is_empty());
            let [answer] = result.chain.answers.as_slice() else { panic!("{:?}", result.chain.answers) };
            assert_eq!(answer.key, original.original.key);
            match missing {
                None => assert!(answer.statement.is_available()),
                Some(reason) => assert_eq!(answer.statement, unavailable(reason)),
            }
        }
    }

    let unknown = replace(&waiter(), &[("blocker_generation", Val::Null)]);
    let request = blocking_request(original, CollectionBudget::default());
    let mut replies = blocking_replies(vec![unknown, owner()], true, true);
    replies[SESSIONS + 1] = Ok(vec![participant(0, &waiter())]); // The one that waits is the only one that is asked about.
    let (mut source, trace) = open_source(replies, &request, Some(1));
    let description = source.describe().await.unwrap();
    let records = drain(&mut *source, TelemetryStream::ActivityObservations).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    assert_eq!(records.len(), 1);
    let (_, result) = description.observation.focused_blocking_result().unwrap();
    let observations = activity_observations(&records);
    let rows = observations
        .into_iter()
        .map(|observation| ActivityFrameRow { observation, reference: None })
        .collect::<Vec<_>>();
    let frame = ActivityFrameEvidence::new(&description, &rows, true).unwrap();
    assert!(!frame.has_complete_owner_context(result));
    let report = explain_blocking(&description, &records);
    assert_eq!(report.relationships.len(), 1);
    assert!(!report.relationships[0].owner_observed);
}

#[tokio::test]
async fn bound_blocking_refuses_unknown_role_prelogin_origin_and_foreign_target_before_or_during_read() {
    let original = blocking_focus().await;
    for role in [None, Some(false)] {
        let mut wrong = original.clone();
        wrong.database_writable = role;
        let request = blocking_request(wrong, CollectionBudget::default());
        let (driver, trace) = scripted::provider("fixture.invalid", 1433, Some(1), vec![]).unwrap();
        assert!(MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Ordinary(&request)).is_err());
        assert!(trace.calls().is_empty());
    }
    let mut prelogin = original.clone();
    prelogin.original.session_context = Some(Box::new(ActivitySessionContext {
        lifecycle: SessionLifecycle::PoolResetPrelogin,
        login_age_ms: None,
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: None,
    }));
    let request = blocking_request(prelogin, CollectionBudget::default());
    let (driver, trace) = scripted::provider("fixture.invalid", 1433, Some(1), vec![]).unwrap();
    assert!(MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Ordinary(&request)).is_err());
    assert!(trace.calls().is_empty());

    let mut wrong_target = original;
    wrong_target.target = DatabaseIdentity::server(culprit_mssql::ID, "shop", "foreign.invalid", 1433, None).into();
    let request = blocking_request(wrong_target, CollectionBudget::default());
    let (mut source, trace) = open_source(blocking_replies(vec![waiter()], false, false), &request, Some(1));
    assert!(source.describe().await.is_err());
    assert!(source.query_count() <= 5);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
}

fn schema_actors() -> Vec<NativeRow> {
    let object = ("wait_resource", Val::Text("OBJECT: 7:245575913:0 ".into()));
    vec![
        replace(&waiter(), &[("wait_type", Val::Text("LCK_M_SCH_S".into())), object.clone()]),
        replace(
            &waiter(),
            &[
                ("session_id", Val::Int(55)),
                ("sql_handle", Val::Text("CD".repeat(64))),
                ("query_hash", Val::Text("FEDCBA9876543210".into())),
                ("wait_type", Val::Text("LCK_M_SCH_M".into())),
                object,
                ("blocking_session_id", Val::Int(66)),
            ],
        ),
        replace(&owner(), &[("session_id", Val::Int(66)), ("transaction_id", Val::Int(1066))]),
    ]
}

fn lock_entry(session: i32, mode: &str, status: &str, address: u64, context_id: i32) -> serde_json::Value {
    json!({
        "kind": "lock",
        "data": {
            "session_id": session,
            "resource": {
                "resource_type": "OBJECT",
                "subtype": "",
                "database_id": 7,
                "description": "",
                "associated_entity_id": "245575913",
                "lock_partition": 0,
                "created_without_offset": "2019-01-01T00:00:00",
            },
            "object_label": "dbo.orders",
            "mode": mode,
            "status": status,
            "owner_type": "TRANSACTION",
            "owner_id": format!("10{session}"),
            "owner_guid": null,
            "owner_address": format!("{address:016X}"),
            "request_id": 0,
            "execution_context_id": context_id,
            "transaction": {
                "id": format!("10{session}"),
                "begun_without_offset": "2020-01-01T07:58:30",
                "active_local_user_transaction": true,
            },
        }
    })
}

fn task_entry(waiter: i32, blocker: i32) -> serde_json::Value {
    json!({
        "kind": "task",
        "data": {
            "task_address": format!("000000000000FF{waiter}"),
            "session_id": waiter,
            "execution_context_id": 0,
            "owner_address": format!("{:016X}", waiter as u64),
            "blocking_session_id": blocker,
            "blocker_execution_context_id": 0,
        }
    })
}

fn schema_entries() -> Vec<serde_json::Value> {
    vec![
        lock_entry(42, "Sch-S", "WAIT", 42, 0),
        lock_entry(55, "IX", "GRANT", 155, 0),
        lock_entry(55, "Sch-M", "WAIT", 55, 0),
        lock_entry(66, "IX", "GRANT", 66, 0),
        task_entry(42, 55),
        task_entry(55, 66),
    ]
}

fn metadata_endpoint(entries: &[serde_json::Value]) -> Vec<NativeRow> {
    let mut rows = vec![NativeRow::of(&[
        ("ordinal", Val::Int(-1)),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("population_visible", Val::Bool(true)),
        ("list", Val::Text("read".into())),
        ("lock_payload", Val::Text(serde_json::to_string(entries).unwrap())),
    ])];
    let actors = schema_actors();
    for (row, session) in actors.iter().zip([42, 55, 66]) {
        let checked = participant(position(&actors, &session.to_string()), row);
        let is_idle = session == 66;
        let checked = if is_idle {
            fields(
                &checked,
                &[
                    ("checked_session_id", Val::Null),
                    ("checked_request_id", Val::Null),
                    ("checked_request_generation", Val::Null),
                    ("checked_sql_handle", Val::Null),
                    ("checked_begin", Val::Null),
                    ("checked_end", Val::Null),
                    ("checked_database_id", Val::Null),
                    ("checked_wait_type", Val::Null),
                    ("checked_wait_resource", Val::Null),
                    ("checked_plan_handle", Val::Null),
                    ("checked_query_hash", Val::Null),
                    ("checked_plan_hash", Val::Null),
                ],
            )
        } else {
            checked
        };
        rows.push(fields(
            &checked,
            &[
                ("native_session_id", Val::Int(session)),
                ("native_login", Val::Text("2020-01-01T07:00:00.1533333".into())),
                ("current_requests", Val::Int(if is_idle { 0 } else { 1 })),
                ("request_transaction_id", if is_idle { Val::Null } else { Val::Int(1000 + session) }),
                ("population_visible", Val::Bool(true)),
                ("lock_payload", Val::Null),
            ],
        ));
    }
    rows
}

fn schema_answers(first: Vec<NativeRow>, last: Vec<NativeRow>) -> Answers {
    let texts =
        vec![details(0, "ALTER TABLE dbo.orders ADD pending int NULL"), details(1, "SELECT id FROM dbo.orders")];
    Answers {
        server: bound,
        load: Ok(vec![instance_pressure_row()]),
        sessions: Ok(schema_actors()),
        locks: vec![Ok(first), Ok(last)],
        check: Some(Ok(vec![participant(position(&schema_actors(), "42"), &schema_actors()[0])])),
        parts: vec![Ok(texts)],
    }
}

fn schema_replies(first: Vec<NativeRow>, last: Vec<NativeRow>) -> Replies {
    schema_answers(first, last).in_order()
}

#[tokio::test]
async fn bound_schema_wait_proves_metadata_queue_cascade_and_intent_shared_and_granted_synonyms() {
    let focus = blocking_focus().await;
    let request = blocking_request(focus.clone(), CollectionBudget::default());
    let base = schema_entries();
    let (mut source, trace) =
        open_source(schema_replies(metadata_endpoint(&base), metadata_endpoint(&base)), &request, Some(1));
    let description = source.describe().await.unwrap();
    let records = drain(&mut *source, TelemetryStream::ActivityObservations).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 13);
    assert!(description.target.database().unwrap().incarnation.is_none());
    let report = explain_blocking(&description, &records);
    assert_eq!(report.metadata_queue.evidence.status, MetadataQueueStatus::Observed);
    let queue = &report.metadata_queue.evidence.cascades[0];
    assert_eq!(queue.gatekeeper.session.id, "55");
    assert_eq!(queue.affected[0].actor.session.id, "42");
    assert_eq!(queue.holders[0].actor.session.id, "66");
    assert_eq!(queue.requested_mode, "Sch-M");
    assert_eq!(queue.holders[0].granted_modes, ["IX"]);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);

    let mut is_entries = schema_entries();
    is_entries[0]["data"]["mode"] = json!("IS");
    let mut first = metadata_endpoint(&is_entries);
    let mut last = metadata_endpoint(&is_entries);
    for rows in [&mut first, &mut last] {
        rows[1] = fields(&rows[1], &[("checked_wait_type", Val::Text("LCK_M_IS".into()))]);
    }
    let mut values = schema_answers(first, last);
    let Ok(rows) = &mut values.sessions else { panic!() };
    rows[0] = fields(&rows[0], &[("wait_type", Val::Text("LCK_M_IS".into()))]);
    let Some(Ok(check)) = &mut values.check else { panic!() };
    check[0] = fields(&check[0], &[("checked_wait_type", Val::Text("LCK_M_IS".into()))]);
    let (mut source, _) = open_source(values.in_order(), &request, Some(1));
    let description = source.describe().await.unwrap();
    let records = drain(&mut *source, TelemetryStream::ActivityObservations).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    let evidence = explain_blocking(&description, &records).metadata_queue.evidence;
    assert_eq!(evidence.status, MetadataQueueStatus::Observed, "{evidence:?}");
    assert_eq!(evidence.cascades.len(), 1);
    assert_eq!(evidence.cascades[0].gatekeeper.session.id, "55");
    assert_eq!(evidence.cascades[0].affected[0].actor.session.id, "42");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let mut granted = schema_entries();
    for entry in &mut granted {
        if entry["kind"] == "lock" && entry["data"]["status"] == "GRANT" {
            entry["data"]["status"] = json!("GRANTED");
        }
    }
    let (mut source, _) =
        open_source(schema_replies(metadata_endpoint(&granted), metadata_endpoint(&granted)), &request, Some(1));
    let description = source.describe().await.unwrap();
    let records = drain(&mut *source, TelemetryStream::ActivityObservations).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(explain_blocking(&description, &records).metadata_queue.evidence.status, MetadataQueueStatus::Observed);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn bound_settlement_mutations_denial_and_limits_preserve_explicit_metadata_queue_gaps() {
    let focus = blocking_focus().await;
    let request = blocking_request(focus.clone(), CollectionBudget::default());
    for fault in ["transaction", "object", "resource", "mode", "edge", "actor", "mars", "hidden", "convert"] {
        let base = schema_entries();
        let first = metadata_endpoint(&base);
        let mut last = metadata_endpoint(&base);
        if matches!(fault, "actor" | "mars" | "hidden") {
            last[2] = match fault {
                "actor" => fields(&last[2], &[("native_login", Val::Text("2020-01-01T07:00:01".into()))]),
                "mars" => fields(&last[2], &[("current_requests", Val::Int(2))]),
                _ => fields(&last[2], &[("checked_session_id", Val::Null)]),
            };
        } else {
            let mut changed = schema_entries();
            match fault {
                "edge" => changed[4]["data"]["blocking_session_id"] = json!(66),
                "transaction" => {
                    changed[2]["data"]["transaction"]["begun_without_offset"] = json!("2020-01-01T07:58:31")
                }
                "object" => changed[2]["data"]["resource"]["created_without_offset"] = json!("2020-01-01T05:59:59"),
                "resource" => changed[2]["data"]["resource"]["lock_partition"] = json!(1),
                "mode" => changed[2]["data"]["mode"] = json!("Sch-S"),
                _ => changed[2]["data"]["status"] = json!("CONVERT"),
            }
            last = metadata_endpoint(&changed);
        }
        let (mut source, _) = open_source(schema_replies(first, last), &request, Some(1));
        let description = source.describe().await.unwrap();
        let records = drain(&mut *source, TelemetryStream::ActivityObservations).await;
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert!(explain_blocking(&description, &records).metadata_queue.evidence.cascades.is_empty(), "{fault}");
        assert_eq!(records.len(), 3);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    let denied = vec![fields(&metadata_endpoint(&[])[0], &[("population_visible", Val::Bool(false))])];
    let (mut source, _) = open_source(schema_replies(denied.clone(), denied), &request, Some(1));
    let description = source.describe().await.unwrap();
    let records = drain(&mut *source, TelemetryStream::ActivityObservations).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    let evidence = explain_blocking(&description, &records).metadata_queue.evidence;
    assert_eq!(evidence.status, MetadataQueueStatus::Unavailable);
    assert!(evidence.issues.contains(&MetadataQueueIssue::NativeVisibilityUnavailable));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    // One more than the read asks for.
    let recipes = crate::mssql::recipes::declarations();
    let most = recipes.iter().find(|recipe| recipe.id == "mssql.blocking").unwrap().budget.max_snapshot_rows;
    let mut prefix = schema_entries();
    while prefix.len() <= most as usize {
        prefix.push(lock_entry(66, "IX", "GRANT", 1000 + prefix.len() as u64, 0));
    }
    let base = schema_entries();
    for (first, last) in [
        (metadata_endpoint(&prefix), metadata_endpoint(&prefix)),
        (metadata_endpoint(&prefix), metadata_endpoint(&base)),
        (metadata_endpoint(&base), metadata_endpoint(&prefix)),
    ] {
        let (mut source, _) = open_source(schema_replies(first, last), &request, Some(1));
        let description = source.describe().await.unwrap();
        let records = drain(&mut *source, TelemetryStream::ActivityObservations).await;
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        let evidence = explain_blocking(&description, &records).metadata_queue.evidence;
        assert!(evidence.cascades.is_empty());
        assert!(evidence.issues.contains(&MetadataQueueIssue::LockEvidenceLimited));
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    let whole = || schema_answers(metadata_endpoint(&base), metadata_endpoint(&base));
    let limited_values = Answers { locks: Vec::new(), ..whole() };
    let limited_request =
        blocking_request(focus.clone(), CollectionBudget { max_snapshot_rows: 3, ..Default::default() });
    let (mut source, _) = open_source(limited_values.in_order(), &limited_request, Some(1));
    let description = source.describe().await.unwrap();
    let records = drain(&mut *source, TelemetryStream::ActivityObservations).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 11, "without the locks, and nobody asks for a text that a row shows");
    let asked = activity_observations(&records).into_iter().find(|row| row.key.session.id == "42").unwrap();
    assert!(asked.statement.is_available(), "the limit is about the locks");
    assert!(
        explain_blocking(&description, &records)
            .metadata_queue
            .evidence
            .issues
            .contains(&MetadataQueueIssue::NativeDetailsNotRecorded)
    );
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let mut many = schema_entries();
    for context_id in 1..=65 {
        many.push(lock_entry(42, "Sch-S", "WAIT", 2000 + context_id as u64, context_id));
    }
    let (mut source, _) =
        open_source(schema_replies(metadata_endpoint(&many), metadata_endpoint(&many)), &request, Some(1));
    let description = source.describe().await.unwrap();
    let records = drain(&mut *source, TelemetryStream::ActivityObservations).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(records.len(), 3);
    assert!(
        explain_blocking(&description, &records)
            .metadata_queue
            .evidence
            .issues
            .contains(&MetadataQueueIssue::LockEvidenceLimited)
    );
    assert!(records.iter().all(TelemetryRecord::is_valid));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    // Another connection brings the second list of locks, so the two say nothing about one server.
    let (mut source, trace) = open_source(whole().in_order(), &request, Some(1));
    trace.change_generation_at(13);
    let error = source.describe().await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 13);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    // The server refuses or loses the question for the texts, or it names none. The graph is complete by then. The last
    // one also gives up the connection.
    let lost = lost_answers().map(|(error, reason)| (Err(error), reason, false));
    let refused = Err(scripted::refusal(ErrorCode::PermissionDenied, 300));
    let others = [
        (Ok(Vec::new()), PayloadUnavailable::SourceUnavailable, false),
        (refused, PayloadUnavailable::Restricted, true),
    ];
    for (texts, reason, gives_up_the_connection) in lost.into_iter().chain(others) {
        let (mut source, trace) = open_source(Answers { parts: vec![texts], ..whole() }.in_order(), &request, Some(1));
        if gives_up_the_connection {
            trace.change_generation_at(11);
        }
        let description = source.describe().await.unwrap();
        let records = drain(&mut *source, TelemetryStream::ActivityObservations).await;
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        let evidence = explain_blocking(&description, &records).metadata_queue.evidence;
        if gives_up_the_connection || reason == PayloadUnavailable::NotInTime {
            assert_eq!(source.query_count(), 11, "a lost connection cannot supply lock details");
            assert!(evidence.issues.contains(&MetadataQueueIssue::NativeDetailsNotRecorded));
        } else {
            assert_eq!(evidence.status, MetadataQueueStatus::Observed, "{reason:?}");
        }
        assert!(
            activity_observations(&records)
                .into_iter()
                .filter(|point| point.key.request.is_some())
                .all(|point| !point.statement.is_available())
        );
        let (_, result) = description.observation.focused_blocking_result().unwrap();
        assert_eq!(about(&result.chain.answers, "42").statement, unavailable(reason));
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

/// The texts, the lock of the session at the end, and the name of what it locked. Everybody has gone by now.
#[tokio::test]
async fn bound_questions_about_a_chain_cost_only_their_own_answer_when_one_is_refused_or_lost() {
    let waiter = replace(&waiter(), &[("wait_resource", Val::Text("OBJECT: 7:245575913:0 ".into()))]);
    let owner = replace(&owner(), &[("request_database_id", Val::Null)]);
    let sessions = vec![with_session(&waiter, "running"), with_session(&owner, "sleeping")];
    let (focus, chain) = chain_of(sessions).await;
    let mut request = blocking_request(focus.clone(), CollectionBudget::default());
    request.selection = CollectionSelection::blocking_chain(focus, chain);
    let name = NativeRow::of(&[
        ("ordinal", Val::Int(0)),
        ("name", Val::Text("dbo.orders".into())),
        ("index_name", Val::Null),
        ("type", Val::Text("U".into())),
        ("read_at", Val::Text("2020-01-01T06:00:02.1234567Z".into())),
    ]);
    let sql = "UPDATE dbo.orders SET note=N'text'";
    let whole = || -> Replies { vec![Ok(vec![text_of(0, sql), text_of(1, sql)]), Ok(vec![]), Ok(vec![name.clone()])] };
    let refusal = || scripted::refusal(ErrorCode::PermissionDenied, 300);
    for lost in 0..3 {
        for is_stop in [false, true] {
            let mut answers = whole();
            answers[lost] = Err(if is_stop { ScriptError::Stopped(CollectionStop::TimedOut) } else { refusal() });
            // After a stop the connection is gone, so nobody asks the rest.
            answers.truncate(if is_stop { lost + 1 } else { 3 });
            let asked = answers.len();
            let mut replies = blocking_replies(vec![], false, false);
            replies.extend(answers);
            let (mut source, trace) = open_source(replies, &request, Some(1));
            let description = source.describe().await.unwrap();
            assert!(drain(&mut *source, TelemetryStream::ActivityObservations).await.is_empty());
            assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
            assert_eq!(source.query_count() as usize, 9 + asked);
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
            assert_eq!(trace.close_count(), 1);

            let (_, result) = description.observation.focused_blocking_result().unwrap();
            assert_eq!(result.binding, FocusedRequestBinding::ParticipantMissing);
            let (waited, held) = (about(&result.chain.answers, "42"), about(&result.chain.answers, "55"));
            let was_answered = |question: usize| question != lost && question < asked;
            assert_eq!(waited.statement.is_available(), was_answered(0), "{lost} {is_stop}");
            let name = waited.waited_for.as_ref().map(|object| object.name.as_str());
            assert_eq!(name, was_answered(2).then_some("dbo.orders"), "{lost} {is_stop}");
            let Some(LockTaker::Unknown { reason }) = &held.lock else { panic!("{:?}", held.lock) };
            let stop = match (lost, is_stop) {
                (1, false) => None,
                (0 | 1, true) => Some(CollectionStop::TimedOut),
                // It was answered, but without the row that was asked for.
                _ => Some(CollectionStop::InvalidPage),
            };
            match stop {
                Some(stop) => assert_eq!(*reason, DerivedUnproven::ReadStopped { stop }),
                None => assert!(matches!(reason, DerivedUnproven::Refused { .. }), "{reason:?}"),
            }
        }
    }
}

fn output_owner() -> NativeRow {
    replace(
        &waiter(),
        &[
            ("session_id", Val::Int(55)),
            ("blocking_session_id", Val::Int(0)),
            ("blocker_generation", Val::Null),
            ("wait_type", Val::Text("ASYNC_NETWORK_IO".into())),
            ("wait_ms", Val::Int(37)),
        ],
    )
}

fn output_waiter(count: Option<i64>) -> NativeRow {
    let owner = output_owner();
    let original = waiter();
    let mut columns = original.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    columns.extend([
        ("output_context_collected", Val::Int(1)),
        ("output_request_population_visible", Val::Int(1)),
        ("output_owner_current_requests", count.map_or(Val::Null, Val::Int)),
        ("output_owner_request_id", row_field(&owner, "request_id")),
        ("output_owner_request_generation", row_field(&owner, "request_generation")),
        ("output_owner_wait_type", row_field(&owner, "wait_type")),
        ("output_owner_wait_ms", row_field(&owner, "wait_ms")),
        ("output_owner_sql_handle", row_field(&owner, "sql_handle")),
        ("output_owner_statement_start", row_field(&owner, "statement_start")),
        ("output_owner_statement_end", row_field(&owner, "statement_end")),
        ("output_owner_request_database_id", row_field(&owner, "request_database_id")),
    ]);
    NativeRow::of(&columns)
}

#[tokio::test]
async fn bound_output_blocking_retains_single_request_proof_and_withholds_null_multiple_or_hidden_cases() {
    let focus = blocking_focus().await;
    let request = blocking_request(focus, CollectionBudget::default());

    let (mut source, _) =
        open_source(blocking_replies(vec![output_waiter(Some(1)), output_owner()], true, true), &request, Some(1));
    let description = source.describe().await.unwrap();
    let records = drain(&mut *source, TelemetryStream::ActivityObservations).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 11);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let observations = activity_observations(&records);
    let rows = observations
        .into_iter()
        .map(|observation| ActivityFrameRow { observation, reference: None })
        .collect::<Vec<_>>();
    let frame = ActivityFrameEvidence::new(&description, &rows, true).unwrap();
    let proof = output_blocking(&frame).unwrap();
    assert_eq!(proof.status, OutputBlockingStatus::Observed);
    let [case] = proof.cases.as_slice() else { panic!() };
    assert_eq!(case.owner.current_requests, Some(culprit_model::Counter::new(1)));
    assert_eq!(case.owner.wait_ms, Some(culprit_model::Counter::new(37)));
    assert!(matches!(case.dependency, OutputBlockingDependency::NativeSession));

    for count in [None, Some(2)] {
        let (mut source, _) =
            open_source(blocking_replies(vec![output_waiter(count), output_owner()], true, true), &request, Some(1));
        let description = source.describe().await.unwrap();
        let records = drain(&mut *source, TelemetryStream::ActivityObservations).await;
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        let observations = activity_observations(&records);
        let rows = observations
            .into_iter()
            .map(|observation| ActivityFrameRow { observation, reference: None })
            .collect::<Vec<_>>();
        let frame = ActivityFrameEvidence::new(&description, &rows, true).unwrap();
        let proof = output_blocking(&frame).unwrap();
        assert_ne!(proof.status, OutputBlockingStatus::Observed);
        assert!(proof.cases.is_empty());
        assert!(ActivityEvidence::blocking_for_frame(&frame).iter().any(|edge| edge.owner_observed));
    }

    for visibility in [Val::Int(0), Val::Null] {
        let row = replace(&output_waiter(Some(1)), &[("output_request_population_visible", visibility)]);
        let (mut source, _) = open_source(blocking_replies(vec![row, output_owner()], true, true), &request, Some(1));
        let description = source.describe().await.unwrap();
        let records = drain(&mut *source, TelemetryStream::ActivityObservations).await;
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        let observations = activity_observations(&records);
        let rows = observations
            .into_iter()
            .map(|observation| ActivityFrameRow { observation, reference: None })
            .collect::<Vec<_>>();
        let frame = ActivityFrameEvidence::new(&description, &rows, true).unwrap();
        assert!(output_blocking(&frame).unwrap().cases.is_empty());
    }
}
