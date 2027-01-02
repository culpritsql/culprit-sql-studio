use super::*;
use crate::family::session::actions::offered;
use crate::reads::fixture::{BACKEND, NODE, NOW, OTHER_NODE, REQUEST, Reader, instrumented, row};
use crate::reads::fixture_owner;
use culprit_protocol::CollectionStop;
use culprit_protocol::text_query::Row;

fn point(backend: &str, request: &str, application: &str) -> Row {
    row(&[
        ("observed_at", Some(NOW)),
        ("pid", Some("42")),
        ("backend_type", Some("client backend")),
        ("backend_start", Some(backend)),
        ("query_start", Some(request)),
        ("database_oid", Some("42")),
        ("database", Some("shop")),
        ("state", Some("active")),
        ("application_name", Some(application)),
    ])
}
fn native_actor(backend: Option<&str>, backend_type: &str, database_oid: u32) -> Option<ActivityRow> {
    let row = row(&[
        ("pid", Some("42")),
        ("database_oid", Some("42")),
        ("database", Some("shop")),
        ("backend_type", Some(backend_type)),
        ("backend_start", backend),
        ("query_start", Some(REQUEST)),
        ("state", Some("active")),
        ("application_name", Some("app")),
    ]);
    ActivityRow::decode(&row, &database_oid.to_string(), culprit_yugabyte_portable::PROFILE.grammar()).unwrap()
}
async fn original_target() -> SessionActionTarget {
    let mut replies = instrumented(NODE, "2020-01-01T05:00:00Z");
    replies.extend(instrumented(NODE, "2020-01-01T05:00:00Z"));
    let mut reader = Reader { replies: replies.into(), ..Default::default() };
    let before = native::metadata::read(&mut reader, "fixture.invalid", 5433).await.unwrap();
    let after = native::metadata::read(&mut reader, "fixture.invalid", 5433).await.unwrap();
    let context = before.completed_action_context(&after).unwrap();
    let actor = native_actor(Some(BACKEND), "client backend", before.probe.oid).unwrap();
    let observed = original(actor, NODE).unwrap();
    target(&observed, Some(&context), NODE).unwrap()
}
fn attempt(point: Row, after_node: &str, after_start: &str, signalled: bool) -> Reader {
    let mut replies = instrumented(NODE, "2020-01-01T05:00:00Z");
    replies.extend(instrumented(after_node, after_start));
    replies.push(Ok(vec![point]));
    replies.push(Ok(vec![row(&[("signalled", Some(if signalled { "t" } else { "f" }))])]));
    Reader { replies: replies.into(), ..Default::default() }
}
async fn act(reader: &mut Reader, target: &SessionActionTarget, action: SessionAction) -> Result<SessionActionOutcome> {
    interrupt_from(reader, "fixture.invalid", 5433, target, action, &CollectionBudget::default()).await
}

#[tokio::test]
async fn canonical_native_key_and_request_generation_reach_only_the_local_guarded_signal() {
    let target = original_target().await;
    assert_eq!(target.context.database_writable, None, "YSQL recovery state is not database updateability proof");
    assert!(target.is_valid_for(SessionAction::Cancel));
    assert_eq!(target.activity.session.id, format!("{NODE}/42"));
    assert_eq!(target.activity.session.generation, BACKEND);
    assert_eq!(target.activity.request.as_ref().unwrap().generation, REQUEST);
    let session = &target.activity.session;
    assert_eq!(
        fixture_owner().spec().live_session_id(&session.id, &session.generation),
        format!("{NODE}/42/{BACKEND}")
    );
    let mut reader = attempt(point(BACKEND, REQUEST, "app"), NODE, "2020-01-01T05:00:00Z", true);
    assert_eq!(act(&mut reader, &target, SessionAction::Cancel).await.unwrap(), SessionActionOutcome::SignalSent);
    assert_eq!(reader.calls.len(), ACTION_QUERIES as usize - 1, "the owner adds its one bounded setup phase");
    let sql = reader.calls.last().unwrap();
    assert!(sql.contains("pg_cancel_backend(a.pid)"));
    assert!(
        sql.contains("a.backend_start=")
            && sql.contains("a.query_start=")
            && sql.contains("yb_get_local_tserver_uuid()")
    );
    assert!(sql.contains("backend_type='client backend'") && sql.contains("a.pid<>pg_catalog.pg_backend_pid()"));
    assert!(!sql.contains("gv$"));
}

#[tokio::test]
async fn different_backend_request_node_or_process_cannot_inherit_the_observed_target() {
    let target = original_target().await;
    for (backend, request, node, started) in [
        ("2020-01-01T05:30:01.000000Z", REQUEST, NODE, "2020-01-01T05:00:00Z"),
        (BACKEND, "2020-01-01T05:59:01Z", NODE, "2020-01-01T05:00:00Z"),
        (BACKEND, REQUEST, OTHER_NODE, "2020-01-01T05:00:00Z"),
        (BACKEND, REQUEST, NODE, "2020-01-01T05:00:01Z"),
    ] {
        let mut reader = attempt(point(backend, request, "app"), node, started, true);
        assert!(act(&mut reader, &target, SessionAction::Cancel).await.is_err());
        assert!(!reader.calls.iter().any(|sql| sql.contains("pg_cancel_backend")));
    }
}

/// A signal on a wrong answer ends the work of somebody else.
#[tokio::test]
async fn only_one_valid_row_about_the_session_sends_a_signal() {
    let target = original_target().await;
    let good = || point(BACKEND, REQUEST, "app");
    let invalid = || point("no time", REQUEST, "app");
    for (case, rows) in [
        ("two rows", vec![good(), good()]),
        ("no row", vec![]),
        ("a row that isn't valid", vec![invalid()]),
        ("a valid row and one that isn't", vec![good(), invalid()]),
    ] {
        for action in [SessionAction::Cancel, SessionAction::Terminate] {
            let mut reader = attempt(good(), NODE, "2020-01-01T05:00:00Z", true);
            let answer = reader.replies.len() - 2;
            reader.replies[answer] = Ok(rows.clone());
            assert!(act(&mut reader, &target, action).await.is_err(), "{case}");
            assert!(!reader.calls.iter().any(|sql| sql.contains("_backend(a.pid)")), "{case} sends a signal");
        }
    }
}

#[tokio::test]
async fn termination_remains_session_scoped_and_native_false_is_failure() {
    let target = original_target().await;
    let mut reader = attempt(point(BACKEND, "2020-01-01T05:59:01Z", "app"), NODE, "2020-01-01T05:00:00Z", true);
    assert_eq!(act(&mut reader, &target, SessionAction::Terminate).await.unwrap(), SessionActionOutcome::SignalSent);
    assert!(!reader.calls.last().unwrap().contains("a.query_start="));
    let mut reader = attempt(point(BACKEND, REQUEST, "app"), NODE, "2020-01-01T05:00:00Z", false);
    assert_eq!(
        act(&mut reader, &target, SessionAction::Cancel).await.unwrap_err().code,
        culprit_model::ErrorCode::QueryFailed
    );
}

#[tokio::test]
async fn remote_and_pooled_rows_keep_native_identity_without_receiving_the_local_action_context() {
    let target = original_target().await;
    let mut reader = Reader { replies: instrumented(NODE, "2020-01-01T05:00:00Z").into(), ..Default::default() };
    let metadata = native::metadata::read(&mut reader, "fixture.invalid", 5433).await.unwrap();
    let actor = native_actor(Some(BACKEND), "client backend", metadata.probe.oid).unwrap();
    let observed = original(actor, OTHER_NODE).unwrap();
    assert_ne!(observed.key.session, target.activity.session);
    assert!(super::target(&observed, Some(&target.context), OTHER_NODE).is_none());
    let actor = native_actor(Some(BACKEND), "yb-conn-mgr worker connection", metadata.probe.oid).unwrap();
    let observed = original(actor, NODE).unwrap();
    assert!(super::target(&observed, Some(&target.context), NODE).is_none());
    assert!(native_actor(None, "yb-conn-mgr worker connection", metadata.probe.oid).is_none());
}

#[tokio::test]
async fn source_cancellation_and_unqualified_targets_stop_without_a_signal_or_reopen() {
    let mut target = original_target().await;
    target.context.partition = SourcePartition::Target;
    let mut reader = Reader::default();
    assert!(act(&mut reader, &target, SessionAction::Cancel).await.is_err());
    assert!(reader.calls.is_empty());
    let target = original_target().await;
    let mut reader = Reader { replies: vec![Err(CollectionStop::Cancelled.error())].into(), ..Default::default() };
    assert!(act(&mut reader, &target, SessionAction::Cancel).await.is_err());
    assert_eq!(reader.calls.len(), 1);
}

#[tokio::test]
async fn unknown_native_role_is_not_rewritten_to_match_a_claimed_known_role() {
    let mut target = original_target().await;
    target.context.database_writable = Some(true);
    let mut reader = attempt(point(BACKEND, REQUEST, "app"), NODE, "2020-01-01T05:00:00Z", true);
    assert!(act(&mut reader, &target, SessionAction::Cancel).await.is_err());
    assert!(!reader.calls.iter().any(|sql| sql.contains("pg_cancel_backend")));
}

#[tokio::test]
async fn the_source_offers_actions_only_for_qualified_rows_and_retains_the_production_refusal() {
    let target = original_target().await;
    let native_session = &target.activity.session;
    let mut session = culprit_protocol::Session {
        resource_usage: None,
        progress_eligible: None,
        blocking_status: None,
        sql_context: None,
        code: None,
        sql_unavailable: None,
        activity_key: None,
        id: fixture_owner().spec().live_session_id(&native_session.id, &native_session.generation),
        action_target: Some(target),
        user: None,
        application: None,
        host: None,
        database: None,
        state: "active".into(),
        command: None,
        wait: None,
        wait_ms: None,
        wait_resources: None,
        blocked_by: None,
        elapsed_ms: None,
        transaction_ms: None,
        cpu_ms: None,
        reads: None,
        sql: None,
        maintenance: None,
        waiting_on_lock: None,
    };
    assert_eq!(
        offered(std::slice::from_ref(&session), culprit_model::Environment::Local, fixture_owner().spec()),
        vec![SessionAction::Cancel, SessionAction::Terminate]
    );
    assert!(
        offered(std::slice::from_ref(&session), culprit_model::Environment::Production, fixture_owner().spec())
            .is_empty()
    );
    session.action_target.as_mut().unwrap().activity.request = None;
    assert_eq!(
        offered(std::slice::from_ref(&session), culprit_model::Environment::Local, fixture_owner().spec()),
        vec![SessionAction::Terminate]
    );
    session.action_target = None;
    assert!(
        offered(std::slice::from_ref(&session), culprit_model::Environment::Local, fixture_owner().spec()).is_empty()
    );
}

#[tokio::test]
async fn replacement_transport_invalidates_even_an_identical_backend_witness() {
    let target = original_target().await;
    let mut reader = attempt(point(BACKEND, REQUEST, "app"), NODE, "2020-01-01T05:00:00Z", true);
    let before_signal = reader.replies.len() - 1;
    reader.replace_after = Some(before_signal);
    assert!(act(&mut reader, &target, SessionAction::Cancel).await.is_err());
    assert_eq!(reader.calls.len(), before_signal);
    assert_eq!(reader.replies.len(), 1);
}
