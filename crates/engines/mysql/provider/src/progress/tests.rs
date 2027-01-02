use super::*;
use crate::execution::{MAX_LIVE_QUERIES, live_budget, query_progress_from};
use crate::rows::Value;
use crate::{read::test_support::Read, rows::Rec};
use culprit_model::Counter;
use culprit_model::{Error, ErrorCode, SourceState, plan::DefinitionPayload};
use culprit_mysql_knowledge::request_work::valid_current_request_read;
use culprit_protocol::CollectionReadFields;
use culprit_read::FrozenStream;
use test_support::*;

async fn collect(reader: &mut Read, focus: Option<&NativeRequestOrigin>) -> Result<Captured> {
    current_request(
        reader,
        connector().as_ref(),
        7,
        focus.map(NativeRequestOrigin::as_origin),
        &bounded_budget(&CollectionBudget::default()),
    )
    .await
}
fn after() -> Vec<Result<Vec<Rec>>> {
    bound(AFTER, "8.4.0", Some(UUID), false, 100, true)
}

#[tokio::test]
async fn one_held_native_profile_retains_exact_current_request_temp_and_parent_linked_untimed_stage() {
    let focus = original_focus();
    let mut io = reader(after(), Ok(vec![stage(&[])]), statement(&[]));
    let captured = collect(&mut io, Some(&focus)).await.unwrap();
    assert_eq!(io.query_count(), 23, "seven setup phases, both native bounds, selected point/stage and final actor");
    assert!(io.live_plans().is_empty());
    assert!(io.replies.is_empty());
    assert_eq!(captured.snapshot.outcome.binding, FocusedRequestBinding::Matched);
    assert_eq!(captured.snapshot.outcome.membership, FocusedRequestMembership::Observed);
    assert_eq!(captured.snapshot.coverage.state, SourceState::Collected);
    let [point] = captured.snapshot.observations.as_slice() else { panic!() };
    assert_eq!(point.actor, *focus.as_origin().actor);
    assert_eq!(Some(&point.statement_identity), focus.as_origin().statement_identity);
    assert_eq!(point.scope, ActivityScopeBasis::RequestDatabase);
    assert_eq!(point.work.rows_examined, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(point.work.created_tmp_tables, Some(Counter::new(1)));
    assert_eq!(point.work.created_tmp_disk_tables, Some(Counter::new(0)));
    assert!(point.work.sort_merge_passes.is_none());
    let MysqlStageObservation::Observed { event } = &point.work.stage else { panic!() };
    assert_eq!(event.nesting_event_type, "STATEMENT");
    assert_eq!(event.nesting_event_id, point.work.statement_event_id);
    assert!(event.timer_start_ps.is_none(), "an untimed stage can retain native parentage/work");
    assert_eq!(event.work_completed, Some(Counter::new(9_007_199_254_740_993)));
    let DefinitionPayload::Available { text, .. } = &point.statement else { panic!() };
    assert!(!text.contains("9264"));
}

/// The server reads the list of sessions before the statement beside it, and the session may have gone on in between.
#[tokio::test]
async fn a_text_of_the_list_of_sessions_counts_only_if_a_look_before_had_the_same_statement() {
    let listed = |sql: Option<&str>| {
        let bytes = sql.map_or(Value::Null, |sql| (sql.len() as u64).into());
        let text = sql.map_or(Value::Null, Value::from);
        statement(&[("sql_text", text), ("sql_text_bytes", bytes), ("is_listed", 1u64.into()), ("is_cut", 0u64.into())])
    };
    let (earlier, this) = ("DELETE FROM others", "UPDATE orders SET note='Canary'");
    let focus = original_focus();
    for (origin, first, last, shown) in [
        (Some(&focus), Some(this), Some(this), Some("UPDATE orders SET note=")),
        (Some(&focus), Some(this), None, Some("UPDATE orders SET note=")),
        (None, Some(earlier), Some(this), Some("UPDATE orders SET note=")),
        (None, Some(earlier), None, None),
    ] {
        let mut io = reader(after(), Ok(vec![stage(&[])]), listed(last));
        let first_look = bound(BEFORE, "8.4.0", Some(UUID), false, 100, true).len();
        io.replies[first_look] = Ok(vec![listed(first)]);
        let captured = collect(&mut io, origin).await.unwrap();
        let [point] = captured.snapshot.observations.as_slice() else { panic!("it still runs") };
        let text = point.statement.whole_text();
        assert_eq!(text.is_some(), shown.is_some(), "{text:?}");
        assert!(text.unwrap_or_default().starts_with(shown.unwrap_or_default()), "{text:?}");
        assert!(!text.unwrap_or_default().contains("Canary"), "{text:?}");
    }
}

#[tokio::test]
async fn participant_changes_never_install_the_current_row_or_a_plan_by_numeric_session() {
    for changes in [
        vec![("thread_id", 108u64.into()), ("statement_thread_id", 108u64.into())],
        vec![("event_id", 5u64.into())],
        vec![("timer_start", 6u64.into())],
    ] {
        let focus = original_focus();
        let mut io = reader(after(), Ok(vec![stage(&[])]), statement(&changes));
        let captured = collect(&mut io, Some(&focus)).await.unwrap();
        assert_eq!(captured.snapshot.outcome.binding, FocusedRequestBinding::ParticipantChanged);
        assert_eq!(captured.snapshot.outcome.membership, FocusedRequestMembership::NotObserved);
        assert!(captured.snapshot.observations.is_empty());
        assert!(!captured.snapshot.coverage.complete_scope);
        assert_eq!(captured.snapshot.coverage.state, SourceState::Partial);
        assert!(!captured.has_plan());
    }
}

#[tokio::test]
async fn original_member_role_or_epoch_mismatch_stops_before_selected_native_work() {
    for (member, readonly, uptime) in
        [("f54a461c-0001-4000-8000-000000000002", false, 100), (UUID, true, 100), (UUID, false, 101)]
    {
        let mut io = Read::with(bound(BEFORE, "8.4.0", Some(member), readonly, uptime, true));
        let error = collect(&mut io, Some(&original_focus())).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert!(!io.queries.iter().any(|(sql, _, _)| sql.contains("t.PROCESSLIST_ID=?")
            || sql.contains("FROM performance_schema.events_stages_current")));
    }
    let mut io = Read::with(bound(BEFORE, "8.4.0", None, false, 100, true));
    assert_eq!(
        CollectionStop::from_error(&collect(&mut io, Some(&original_focus())).await.err().unwrap()),
        CollectionStop::SourceChanged
    );
    assert!(!io.queries.iter().any(|(sql, _, _)| sql.contains("t.PROCESSLIST_ID=?")));
}

#[tokio::test]
async fn native_owner_changes_at_completion_withhold_every_provisional_point() {
    for (member, readonly, uptime) in
        [("f54a461c-0001-4000-8000-000000000002", false, 100), (UUID, true, 100), (UUID, false, 101)]
    {
        let mut io =
            reader(bound(AFTER, "8.4.0", Some(member), readonly, uptime, true), Ok(vec![stage(&[])]), statement(&[]));
        let error = collect(&mut io, Some(&original_focus())).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert!(io.replies.is_empty());
    }
}

#[tokio::test]
async fn stage_denial_preserves_request_temp_counters_and_terminal_errors_issue_no_followup() {
    let mut io = reader(after(), Err(Error::new(ErrorCode::PermissionDenied, "native stage denied")), statement(&[]));
    let captured = collect(&mut io, Some(&original_focus())).await.unwrap();
    let point = &captured.snapshot.observations[0];
    assert_eq!(point.work.created_tmp_disk_tables, Some(Counter::new(0)));
    assert_eq!(
        point.work.stage,
        MysqlStageObservation::Unavailable { reason: MysqlStageUnavailable::PermissionDenied }
    );
    assert_eq!(captured.snapshot.coverage.state, SourceState::Partial);
    for stop in [
        CollectionStop::Cancelled,
        CollectionStop::TimedOut,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::QueryLimit,
        CollectionStop::ByteLimit,
    ] {
        let mut io = reader(after(), Err(stop.error()), statement(&[]));
        assert_eq!(CollectionStop::from_error(&collect(&mut io, Some(&original_focus())).await.err().unwrap()), stop);
        assert_eq!(
            io.queries.len(),
            6,
            "no actor recheck, context retry or process-list fallback after a terminal stage read"
        );
        assert!(io.live_plans().is_empty());
    }
}

#[tokio::test]
async fn known_current_owner_does_not_supply_missing_original_owner_and_session_database_stays_weaker() {
    let focus = original_focus_in(SourcePartition::Target);
    let mut io = reader(after(), Ok(vec![stage(&[])]), statement(&[]));
    let captured = collect(&mut io, Some(&focus)).await.unwrap();
    assert_eq!(captured.snapshot.outcome.binding, FocusedRequestBinding::UnverifiedOriginalScope);
    let mut io = reader(after(), Ok(vec![stage(&[])]), statement(&[("request_db", Value::Null)]));
    io.replies[4] = Ok(vec![statement(&[("request_db", Value::Null)])]);
    let captured = collect(&mut io, None).await.unwrap();
    assert_eq!(captured.snapshot.observations[0].scope, ActivityScopeBasis::SessionDatabase);
    assert_eq!(captured.snapshot.coverage.state, SourceState::Partial);
    assert!(!captured.snapshot.coverage.complete_scope);
}

#[tokio::test]
async fn missing_and_foreign_scope_are_not_healthy_empty_or_a_completion_verdict() {
    for rows in [vec![], vec![statement(&[("request_db", "foreign".into())])]] {
        let mut replies = bound(BEFORE, "8.4.0", Some(UUID), false, 100, true);
        replies.push(Ok(rows));
        replies.extend(after());
        let mut io = Read::with(replies);
        let captured = collect(&mut io, Some(&original_focus())).await.unwrap();
        assert!(captured.snapshot.observations.is_empty());
        assert!(!captured.snapshot.coverage.complete_scope);
        assert_eq!(captured.snapshot.coverage.state, SourceState::Partial);
    }
}

#[tokio::test]
async fn maria_stage_events_keep_parent_identity_but_never_project_mysql_only_work_columns() {
    let mut replies = bound(BEFORE, "11.8.9-MariaDB", Some(UID), false, 100, true);
    replies.push(Ok(vec![statement(&[])]));
    replies.push(Ok(vec![stage(&[("work_completed", Value::Null), ("work_estimated", Value::Null)])]));
    replies.push(Ok(vec![statement(&[])]));
    replies.extend(bound(AFTER, "11.8.9-MariaDB", Some(UID), false, 100, true));
    let mut io = Read::with(replies).with_native_phases().with_query_budget(MAX_SOURCE_QUERIES, 7);
    let captured = collect(&mut io, None).await.unwrap();
    assert!(valid_current_request_read(&captured.snapshot, None));
    let sql =
        &io.queries.iter().find(|(sql, _, _)| sql.contains("FROM performance_schema.events_stages_current")).unwrap().0;
    assert!(sql.contains("NULL AS work_completed, NULL AS work_estimated"));
    assert!(!sql.contains("WORK_COMPLETED AS"));
    let MysqlStageObservation::Observed { event } = &captured.snapshot.observations[0].work.stage else { panic!() };
    assert!(event.work_completed.is_none() && event.work_estimated.is_none());
    assert_eq!(event.nesting_event_type, "STATEMENT");
}

#[tokio::test]
async fn owned_live_projection_closes_on_success_error_and_unconfirmed_completion() {
    for shutdown in [SourceShutdown::Quiescent, SourceShutdown::Unconfirmed] {
        let mut io = reader(after(), Ok(vec![stage(&[])]), statement(&[]));
        io.shutdown = Some(shutdown);
        let result =
            query_progress_from(&mut io, &connector(), 7, &bounded_budget(&CollectionBudget::default()), false).await;
        assert_eq!(io.closed, 1);
        if shutdown == SourceShutdown::Unconfirmed {
            assert_eq!(CollectionStop::from_error(&result.err().unwrap()), CollectionStop::CancellationUnconfirmed);
        } else {
            let live = result.unwrap();
            assert_eq!(live.running, Some(true));
            assert!(live.current_work.is_some());
            assert!(live.phase_fraction.is_some());
        }
    }
    let mut io = reader(after(), Err(CollectionStop::TimedOut.error()), statement(&[]));
    assert!(
        query_progress_from(&mut io, &connector(), 7, &bounded_budget(&CollectionBudget::default()), false)
            .await
            .is_err()
    );
    assert_eq!(io.closed, 1);
}

#[tokio::test]
async fn retained_construction_is_lazy_and_profile_budget_never_widens_a_caller_dimension() {
    for focus in [original_focus(), original_focus_in(SourcePartition::Target)] {
        let mut source = native_source(connector(), focus, &bounded_budget(&CollectionBudget::default()));
        assert_eq!(source.query_count(), 0);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.query_count(), 0);
    }
    let strict = CollectionBudget {
        max_queries: 1,
        max_snapshot_rows: 1,
        page_rows: 1,
        page_bytes: 1024,
        total_bytes: 1024,
        max_sql_bytes: 1024,
        max_plan_bytes: 1024,
        max_pages: 1,
        statement_timeout_ms: 1,
        total_timeout_ms: 1,
    };
    strict.validate().unwrap();
    assert_eq!(bounded_budget(&strict), strict);
    assert_eq!(live_budget(&strict), strict);
    let mut io = reader(after(), Ok(vec![stage(&[])]), statement(&[])).with_query_budget(22, 7);
    assert_eq!(
        CollectionStop::from_error(&collect(&mut io, Some(&original_focus())).await.err().unwrap()),
        CollectionStop::QueryLimit
    );
}

#[tokio::test]
async fn retained_frozen_pages_reuse_the_completed_source_and_never_inspect_a_plan() {
    let budget = bounded_budget(&CollectionBudget::default());
    let original = original_focus();
    let mut source = Reader {
        io: reader(after(), Ok(vec![stage(&[])]), statement(&[])),
        connector: connector(),
        focus: original.clone(),
        budget: budget.clone(),
        verified: None,
        generation: None,
    };
    let FrozenCapture::CurrentRequest(work) = source.observe().await.unwrap() else {
        panic!("current request capture")
    };
    assert!(valid_current_request_read(&work, Some(original.as_origin())));
    let count = source.query_count();
    let mut buffer = FrozenStream::new(work.observations);
    assert!(matches!(
        buffer.page(None, &budget).unwrap(),
        CollectionReadFields::Page { records, next_cursor: None } if records.len() == 1
    ));
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), count);
    assert!(source.io.live_plans().is_empty());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn missing_current_member_keeps_raw_points_partial_without_borrowing_a_native_owner() {
    let mut replies = bound(BEFORE, "8.4.0", None, false, 100, true);
    replies.push(Ok(vec![statement(&[])]));
    replies.push(Ok(vec![stage(&[])]));
    replies.push(Ok(vec![statement(&[])]));
    replies.extend(bound(AFTER, "8.4.0", None, false, 100, true));
    let mut io = Read::with(replies);
    let captured = collect(&mut io, Some(&original_focus_in(SourcePartition::Target))).await.unwrap();
    assert_eq!(captured.snapshot.observations.len(), 1);
    assert_eq!(captured.snapshot.outcome.binding, FocusedRequestBinding::UnverifiedOriginalScope);
    assert_eq!(captured.snapshot.coverage.state, SourceState::Partial);
    assert!(!captured.snapshot.context.has_qualified_local_owner());
}

#[tokio::test]
async fn disabled_stage_consumers_skip_that_read_and_changed_stage_configuration_keeps_statement_positives() {
    let mut replies = bound(BEFORE, "8.4.0", Some(UUID), false, 100, false);
    replies.push(Ok(vec![statement(&[])]));
    replies.push(Ok(vec![statement(&[])]));
    replies.extend(bound(AFTER, "8.4.0", Some(UUID), false, 100, false));
    let mut io = Read::with(replies);
    let captured = collect(&mut io, Some(&original_focus())).await.unwrap();
    assert_eq!(
        captured.snapshot.observations[0].work.stage,
        MysqlStageObservation::Unavailable { reason: MysqlStageUnavailable::InstrumentationDisabled }
    );
    assert!(!io.queries.iter().any(|(sql, _, _)| sql.contains("FROM performance_schema.events_stages_current")));
    let mut io = reader(bound(AFTER, "8.4.0", Some(UUID), false, 100, false), Ok(vec![stage(&[])]), statement(&[]));
    let captured = collect(&mut io, Some(&original_focus())).await.unwrap();
    assert_eq!(captured.snapshot.observations[0].work.created_tmp_tables, Some(Counter::new(1)));
    assert_eq!(captured.snapshot.coverage.state, SourceState::Partial);
    assert!(matches!(captured.snapshot.observations[0].work.stage, MysqlStageObservation::Unavailable { .. }));
}

#[tokio::test]
async fn an_absent_stage_consumer_is_unknown_at_either_bound_instead_of_explicitly_disabled() {
    let unknown = |at| {
        let mut rows = bound(at, "8.4.0", Some(UUID), false, 100, true);
        rows.last_mut().unwrap().as_mut().unwrap().pop();
        rows
    };
    let mut rows = unknown(BEFORE);
    rows.push(Ok(vec![statement(&[])]));
    rows.push(Ok(vec![statement(&[])]));
    rows.extend(unknown(AFTER));
    let mut io = Read::with(rows);
    let captured = collect(&mut io, Some(&original_focus())).await.unwrap();
    assert_eq!(
        captured.snapshot.observations[0].work.stage,
        MysqlStageObservation::Unavailable { reason: MysqlStageUnavailable::NotCollected }
    );
    assert!(!io.queries.iter().any(|(sql, _, _)| sql.contains("FROM performance_schema.events_stages_current")));
    let mut io = reader(unknown(AFTER), Ok(vec![stage(&[])]), statement(&[]));
    let captured = collect(&mut io, Some(&original_focus())).await.unwrap();
    assert_eq!(
        captured.snapshot.observations[0].work.stage,
        MysqlStageObservation::Unavailable { reason: MysqlStageUnavailable::NotCollected }
    );
    assert_eq!(captured.snapshot.observations[0].work.created_tmp_tables, Some(Counter::new(1)));
    assert_eq!(captured.snapshot.coverage.state, SourceState::Partial);
}

#[tokio::test]
async fn mysql_native_live_plan_is_inside_the_same_event_bracket_and_has_twenty_four_owned_phases() {
    let json = r#"{"query_block":{"select_id":1,"table":{"table_name":"orders","access_type":"ALL","rows_examined_per_scan":1,"rows_produced_per_join":1,"filtered":"100"}}}"#;
    for changed in [false, true] {
        let mut replies = bound(BEFORE, "8.4.0", Some(UUID), false, 100, true);
        replies.push(Ok(vec![statement(&[])]));
        replies.push(Ok(vec![stage(&[])]));
        replies.push(Ok(vec![Rec::from_values(vec![("EXPLAIN", json.into())])]));
        let changed_event = [("event_id", 5u64.into())];
        replies.push(Ok(vec![statement(if changed { &changed_event } else { &[] })]));
        replies.extend(after());
        let mut io = Read::with(replies).with_native_phases().with_query_budget(MAX_LIVE_QUERIES, 7);
        let live = query_progress_from(&mut io, &connector(), 7, &live_budget(&CollectionBudget::default()), true)
            .await
            .unwrap();
        assert_eq!(io.query_count(), 24);
        assert_eq!(io.closed, 1);
        assert_eq!(io.live_plans(), ["EXPLAIN FORMAT=JSON FOR CONNECTION 7"]);
        assert_eq!(live.plan.is_some(), !changed);
        assert_eq!(live.running, (!changed).then_some(true));
        if changed {
            assert!(live.current_work.as_ref().unwrap().observations.is_empty());
        } else {
            assert_eq!(live.plan.as_ref().unwrap().kind, culprit_model::plan::PlanKind::Estimated);
        }
    }
}

/// An `ALTER TABLE`, a `SELECT` that waits for its table, a statement on MariaDB that waits for a row, and a statement of
/// another login.
#[tokio::test]
async fn a_live_plan_that_the_server_refuses_costs_only_the_plan() {
    use culprit_model::error::{DatabaseCode, DatabaseFailure as Kind};
    let refused = |code, kind, number| Error::database(code, kind, Some(DatabaseCode::Number(number)));
    let look = async |version: &str, member: &str, plan: Result<Vec<Rec>>| {
        let mut replies = bound(BEFORE, version, Some(member), false, 100, true);
        replies.extend([Ok(vec![statement(&[])]), Ok(vec![stage(&[])])]);
        if version.contains("MariaDB") {
            replies.push(Ok(vec![waits_for_a_row(Value::Null)]));
        }
        replies.extend([plan, Ok(vec![statement(&[])])]);
        replies.extend(bound(AFTER, version, Some(member), false, 100, true));
        let mut io = Read::with(replies).with_native_phases().with_query_budget(MAX_LIVE_QUERIES, 7);
        query_progress_from(&mut io, &connector(), 7, &live_budget(&CollectionBudget::default()), true).await
    };
    let no_plan = culprit_model::t!("provider.mysql.progress.no_plan");
    let of_another = culprit_model::t!("provider.mysql.progress.plan_of_another_login");
    let no_answer = culprit_model::t!("provider.mysql.progress.no_answer");
    for (version, member, code, kind, number, why) in [
        ("8.4.0", UUID, ErrorCode::QueryFailed, Kind::Other, 3012, &no_plan),
        ("11.8.9-MariaDB", UID, ErrorCode::QueryFailed, Kind::Other, 1933, &no_plan),
        ("11.8.9-MariaDB", UID, ErrorCode::Timeout, Kind::Timeout, 1969, &no_answer),
        ("8.4.0", UUID, ErrorCode::PermissionDenied, Kind::Permission, 1045, &of_another),
    ] {
        let live = look(version, member, Err(refused(code, kind, number))).await.unwrap();
        assert_eq!(live.running, Some(true), "{number}");
        assert!(live.plan.is_none() && live.phase.is_some() && live.elapsed_ms.is_some(), "{number}");
        assert!(live.note.as_deref().unwrap().ends_with(why), "{number}: {:?}", live.note);
    }
    // MySQL 5.7 for a SELECT that waits for its table. Other plans have a message as well, and they are plans.
    let says = |message: &str| {
        let json = format!(r#"{{"query_block":{{"select_id":1,"message":"{message}"}}}}"#);
        Ok(vec![Rec::from_values(vec![("EXPLAIN", json.into())])])
    };
    let live = look("5.7.44", UUID, says("Plan isn't ready yet")).await.unwrap();
    assert!(live.plan.is_none() && live.elapsed_ms.is_some());
    assert!(live.note.as_deref().unwrap().ends_with(&no_plan), "{:?}", live.note);
    assert!(look("5.7.44", UUID, says("Impossible WHERE")).await.unwrap().plan.is_some());

    let lost = Error::database(ErrorCode::ConnectionFailed, Kind::Unavailable, None);
    assert_eq!(look("8.4.0", UUID, Err(lost)).await.err().unwrap().code, ErrorCode::ConnectionFailed);
}

fn waits_for_a_row(waits: Value) -> Rec {
    Rec::from_values(vec![("waits", waits)])
}

/// MariaDB would be silent until the wait is over, and each look would take until the time limit.
#[tokio::test]
async fn mariadb_isnt_asked_for_the_plan_of_a_session_that_waits_for_a_lock() {
    let not_allowed = || Err(Error::new(ErrorCode::PermissionDenied, "it needs PROCESS"));
    let updating = || statement(&[]);
    let in_get_lock = || statement(&[("state", "User lock".into())]);
    for (point, waits, is_asked) in [
        (updating(), Some(Ok(vec![waits_for_a_row(1u64.into())])), false),
        (updating(), Some(Ok(vec![waits_for_a_row(0u64.into())])), true),
        (updating(), Some(not_allowed()), true),
        (in_get_lock(), None, false),
    ] {
        let last = point.with_fields(&[]);
        let mut replies = bound(BEFORE, "11.8.9-MariaDB", Some(UID), false, 100, true);
        replies.extend([Ok(vec![point]), Ok(vec![stage(&[])])]);
        replies.extend(waits);
        if is_asked {
            replies.push(Ok(vec![]));
        }
        replies.push(Ok(vec![last]));
        replies.extend(bound(AFTER, "11.8.9-MariaDB", Some(UID), false, 100, true));
        let mut io = Read::with(replies).with_native_phases().with_query_budget(MAX_LIVE_QUERIES, 7);
        let live = query_progress_from(&mut io, &connector(), 7, &live_budget(&CollectionBudget::default()), true)
            .await
            .unwrap();
        assert_eq!((live.running, io.live_plans().len(), io.replies.len()), (Some(true), usize::from(is_asked), 0));
        let why = culprit_model::t!("provider.mysql.progress.waits_for_a_lock");
        assert_eq!(live.note.as_deref() == Some(why.as_str()), !is_asked, "{:?}", live.note);
        assert!(live.plan.is_none() && live.elapsed_ms.is_some());
    }
}

#[tokio::test]
async fn mariadb_native_live_plan_keeps_operator_points_but_never_sums_stage_completion() {
    let json = r#"{"query_block":{"select_id":1,"r_loops":1,"r_total_time_ms":5,"table":{"table_name":"orders","access_type":"ALL","rows":100,"r_loops":1,"r_rows":10,"filtered":100,"r_filtered":100}}}"#;
    for (with_plan, changed) in [(false, false), (true, false), (true, true)] {
        let mut replies = bound(BEFORE, "11.8.9-MariaDB", Some(UID), false, 100, true);
        replies.push(Ok(vec![statement(&[])]));
        replies.push(Ok(vec![stage(&[("work_completed", Value::Null), ("work_estimated", Value::Null)])]));
        replies.push(Ok(vec![waits_for_a_row(0u64.into())]));
        replies.push(Ok(vec![Rec::from_values(vec![("ANALYZE", json.into())])]));
        let changes = if changed { vec![("event_id", 5u64.into())] } else { vec![] };
        replies.push(Ok(vec![statement(&changes)]));
        replies.extend(bound(AFTER, "11.8.9-MariaDB", Some(UID), false, 100, true));
        let mut io = Read::with(replies).with_native_phases().with_query_budget(MAX_LIVE_QUERIES, 7);
        let live = query_progress_from(&mut io, &connector(), 7, &live_budget(&CollectionBudget::default()), with_plan)
            .await
            .unwrap();
        assert_eq!(io.query_count(), 25);
        assert_eq!(io.live_plans(), ["SHOW ANALYZE FORMAT=JSON FOR 7"]);
        assert_eq!(live.running, (!changed).then_some(true));
        assert_eq!(live.plan.is_some(), with_plan && !changed);
        assert_eq!(live.nodes.is_empty(), changed);
        assert!(live.phase_fraction.is_none());
        assert_eq!(live.note.is_none(), !changed, "nothing is missing beside the operators: {:?}", live.note);
        assert_eq!(io.closed, 1);
    }
}

/// MariaDB says only since 10.11.9 which server it is. Without that nobody asks for a plan, and the note must not say that
/// a 10.11 is too old for one.
#[tokio::test]
async fn mariadb_that_does_not_say_which_server_it_is_is_told_from_one_that_is_too_old() {
    let unknown = culprit_model::t!("provider.mysql.progress.unknown_server");
    let too_old = culprit_model::t!("provider.mysql.progress.no_show_analyze");
    for (version, why) in [("10.11.5-MariaDB", unknown), ("10.6.18-MariaDB", too_old)] {
        let mut replies = bound(BEFORE, version, None, false, 100, true);
        replies.extend([Ok(vec![statement(&[])]), Ok(vec![stage(&[])]), Ok(vec![statement(&[])])]);
        replies.extend(bound(AFTER, version, None, false, 100, true));
        let mut io = Read::with(replies).with_native_phases().with_query_budget(MAX_LIVE_QUERIES, 7);
        let live = query_progress_from(&mut io, &connector(), 7, &live_budget(&CollectionBudget::default()), true)
            .await
            .unwrap();
        assert!(io.live_plans().is_empty() && io.replies.is_empty(), "{version}");
        assert_eq!((live.running, live.note.as_deref()), (Some(true), Some(why.as_str())), "{version}");
        assert!(live.plan.is_none() && live.elapsed_ms.is_some(), "{version}");
    }
}

#[tokio::test]
async fn an_oversized_native_live_plan_stops_once_and_closes_without_followup_or_retry() {
    let mut replies = bound(BEFORE, "8.4.0", Some(UUID), false, 100, true);
    replies.push(Ok(vec![statement(&[])]));
    replies.push(Ok(vec![stage(&[])]));
    replies.push(Ok(vec![Rec::from_values(vec![("EXPLAIN", "native plan exceeds caller limit".into())])]));
    let mut io = Read::with(replies).with_native_phases().with_query_budget(MAX_LIVE_QUERIES, 7);
    let budget = CollectionBudget { max_plan_bytes: 1, ..live_budget(&CollectionBudget::default()) };
    let error = query_progress_from(&mut io, &connector(), 7, &budget, true).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::ByteLimit);
    assert_eq!(io.closed, 1);
    assert_eq!(io.live_plans().len(), 1);
    assert_eq!(io.queries.len(), 7);
    assert!(io.replies.is_empty());
}

#[tokio::test]
async fn a_malformed_live_plan_reports_where_without_repeating_the_document() {
    let json = "{\n  \"statement\": \"marker-plan\",}";
    let mut replies = bound(BEFORE, "8.4.0", Some(UUID), false, 100, true);
    replies.push(Ok(vec![statement(&[])]));
    replies.push(Ok(vec![stage(&[])]));
    replies.push(Ok(vec![Rec::from_values(vec![("EXPLAIN", json.into())])]));
    replies.push(Ok(vec![statement(&[])]));
    replies.extend(after());
    let mut io = Read::with(replies).with_native_phases().with_query_budget(MAX_LIVE_QUERIES, 7);
    let live =
        query_progress_from(&mut io, &connector(), 7, &live_budget(&CollectionBudget::default()), true).await.unwrap();
    assert_eq!(io.live_plans(), ["EXPLAIN FORMAT=JSON FOR CONNECTION 7"]);
    assert_eq!(live.running, Some(true));
    assert!(live.plan.is_none());
    assert!(!live.note.as_deref().unwrap().contains("marker-plan"));
    let parser_message = "The server returned a plan Culprit cannot read: invalid syntax at line 2, column 30";
    let expected_note = format!(
        "{} {}",
        culprit_model::t!("provider.mysql.progress.no_operator_progress"),
        culprit_model::t!("provider.mysql.progress.plan_unavailable", error = parser_message),
    );
    assert_eq!(live.note.as_deref(), Some(expected_note.as_str()));
}
