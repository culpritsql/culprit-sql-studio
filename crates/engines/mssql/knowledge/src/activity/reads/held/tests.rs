use super::fixture::{FakeRead, authority, baseline_reader, details, healthy, metadata, reader, replace};
use super::*;
use crate::activity::reads::{held::rows, page_server_reads::Availability};
use crate::row::{NativeRow, Val};
use crate::session::scripted::refusal;
use culprit_model::{
    SourceState,
    coverage::{UnfitRow, UnfitRows},
};
use culprit_protocol::SourcePartition;

mod hidden_start;
mod replicas;
mod request_page_server_reads;

#[tokio::test]
async fn native_readable_replica_baselines_keep_their_actual_member_epoch_and_role_without_primary_inference() {
    let readonly = replace(&metadata(42), &[("updateability", Val::Text("READ_ONLY".into()))]);
    let context = ActivityContext::decode(&readonly, "fixture.invalid", 1433, IdentityDetail::Endpoint).unwrap();
    assert_eq!(context.writable, Some(false));
    let mut reader = reader(
        vec![Ok(vec![authority(&readonly)]), Ok(vec![readonly.clone()]), Ok(vec![authority(&readonly)])],
        IdentityDetail::AzureDatabase,
    );
    let frame = crate::activity::reads::held::census::capture(&mut reader, None).await.unwrap();
    assert_eq!(frame.rows.len(), 1);
    assert_eq!(frame.snapshot.database_writable, Some(false));
    assert!(frame.snapshot.coverage.complete_scope);
    let SourcePartition::InstanceLocal { member: Some(member), epoch: Some(epoch) } = &frame.context.partition else {
        panic!()
    };
    assert_eq!(member.native.id, "91487244-730d-4b83-8e49-d482241c7288");
    assert_eq!(Some(epoch), frame.snapshot.epoch.as_ref());
    assert_eq!(reader.query_count(), 4);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
async fn enriched(reader: &mut ActivityReader<FakeRead>) -> (ActivityDetailStatus, Vec<MssqlActivityPoint>) {
    let mut frame = reader
        .observe_baseline()
        .await
        .and_then(crate::activity::reads::held::ActivityBaseline::into_complete)
        .unwrap();
    let keys = frame.keys();
    let status = reader.enrich(&mut frame, &keys, 16 * 1024).await.unwrap();
    (status, crate::activity::reads::held::census::redacted_points(frame.records))
}

#[tokio::test]
async fn a_session_whose_cpu_time_overflowed_stays_in_the_list_without_it() {
    let overflowed = replace(&metadata(42), &[("request_cpu_ms", Val::Int(-2_147_483_000))]);
    let mut exporting = baseline_reader(vec![overflowed, healthy(99)]);
    let frame = crate::activity::reads::held::census::capture(&mut exporting, None).await.unwrap();
    assert_eq!(frame.rows.len(), 2);
    let row = frame.rows.iter().find(|row| row.key.session.id == "42").unwrap();
    let counters = row.request_counters.as_ref().unwrap();
    assert!(counters.cpu_ms.is_none() && counters.logical_reads.is_some());
    let coverage = &frame.snapshot.coverage;
    assert!(coverage.complete_scope, "every session is listed, so what isn't there is really absent");
    let [gap] = coverage.unread_counts.as_slice() else { panic!("{:?}", coverage.unread_counts) };
    assert_eq!((gap.column.as_str(), gap.rows, gap.rows_left_out), ("request_cpu_ms", 1, false));
}
#[tokio::test]
async fn an_impossible_number_of_open_transactions_does_not_end_the_poll() {
    let odd = replace(&metadata(42), &[("open_transaction_count", Val::Int(-1))]);
    let mut exporting = baseline_reader(vec![odd, healthy(99)]);
    let frame = crate::activity::reads::held::census::capture(&mut exporting, None).await.unwrap();
    assert_eq!(frame.rows.len(), 2);
    let row = frame.rows.iter().find(|row| row.key.session.id == "42").unwrap();
    assert_eq!(row.open_transactions, None);
    assert_eq!(frame.snapshot.coverage.unread_counts, [crate::row::lacks("open_transaction_count", 1)]);
}
#[tokio::test]
async fn quiet_and_short_request_baselines_never_fetch_sql_or_drop_normal_rows() {
    for (row, expected) in [(replace(&metadata(42), &[("session_id", Val::Null)]), 0), (healthy(42), 1)] {
        let mut reader = baseline_reader(vec![row]);
        let frame = crate::activity::reads::held::census::capture(&mut reader, None).await.unwrap();
        assert_eq!(frame.rows.len(), expected);
        assert_eq!(frame.snapshot.coverage.records, expected as u32);
        assert_eq!(reader.query_count(), 4);
        assert!(reader.session().calls.iter().all(|call| !call.sql.contains("sys.dm_exec_sql_text")));
    }
}
#[tokio::test]
async fn native_identity_and_age_keep_local_ticks_without_treating_server_time_as_utc() {
    let mut reader = reader(vec![Ok(vec![metadata(42)])], IdentityDetail::Endpoint);
    let frame = reader
        .observe_baseline()
        .await
        .and_then(crate::activity::reads::held::ActivityBaseline::into_complete)
        .unwrap();
    let row = &frame.records[0].facts;
    assert_eq!(frame.context.at, "2020-01-01T06:00:00.000000000Z");
    assert_eq!(row.key.session.generation, "2020-01-01T07:00:00.1533333");
    assert_eq!(row.key.request.as_ref().unwrap().generation, "2020-01-01T07:58:00.3066667");
    assert_eq!(row.transaction_age_ms, Some(culprit_model::Counter::new(90_000)));
    assert_eq!(row.session_counters.logical_reads, Some(culprit_model::Counter::new(9_007_199_254_740_993)));
    for start in ["2020-01-01T08:00:01", "2020-01-01T08:00:00.0000001"] {
        let input = replace(&metadata(42), &[("transaction_start", Val::Text(start.into()))]);
        assert!(rows::record(&input).unwrap().unwrap().facts.transaction_age_ms.is_none());
    }
}
/// The request can run its next statement by now. The handle and the place in the text still name the one that the poll
/// saw.
#[tokio::test]
async fn a_text_belongs_to_the_statement_that_the_poll_saw() {
    for (reply, expected) in [(details(0, "SELECT 1"), true), (fixture::gone(0), false)] {
        let mut reader = reader(vec![Ok(vec![metadata(42)]), Ok(vec![reply])], IdentityDetail::AzureDatabase);
        let (_, observations) = enriched(&mut reader).await;
        assert_eq!(observations[0].statement.is_available(), expected);
        if !expected {
            let missing = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
            assert_eq!(observations[0].statement, missing);
        }
        let SqlParameter::Text(asked) = &reader.session().calls[2].parameters[0] else { panic!() };
        let (numbers, handle) = asked.split_at(crate::statement_texts::BEFORE_THE_HANDLE);
        assert_eq!(numbers.split_whitespace().take(2).collect::<Vec<_>>(), ["0", "-1"], "{asked}");
        assert_eq!(handle, "AB".repeat(64));
    }
}
/// The first thing that a person asks about a statement is where it stands. A batch has no name, so nothing is said there.
#[tokio::test]
async fn a_statement_keeps_its_text_and_the_name_of_the_procedure_around_it() {
    use culprit_protocol::activity::CodeContent;
    let procedure = format!("03000700E1A3B20E{}", "0".repeat(24));
    let of = |handle: &str| fixture::running(&metadata(42), handle);
    let named = |name: Option<&str>| {
        replace(&details(0, "SELECT 1"), &[("module_name", name.map_or(Val::Null, |name| Val::Text(name.into())))])
    };
    for (row, answer, expected) in [
        (of(&procedure), named(Some("dbo.close_day")), Some(Some("dbo.close_day"))),
        (of(&procedure), named(None), Some(None)),
        (of("02AB"), named(None), None),
    ] {
        let mut reader = reader(vec![Ok(vec![row]), Ok(vec![answer])], IdentityDetail::AzureDatabase);
        let (_, observations) = enriched(&mut reader).await;
        let [row] = observations.as_slice() else { panic!("{observations:?}") };
        assert!(row.is_valid() && row.statement.is_available() && row.statement_identity.is_some(), "{row:?}");
        let name = row.code.as_ref().map(|code| match &code.content {
            CodeContent::Module { name, .. } => name.as_deref(),
            other => panic!("{other:?}"),
        });
        assert_eq!(name, expected);
    }
}

#[tokio::test]
async fn multiple_requests_on_one_session_keep_their_own_text_even_when_results_are_reordered() {
    let second = replace(
        &metadata(42),
        &[("request_id", Val::Int(1)), ("request_generation", Val::Text("2020-01-01T07:59:00".into()))],
    );
    let second = fixture::running(&second, "CD12");
    let mut reader = reader(
        vec![
            Ok(vec![metadata(42), second]),
            Ok(vec![details(1, "SELECT * FROM dbo.second_request"), details(0, "SELECT * FROM dbo.first_request")]),
        ],
        IdentityDetail::AzureDatabase,
    );
    let (_, observations) = enriched(&mut reader).await;
    assert_eq!(observations.len(), 2);
    let text = format!("{observations:?}");
    assert!(text.contains("first_request") && text.contains("second_request"));
    assert_eq!(observations[0].key.request.as_ref().unwrap().id, "0");
    assert!(format!("{:?}", observations[0].statement).contains("first_request"));
}
#[tokio::test]
async fn baseline_retains_unknown_owners_without_promoting_incidents() {
    let unknown = replace(
        &healthy(43),
        &[
            ("wait_type", Val::Text("ASYNC_DISKPOOL_LOCK".into())),
            ("wait_ms", Val::Int(40000)),
            ("blocking_session_id", Val::Int(-5)),
        ],
    );
    let mut reader = baseline_reader(vec![unknown]);
    let frame = crate::activity::reads::held::census::capture(&mut reader, None).await.unwrap();
    assert_eq!(frame.rows.len(), 1);
    assert!(frame.rows[0].wait.as_ref().unwrap().owners.iter().all(|owner| !owner.is_blocker()));
    for id in [-2, -3, -4, -5, -6] {
        let row = replace(&metadata(42), &[("blocking_session_id", Val::Int(id))]);
        let owner = rows::record(&row).unwrap().unwrap().facts.wait.unwrap().owners.remove(0);
        assert_eq!(owner.is_blocker(), id == -2 || id == -3);
    }
}
#[tokio::test]
async fn refused_and_oversized_sql_does_not_replace_valid_metadata() {
    let oversized = replace(&details(0, "SELECT 1"), &[("bytes", Val::Int(999999)), ("payload", Val::Null)]);
    for (reply, expected_details, expected_reason) in [
        (Ok(vec![oversized]), ActivityDetailStatus::Collected, PayloadUnavailable::Oversized),
        (
            Err(refusal(ErrorCode::PermissionDenied, 300)),
            ActivityDetailStatus::Unavailable { code: ErrorCode::PermissionDenied },
            PayloadUnavailable::Restricted,
        ),
    ] {
        let mut reader = reader(vec![Ok(vec![metadata(42)]), reply], IdentityDetail::AzureDatabase);
        let (actual_details, observations) = enriched(&mut reader).await;
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].request_counters.as_ref().unwrap().cpu_ms, Some(culprit_model::Counter::new(10)));
        assert_eq!(observations[0].statement, DefinitionPayload::Unavailable { reason: expected_reason });
        assert_eq!(actual_details, expected_details);
    }
}
#[tokio::test]
async fn source_representation_changes_start_a_new_activity_epoch() {
    let mut original = reader(vec![Ok(vec![metadata(42)])], IdentityDetail::AzureDatabase);
    let original = original
        .observe_baseline()
        .await
        .and_then(crate::activity::reads::held::ActivityBaseline::into_complete)
        .unwrap();
    let changed = replace(&metadata(42), &[("compatibility_level", Val::Int(120))]);
    let mut changed = reader(vec![Ok(vec![changed])], IdentityDetail::AzureDatabase);
    let changed = changed
        .observe_baseline()
        .await
        .and_then(crate::activity::reads::held::ActivityBaseline::into_complete)
        .unwrap();
    assert_ne!(original.context.epoch, changed.context.epoch);
}

#[test]
fn native_sql_handles_preserve_variable_length_binary_values() {
    for length in [1, 44, 64] {
        let handle = "AB".repeat(length);
        let row = replace(&metadata(42), &[("sql_handle", Val::Text(handle.clone()))]);
        assert_eq!(rows::record(&row).unwrap().unwrap().current_locator().unwrap().handle(), handle);
    }
    for handle in [String::new(), "A".into(), "AZ".into(), "AB".repeat(65)] {
        let row = replace(&metadata(42), &[("sql_handle", Val::Text(handle))]);
        assert!(rows::record(&row).is_err());
    }
}

#[tokio::test]
async fn an_unidentified_page_stays_unknown_and_invalid_native_identifiers_cannot_complete_capture() {
    let row = replace(&metadata(42), &[("wait_type", Val::Text("PAGELATCH_EX".into())), ("wait_resource", Val::Null)]);
    let mut unknown = reader(vec![Ok(vec![row])], IdentityDetail::AzureDatabase);
    let frame = unknown
        .observe_baseline()
        .await
        .and_then(crate::activity::reads::held::ActivityBaseline::into_complete)
        .unwrap();
    assert!(frame.records[0].facts.wait.as_ref().unwrap().identified_resources.is_empty());
    for invalid in ["control\nidentifier".to_owned(), "x".repeat(513)] {
        let row = replace(
            &metadata(42),
            &[("wait_type", Val::Text("PAGELATCH_EX".into())), ("wait_resource", Val::Text(invalid))],
        );
        let mut reader = reader(vec![Ok(vec![row])], IdentityDetail::AzureDatabase);
        assert!(
            reader
                .observe_baseline()
                .await
                .and_then(crate::activity::reads::held::ActivityBaseline::into_complete)
                .is_err()
        );
        assert_eq!(reader.query_count(), 2);
    }
}

#[tokio::test]
async fn baseline_retains_prefix_and_permission_limited_positives_without_absence_authority() {
    let mut prefix = baseline_reader(vec![healthy(42), healthy(43)]);
    prefix.fixture_options_mut().budget.max_snapshot_rows = 1;
    let frame = crate::activity::reads::held::census::capture(&mut prefix, None).await.unwrap();
    assert_eq!(frame.rows.len(), 1);
    assert_eq!(frame.rows[0].key.session.id, "42");
    assert_eq!(frame.snapshot.native_rows, 2);
    assert_eq!(frame.snapshot.coverage.records, 1);
    assert_eq!(frame.snapshot.coverage.state, SourceState::Partial);
    assert_eq!(frame.snapshot.coverage.stopped, Some(CollectionStop::RowLimit));
    assert!(!frame.snapshot.coverage.complete_scope);
    // A session that was chosen can have begun another request by now, and that one doesn't cut anybody off.
    assert_eq!(prefix.session().calls[2].limit, 2);
    assert_eq!(prefix.query_count(), 4);
    let mut restricted = baseline_reader(vec![replace(&healthy(42), &[("database_wide", Val::Int(0))])]);
    let frame = crate::activity::reads::held::census::capture(&mut restricted, None).await.unwrap();
    assert_eq!(frame.rows.len(), 1);
    assert_eq!(frame.snapshot.coverage.state, SourceState::Partial);
    assert_eq!(
        frame.snapshot.coverage.failure(),
        Some(culprit_model::SourceFailure::missing(crate::rights::STATE.named))
    );
    assert!(!frame.snapshot.coverage.complete_scope);
}

/// While the server makes its list, a session can end and a new one can get its number.
#[tokio::test]
async fn a_session_that_ended_during_the_poll_costs_only_itself() {
    let later = replace(&healthy(42), &[("session_generation", Val::Text("2020-01-01T07:00:00.2533333".into()))]);
    let ended = replace(&healthy(42), &[("request_generation", Val::Text("2020-01-01T07:00:00.2000000".into()))]);
    for rows in [vec![ended.clone(), later.clone(), healthy(99)], vec![later, ended, healthy(99)]] {
        let mut reader = baseline_reader(rows);
        let frame = crate::activity::reads::held::census::capture(&mut reader, None).await.unwrap();
        let sessions = frame.rows.iter().map(|row| (row.key.session.id.as_str(), row.key.session.generation.as_str()));
        let sessions = sessions.collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!((sessions.len(), sessions["42"]), (2, "2020-01-01T07:00:00.2533333"));
        let coverage = &frame.snapshot.coverage;
        assert_eq!(coverage.unfit_rows, [UnfitRows { why: UnfitRow::EndedSession, rows: 1 }]);
        assert!(!coverage.complete_scope && coverage.is_valid(), "the others count, and nobody is said to be gone");
    }
}

#[tokio::test]
async fn a_session_that_is_listed_twice_costs_only_its_second_row() {
    let mut reader = baseline_reader(vec![healthy(42), healthy(42), healthy(99)]);
    let frame = crate::activity::reads::held::census::capture(&mut reader, None).await.unwrap();
    assert_eq!(frame.rows.len(), 2);
    assert_eq!(frame.snapshot.coverage.unfit_rows, [UnfitRows { why: UnfitRow::ListedTwice, rows: 1 }]);
}

#[tokio::test]
async fn a_statement_that_ends_before_it_starts_is_missing_and_its_request_stays() {
    let odd = [("statement_start", Val::Int(90)), ("statement_end", Val::Int(20))];
    let mut reader = baseline_reader(vec![replace(&metadata(42), &odd), healthy(99)]);
    let frame = crate::activity::reads::held::census::capture(&mut reader, None).await.unwrap();
    assert_eq!(frame.rows.len(), 2);
    let coverage = &frame.snapshot.coverage;
    assert_eq!(coverage.unread_counts, [crate::row::lacks("statement_end", 1)]);
    assert!(coverage.complete_scope, "every session is listed");
}

/// SQL Server declares that no session lacks its login time. Without the session, a damaged answer would look complete.
#[tokio::test]
async fn an_answer_with_a_session_that_has_no_login_time_is_refused() {
    let missing = replace(&healthy(42), &[("session_generation", Val::Null)]);
    let mut reader = baseline_reader(vec![missing, healthy(43)]);
    let error = crate::activity::reads::held::census::capture(&mut reader, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
    assert_eq!(reader.query_count(), 2, "nobody asks for the details of a damaged list");
}

#[tokio::test]
async fn a_forty_second_native_lock_wait_is_retained_without_a_visible_owner_or_optional_reads() {
    let row = replace(
        &metadata(42),
        &[("elapsed_ms", Val::Int(40_000)), ("blocking_session_id", Val::Int(0)), ("blocker_generation", Val::Null)],
    );
    let mut reader = baseline_reader(vec![row]);
    let frame = crate::activity::reads::held::census::capture(&mut reader, None).await.unwrap();
    let row = &frame.rows[0];
    assert_eq!(row.waiting_on_lock, Some(true));
    assert_eq!(row.elapsed_ms, Some(culprit_model::Counter::new(40_000)));
    assert_eq!(row.wait.as_ref().unwrap().elapsed_ms, Some(culprit_model::Counter::new(40_000)));
    assert!(row.wait.as_ref().unwrap().owners.is_empty());
    assert!(matches!(row.statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }));
    assert_eq!(reader.query_count(), 4);
    assert!(reader.session().calls.iter().all(|call| !call.sql.contains("sys.dm_exec_sql_text")
        && !call.sql.contains("sys.dm_db_page_info")
        && !call.sql.contains("sys.dm_tran_locks")));
}

#[test]
fn native_latches_and_untracked_owners_do_not_become_sql_lock_verdicts() {
    for wait_type in [Val::Null, Val::Text("PAGELATCH_EX".into()), Val::Text("EXTENSION_FUTURE".into())] {
        let row = replace(
            &metadata(42),
            &[("wait_type", wait_type), ("blocking_session_id", Val::Int(-5)), ("blocker_generation", Val::Null)],
        );
        let row = rows::record(&row).unwrap().unwrap();
        assert!(row.facts.waiting_on_lock.is_none());
        assert!(matches!(row.facts.wait.as_ref().unwrap().owners[0], ActivityWaitOwner::Unknown { .. }));
    }
}

#[tokio::test]
async fn baseline_final_identity_clock_and_terminal_read_failures_cannot_commit_a_fresh_frame() {
    for after in [
        replace(&authority(&metadata(0)), &[("physical_incarnation", Val::Text("new-source".into()))]),
        replace(&authority(&metadata(0)), &[("observed_at", Val::Text("2020-01-01T05:59:59Z".into()))]),
    ] {
        let mut reader = baseline_reader(vec![healthy(42)]);
        reader.fixture_session_mut().replies.pop_back();
        reader.fixture_session_mut().replies.push_back(Ok(vec![after]));
        let error = crate::activity::reads::held::census::capture(&mut reader, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert_eq!(reader.query_count(), 4);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
    for stop in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed] {
        let mut reader = baseline_reader(vec![healthy(42)]);
        reader.fixture_session_mut().replies.pop_back();
        reader.fixture_session_mut().replies.push_back(Err(ReadError::Stopped(stop)));
        let error = crate::activity::reads::held::census::capture(&mut reader, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert_eq!(reader.query_count(), 4);
        assert!(reader.session().replies.is_empty());
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn denied_optional_authority_retains_native_actors_but_cannot_authorize_focus_or_absence() {
    for before in [true, false] {
        let mut reader = baseline_reader(vec![healthy(42)]);
        let denied = Err(refusal(ErrorCode::PermissionDenied, 300));
        if before {
            reader.fixture_session_mut().replies.pop_front();
            reader.fixture_session_mut().replies.push_front(denied);
        } else {
            reader.fixture_session_mut().replies.pop_back();
            reader.fixture_session_mut().replies.push_back(denied);
        }
        let frame = crate::activity::reads::held::census::capture(&mut reader, None).await.unwrap();
        assert_eq!(frame.rows.len(), 1);
        assert!(frame.snapshot.epoch.is_none());
        assert_eq!(frame.snapshot.coverage.state, SourceState::Partial);
        let owner = culprit_model::SourceFailure::missing(crate::rights::AZURE_SERVER_STATE.named);
        assert_eq!(frame.snapshot.coverage.failure(), Some(owner));
        assert!(!frame.snapshot.coverage.complete_scope);
        assert_eq!(reader.query_count(), 4);
    }
    let mut reader = reader(vec![Err(ReadError::Stopped(CollectionStop::Cancelled))], IdentityDetail::AzureDatabase);
    let error = crate::activity::reads::held::census::capture(&mut reader, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
    assert_eq!(reader.query_count(), 1, "no actor read follows a terminal authority failure");
}

#[tokio::test]
async fn selected_database_reader_keeps_the_existing_native_template_and_fixed_scope_parameter() {
    let mut owner = reader(vec![Ok(vec![metadata(42)])], IdentityDetail::Endpoint);
    let baseline = owner.observe_baseline().await.unwrap();
    baseline.into_complete().unwrap();
    let [everybody, chosen] = owner.session().calls.as_slice() else { panic!("two statements") };
    assert_eq!(everybody.sql, roster::query(None));
    assert_eq!(chosen.sql, sql::chosen_sessions(IdentityDetail::Endpoint, Availability::Unknown));
    let of_this_database = SqlParameter::Integer(CURRENT_DATABASE_SCOPE);
    assert_eq!((&everybody.parameters[0], &chosen.parameters[1]), (&of_this_database, &of_this_database));
    assert_eq!(CURRENT_DATABASE_SCOPE, 1);
    assert_eq!(owner.close().await, SourceShutdown::Quiescent);
}

#[test]
fn current_activity_frames_keep_current_dmv_filters_and_select_catalog_context_by_original_name() {
    for identity in [IdentityDetail::Endpoint, IdentityDetail::AzureDatabase] {
        let native = sql::chosen_sessions(identity, Availability::Unknown);
        assert_eq!(native.matches(crate::database_identity::catalog::BINDING).count(), 1);
        assert!(native.contains("FROM sys.databases WHERE name=@culprit_catalog_current_name) AS compatibility_level"));
        assert!(native.contains("FROM (SELECT @culprit_catalog_current_name AS database_name) d"));
        assert!(native.contains("r.database_id=DB_ID()"));
        assert!(!native.contains("FROM sys.databases WHERE database_id=DB_ID()"));
        assert_eq!(native.contains("g.database_id=DB_ID()"), identity == IdentityDetail::AzureDatabase);
    }
}

/// With -1 SQL Server names no statement, but still the text around it. Without a handle it names nothing.
#[test]
fn a_request_without_a_statement_keeps_the_handle_of_its_text_and_never_as_a_statement() {
    use culprit_protocol::activity::{CodeContent, RequestWork};
    let facts = |row: &NativeRow| rows::record(row).unwrap().unwrap().facts;
    let statement = facts(&metadata(42));
    assert!(statement.code.is_none() && matches!(statement.work(), RequestWork::Statement(_)));
    let row = facts(&fixture::without_statement(&metadata(42)));
    let code = row.code.as_ref().unwrap();
    let handle = "AB".repeat(64);
    assert_eq!((code.identity.for_the_server(), &code.content), (Some(handle.as_str()), &CodeContent::Unknown));
    assert!(row.statement_identity.is_none() && row.is_valid());
    assert!(code.identity.contains(statement.statement_identity.as_ref().unwrap()));
    let begins = replace(&fixture::without_statement(&metadata(42)), &[("sql_handle", Val::Text("0100AB".into()))]);
    for nothing in [begins, fixture::awaiting_command(&metadata(42))] {
        assert_eq!(facts(&nothing).work(), RequestWork::Unnamed);
    }
    for start in [Val::Int(-2), Val::Text("-1".into())] {
        assert!(
            rows::record(&replace(&fixture::without_statement(&metadata(42)), &[("statement_start", start)])).is_err()
        );
    }
}

/// The text of a batch is the text of all its statements, so it isn't stored as one. A procedure has a name.
#[tokio::test]
async fn a_request_without_a_statement_gets_its_whole_batch_or_the_name_of_its_module() {
    use culprit_protocol::activity::CodeContent;
    let sql = "SELECT * FROM app.orders WHERE card='4111-1111' AND payer=Canary; DELETE FROM app.orders";
    let read = async |handle: &str, changes: &[(&str, Val)]| {
        let row = replace(&fixture::without_statement(&metadata(42)), &[("sql_handle", Val::Text(handle.into()))]);
        let details = replace(&details(0, sql), changes);
        let mut reader = reader(vec![Ok(vec![row]), Ok(vec![details])], IdentityDetail::AzureDatabase);
        let point = enriched(&mut reader).await.1.remove(0);
        assert!(!point.statement.is_available() && point.statement_maintenance.is_none() && point.is_valid());
        point.code.unwrap().content
    };
    let (batch, prepared, procedure) = ("0200AB", "0400AB", "0300070010270000AB");
    let oversized = [("bytes", Val::Int(1_000_000)), ("payload", Val::Null)];
    let gone = [("bytes", Val::Null), ("payload", Val::Null)];
    // A handle of another kind belongs to a batch as soon as its text was read.
    for handle in [batch, prepared] {
        let CodeContent::Batch { text: DefinitionPayload::Available { text, .. } } = read(handle, &[]).await else {
            panic!()
        };
        assert!(text.contains("DELETE FROM app.orders") && !text.contains("4111"), "{text}");
        assert!(text.contains("payer=…"), "the server can still refuse it for a name that it doesn't know: {text}");
    }
    for (changes, reason) in [(&oversized, PayloadUnavailable::Oversized), (&gone, PayloadUnavailable::Missing)] {
        let text = DefinitionPayload::Unavailable { reason };
        assert_eq!(read(batch, changes).await, CodeContent::Batch { text });
        assert_eq!(read(prepared, changes).await, CodeContent::Unknown);
    }
    let name = Val::Text("app.close_day".into());
    let named = |name| {
        [("missing", Val::Text("not-collected".into())), gone[0].clone(), gone[1].clone(), ("module_name", name)]
    };
    for (changes, expected) in [(&named(name), Some("app.close_day")), (&named(Val::Null), None)] {
        let CodeContent::Module { object, name, lookup } = read(procedure, changes).await else { panic!() };
        assert_eq!((object.id.as_str(), name.as_deref()), ("10000", expected));
        assert_eq!(lookup.is_some(), expected.is_none());
    }
}

/// The text of a procedure without a statement would be the whole procedure.
#[test]
fn a_poll_asks_for_the_name_of_a_module_and_for_the_text_of_everything_else() {
    let of = |handle| fixture::running(&fixture::without_statement(&metadata(42)), handle);
    let record = |row: &NativeRow| rows::record(row).unwrap().unwrap();
    let code = |row: &NativeRow| record(row).facts.code.unwrap().identity;
    let (module, batch, statement) = (of("0300070010270000AB"), of("0200070010270000AB"), metadata(42));
    assert_eq!(record(&module).wanted_text(100), WantedText::name(&code(&module)));
    assert_eq!(record(&batch).wanted_text(100), WantedText::batch(&code(&batch), 100));
    let identity = record(&statement).facts.statement_identity.unwrap();
    assert_eq!(record(&statement).wanted_text(100), WantedText::statement(&identity, 100));
    assert_eq!(record(&fixture::awaiting_command(&metadata(42))).wanted_text(100), None);
}
