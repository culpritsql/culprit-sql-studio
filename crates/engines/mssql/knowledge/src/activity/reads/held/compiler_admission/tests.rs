use super::fixture::replies;
use crate::activity::reads::held::blocking::RecordedWork;
use crate::activity::reads::held::fixture::{details, waiter_row, without_statement};
use crate::activity::reads::held::memory::fixture::{context, reader_with_identity};
use crate::activity::reads::held::{IdentityDetail, rows};
use crate::request_work::compiler::CompilerLookup;
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadError;
use crate::session::scripted::{Pinned, refusal};
use culprit_model::ErrorCode;
use culprit_model::identity::FocusedRequestMembership;
use culprit_model::plan::DefinitionPayload;
use culprit_protocol::activity::{AnswerPart, ChainMember};
use culprit_protocol::request_work::RequestOrigin;
use culprit_protocol::{CollectionStop, SourceShutdown};

fn native_lookup(database_writable: Option<bool>) -> (crate::activity::MssqlActivityPoint, CompilerLookup) {
    native_lookup_of(&waiter_row(), database_writable)
}

fn native_lookup_of(
    waiter: &NativeRow,
    database_writable: Option<bool>,
) -> (crate::activity::MssqlActivityPoint, CompilerLookup) {
    let authority = crate::local_source::fixture::test_azure_authority(&context()).unwrap();
    let read = authority.completed(&authority).unwrap();
    let original = crate::activity::reads::held::rows::record(waiter).unwrap().unwrap().facts;
    let epoch = read.partition.native_epoch().unwrap().to_owned();
    let lookup = CompilerLookup {
        origin: RequestOrigin {
            target: &read.target,
            partition: &read.partition,
            database_writable,
            observed_at: &read.observed_from,
            actor: &original.key,
            statement_identity: original.statement_identity.as_ref(),
            code: original.code.as_ref().map(|code| &code.identity),
        }
        .into_owned(),
        epoch: Some(epoch),
        query_hash: original.query_hash.clone(),
        shared: None,
        ran: None,
    };
    (original, lookup)
}

#[tokio::test]
async fn compiler_waiter_uses_one_owned_reader_and_enriches_only_the_original_before_independent_gateways() {
    let (original, lookup) = native_lookup(Some(true));
    let mut reader = reader_with_identity(replies(Some(waiter_row()), true), IdentityDetail::AzureDatabase);
    let (_, captured) = reader.capture_focused_compiler_admission(&lookup).await.unwrap();
    assert_eq!(captured.membership, FocusedRequestMembership::Observed);
    assert_eq!(captured.gateways.len(), 1);
    let waiter = captured.waiter.as_ref().unwrap();
    assert!(waiter.request.statement.is_available());
    assert!(!original.statement.is_available());
    assert_eq!(waiter.request.key, original.key);
    assert_eq!(reader.query_count(), 5);
    assert!(reader.session().calls[2].sql.contains("dm_exec_sql_text"));
    assert!(reader.session().calls[3].sql.contains("dm_exec_query_optimizer_memory_gateways"));
    assert!(captured.context.has_qualified_local_owner());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn replaced_generation_statement_or_changed_wait_never_reads_sql_or_gateways_and_never_reports_recovery() {
    for changes in [
        vec![("request_generation", Val::Text("2020-01-01T07:58:01".into()))],
        vec![("statement_start", Val::Int(2))],
        vec![("wait_type", Val::Text("RESOURCE_SEMAPHORE".into()))],
    ] {
        let mut reader =
            reader_with_identity(replies(Some(replace(&waiter_row(), &changes)), false), IdentityDetail::AzureDatabase);
        let (_, captured) = reader.capture_focused_compiler_admission(&native_lookup(Some(true)).1).await.unwrap();
        assert_ne!(captured.membership, FocusedRequestMembership::Observed);
        assert!(captured.waiter.is_none() && captured.gateways.is_empty());
        assert_eq!(reader.query_count(), 3);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn changed_owner_and_unknown_role_refuse_before_native_request_or_gateway_work() {
    for unknown_role in [false, true] {
        let lookup = native_lookup(if unknown_role { None } else { Some(true) }).1;
        let context = if unknown_role {
            context()
        } else {
            replace(&context(), &[("physical_incarnation", Val::Text("changed-owner".into()))])
        };
        let mut reader = reader_with_identity(vec![Ok(vec![context])], IdentityDetail::AzureDatabase);
        assert!(reader.capture_focused_compiler_admission(&lookup).await.is_err());
        assert_eq!(reader.query_count(), u32::from(!unknown_role));
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn gateway_failure_keeps_the_affected_waiter_partial_and_final_authority_failure_publishes_nothing() {
    let mut failed = replies(Some(waiter_row()), true);
    failed[3] = Err(refusal(ErrorCode::PermissionDenied, 300));
    let mut reader = reader_with_identity(failed, IdentityDetail::AzureDatabase);
    let (_, captured) = reader.capture_focused_compiler_admission(&native_lookup(Some(true)).1).await.unwrap();
    assert!(captured.gateway_failure.is_some());
    assert!(captured.waiter.is_some() && captured.gateways.is_empty());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let mut changed = replies(Some(waiter_row()), true);
    *changed.last_mut().unwrap() =
        Ok(vec![replace(&context(), &[("physical_incarnation", Val::Text("changed-final-owner".into()))])]);
    let mut reader = reader_with_identity(changed, IdentityDetail::AzureDatabase);
    assert!(reader.capture_focused_compiler_admission(&native_lookup(Some(true)).1).await.is_err());
    assert_eq!(reader.query_count(), 5);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn bounded_gateway_work_never_resets_the_callers_row_budget_or_requires_sql_availability() {
    let mut values = replies(Some(waiter_row()), true);
    assert!(values.remove(3).is_ok());
    let mut reader = reader_with_identity(values, IdentityDetail::AzureDatabase);
    reader.fixture_options_mut().budget.max_snapshot_rows = 1;
    let (_, captured) = reader.capture_focused_compiler_admission(&native_lookup(Some(true)).1).await.unwrap();
    assert!(captured.waiter.is_some() && captured.gateways.is_empty());
    assert_eq!(CollectionStop::from_error(captured.gateway_failure.as_ref().unwrap()), CollectionStop::RowLimit);
    assert_eq!(reader.query_count(), 4, "no native gateway query fits after the original row");
    assert!(!reader.session().calls.iter().any(|call| call.sql.contains("query_optimizer_memory_gateways")));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let mut values = replies(Some(waiter_row()), true);
    values[2] = Err(refusal(ErrorCode::PermissionDenied, 300));
    let mut reader = reader_with_identity(values, IdentityDetail::AzureDatabase);
    let (_, captured) = reader.capture_focused_compiler_admission(&native_lookup(Some(true)).1).await.unwrap();
    let waiter = captured.waiter.as_ref().unwrap();
    assert!(!waiter.request.statement.is_available());
    assert_eq!(captured.gateways.len(), 1);
    assert_eq!(captured.membership, FocusedRequestMembership::Observed);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn terminal_native_stops_prevent_followup_and_unconfirmed_shutdown_stays_visible_to_the_owner() {
    for stop in [
        CollectionStop::Cancelled,
        CollectionStop::TimedOut,
        CollectionStop::QueryLimit,
        CollectionStop::CancellationUnconfirmed,
    ] {
        let mut values = replies(Some(waiter_row()), true);
        values[3] = Err(ReadError::Stopped(stop));
        let mut reader = reader_with_identity(values, IdentityDetail::AzureDatabase);
        if stop == CollectionStop::CancellationUnconfirmed {
            reader.fixture_session_mut().shutdown = SourceShutdown::Unconfirmed;
        }
        let error = reader.capture_focused_compiler_admission(&native_lookup(Some(true)).1).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert_eq!(reader.query_count(), 4, "no post-stop authority query or replacement reader");
        assert_eq!(
            reader.close().await,
            if stop == CollectionStop::CancellationUnconfirmed {
                SourceShutdown::Unconfirmed
            } else {
                SourceShutdown::Quiescent
            }
        );
        assert_eq!(reader.session().closed, 1);
    }
}

#[tokio::test]
async fn a_batch_that_waits_to_be_compiled_for_the_first_time_is_asked_about_too() {
    let compiling = without_statement(&waiter_row());
    for now in [compiling.clone(), waiter_row()] {
        let mut reader = reader_with_identity(replies(Some(now), true), IdentityDetail::AzureDatabase);
        let lookup = native_lookup_of(&compiling, Some(true)).1;
        let (_, captured) = reader.capture_focused_compiler_admission(&lookup).await.unwrap();
        assert_eq!(captured.membership, FocusedRequestMembership::Observed);
        assert_eq!(captured.gateways.len(), 1);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

/// Session 43 waited to compile another statement, and session 44 the same one as the request itself.
fn with_two_others() -> CompilerLookup {
    let (own, lookup) = native_lookup(Some(true));
    let other = |id: i64, start: i64| {
        let row = replace(&waiter_row(), &[("session_id", Val::Int(id)), ("statement_start", Val::Int(start))]);
        rows::record(&row).unwrap().unwrap().facts
    };
    let seen = [own, other(43, 2), other(44, 0)];
    CompilerLookup {
        ran: Some(seen.iter().map(ChainMember::of).filter_map(|one| RecordedWork::of(&one)).collect()),
        ..lookup
    }
}

#[tokio::test]
async fn what_everybody_ran_who_waited_to_compile_comes_with_one_query_whether_they_still_wait_or_not() {
    let gone = replace(&waiter_row(), &[("wait_type", Val::Text("RESOURCE_SEMAPHORE".into()))]);
    for (what, now, observed, queries) in
        [("it still waits", waiter_row(), true, 5), ("it has gone on", gone, false, 4)]
    {
        let mut replies = replies(Some(now), observed);
        let texts = Ok(vec![details(0, "SELECT * FROM dbo.orders"), details(1, "DELETE dbo.lines")]);
        if observed {
            replies[2] = texts
        } else {
            replies.insert(2, texts)
        }
        let mut reader = reader_with_identity(replies, IdentityDetail::AzureDatabase);
        let (_, captured) = reader.capture_focused_compiler_admission(&with_two_others()).await.unwrap();
        assert_eq!(captured.membership == FocusedRequestMembership::Observed, observed, "{what}");
        assert_eq!(captured.waiter.is_some_and(|waiter| waiter.request.statement.is_available()), observed, "{what}");
        assert_eq!(reader.query_count(), queries, "{what}");
        let texts = captured.texts.unwrap();
        assert!(texts.missing.is_empty(), "{what}");
        let said = texts.answers.iter().map(|one| match &one.statement {
            DefinitionPayload::Available { text, .. } => (one.key.session.id.as_str(), text.as_str()),
            missing => panic!("{what}: {missing:?}"),
        });
        let orders = "SELECT * FROM dbo.orders";
        assert_eq!(said.collect::<Vec<_>>(), [("42", orders), ("43", "DELETE dbo.lines"), ("44", orders)], "{what}");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_late_or_refused_text_costs_only_the_texts_and_never_the_gateways() {
    for failure in [ReadError::Stopped(CollectionStop::TimedOut), refusal(ErrorCode::PermissionDenied, 300)] {
        let mut replies = replies(Some(waiter_row()), true);
        replies[2] = Err(failure);
        // A question of the collector is approved, and only such a read keeps its session after a statement that was late.
        let mut reader = reader_with_identity(replies, IdentityDetail::AzureDatabase)
            .map_fixture_session(|session| session.with_binding(Pinned));
        let (_, captured) = reader.capture_focused_compiler_admission(&with_two_others()).await.unwrap();
        assert_eq!((captured.gateways.len(), captured.gateway_failure.is_none()), (1, true));
        let texts = captured.texts.unwrap();
        assert_eq!(texts.missing.iter().map(|one| one.part).collect::<Vec<_>>(), [AnswerPart::Statements]);
        assert!(texts.answers.iter().all(|answer| !answer.is_known()));
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
