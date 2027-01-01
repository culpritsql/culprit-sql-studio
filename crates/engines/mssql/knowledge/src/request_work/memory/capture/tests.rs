use super::fixture::{crowded, listed, native_row, native_row_of, replies};
use super::*;
use crate::activity::reads::held::fixture::details;
use crate::activity::reads::held::memory::fixture::{context, reader_with_identity};
use crate::activity::reads::held::{IdentityDetail, rows};
use crate::plan_cache::runtime::CachedStatementLocator;
use crate::request_work::memory::{GrantStatementRelationship, queue::is_concluded, statements};
use crate::row::{NativeRow, Val, replace};
use crate::session::{
    ReadError,
    scripted::{Pinned, refusal},
};
use crate::source_read::named_statement::NamedStatement;
use crate::sql_parameter::SqlParameter;
use culprit_model::{Counter, ErrorCode, coverage::CostliestPart, plan::DefinitionPayload};
use culprit_protocol::activity::{ActivityWaitClass, AnswerPart, ChainMember};
use culprit_protocol::request_work::RequestOrigin;
use culprit_protocol::{CollectionBudget, SourceShutdown};

pub(crate) fn native_lookup() -> GrantLookup {
    let row = native_row();
    let authority = crate::activity::reads::held::database_context::fixture::test_azure_authority(&row).unwrap();
    let context = authority.capture_context().unwrap();
    let original = crate::activity::reads::held::rows::record(&row).unwrap().unwrap().facts;
    let target = context.database.clone().into();
    let partition = authority.source_partition().unwrap();
    let statement_identity = original.statement_identity.as_ref();
    GrantLookup {
        origin: RequestOrigin {
            target: &target,
            partition: &partition,
            database_writable: context.writable,
            observed_at: &context.at,
            actor: &original.key,
            statement_identity,
            code: None,
        }
        .into_owned(),
        epoch: Some(context.epoch.unwrap()),
        execution: None,
        ran: None,
    }
}

#[test]
fn only_the_native_execution_grant_wait_class_authorizes_the_memory_question() {
    for (name, expected) in [
        ("RESOURCE_SEMAPHORE", Some(ActivityWaitClass::ExecutionGrant)),
        ("RESOURCE_SEMAPHORE_QUERY_COMPILE", Some(ActivityWaitClass::CompilationAdmission)),
        ("CMEMTHREAD", None),
        ("MEMORY_ALLOCATION_EXT", None),
        ("RESOURCE_SEMAPHORE_FUTURE", None),
    ] {
        let row = replace(&native_row(), &[("wait_type", Val::Text(name.into()))]);
        assert_eq!(
            crate::activity::reads::held::rows::record(&row).unwrap().unwrap().facts.wait.unwrap().class,
            expected,
            "{name}"
        );
    }
}

#[tokio::test]
async fn the_original_generation_and_statement_are_filtered_before_sql_enrichment_without_an_extra_read() {
    let lookup = native_lookup();
    let statement = || Val::Text("EF".repeat(64));
    let changes = [("sql_handle", statement()), ("grant_sql_handle", statement()), ("grant_session_id", Val::Int(43))];
    let other = replace(&replace(&native_row(), &changes), &[("session_id", Val::Int(43))]);
    let mut reader = reader_with_identity(replies(vec![native_row(), other], true), IdentityDetail::AzureDatabase);
    let (capture, participants, _) = reader.capture_grant_participants(&lookup).await.unwrap();
    assert_eq!(capture.observations.len(), 2);
    assert_eq!(capture.observations[0].requested_kibibytes, Some(Counter::new(9_007_199_254_740_993)));
    let GrantParticipants::Observed { subject, resource, peers } = participants else { panic!() };
    assert_eq!(subject, capture.observations[0].identity);
    assert_eq!(resource, capture.observations[0].resource);
    assert_eq!(peers, 1);
    assert!(!capture.observations[1].request.as_ref().unwrap().statement.is_available());
    assert_eq!(capture.observations[1].statement_relationship, GrantStatementRelationship::Unresolved);
    assert_eq!(reader.query_count(), 5);
    let [SqlParameter::Text(selectors), ..] = reader.session().calls[4].parameters.as_slice() else { panic!() };
    assert!(selectors.contains(&"AB".repeat(64)));
    assert!(!selectors.contains(&"EF".repeat(64)));
    assert!(reader.verify_memory_context(&capture.owner, &capture.scope).await.unwrap().has_qualified_local_owner());
    assert_eq!(reader.query_count(), 6, "same query count as the original snapshot reader");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// The plan is asked for by what the server says in this row. If the row is read in another form than the plan cache takes,
/// no plan is ever asked for, and nothing says so.
#[tokio::test]
async fn a_row_of_the_server_names_the_statement_and_the_plan_that_the_plan_cache_is_asked_for() {
    let mut reader = reader_with_identity(replies(vec![native_row()], true), IdentityDetail::AzureDatabase);
    let (capture, ..) = reader.capture_grant_participants(&native_lookup()).await.unwrap();
    let named = statements::named(&capture.observations[0], capture.observations.iter());
    assert!(NamedStatement::are_askable(&named));
    let CachedStatementLocator { database_id, plan_handle, sql_handle, statement_start_bytes, statement_end_bytes } =
        &named[0].locator;
    assert_eq!((named.len(), *database_id, *statement_start_bytes, *statement_end_bytes), (1, 7, 0, -1));
    let asked_for = [plan_handle, sql_handle].map(|handle| handle.for_the_server().unwrap());
    assert_eq!(asked_for, ["cd", "ab"].map(|byte| format!("0x{}", byte.repeat(64))));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_recycled_request_changed_statement_or_unverified_handle_never_gets_replacement_sql() {
    let time = |at: &str| Val::Text(at.into());
    for changes in [
        // Since the poll, somebody else got the number of the session and waits for memory with the same statement.
        vec![
            ("session_generation", time("2020-01-01T07:59:00")),
            ("request_generation", time("2020-01-01T07:59:00")),
            ("grant_requested_without_offset", time("2020-01-01T07:59:01")),
        ],
        vec![("request_generation", time("2020-01-01T07:58:02"))],
        vec![("statement_start", Val::Int(2))],
        vec![("grant_sql_handle", Val::Null)],
    ] {
        let mut reader =
            reader_with_identity(replies(vec![replace(&native_row(), &changes)], false), IdentityDetail::AzureDatabase);
        let (capture, participants, _) = reader.capture_grant_participants(&native_lookup()).await.unwrap();
        assert!(matches!(participants, GrantParticipants::Unverified));
        assert!(capture.observations.is_empty());
        assert_eq!(reader.query_count(), 4, "no SQL detail read for an unqualified replacement");
        reader.verify_memory_context(&capture.owner, &capture.scope).await.unwrap();
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn an_absent_grant_is_not_a_missing_request_or_permission_to_enrich_another_participant() {
    let other = replace(&native_row(), &[("session_id", Val::Int(43)), ("grant_session_id", Val::Int(43))]);
    let mut reader = reader_with_identity(replies(vec![other], false), IdentityDetail::AzureDatabase);
    let (capture, participants, _) = reader.capture_grant_participants(&native_lookup()).await.unwrap();
    assert!(matches!(participants, GrantParticipants::NotObserved));
    assert!(capture.observations.is_empty());
    assert_eq!(reader.query_count(), 4);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_changed_native_owner_or_unknown_parent_role_stops_before_grant_columns_or_observations() {
    for unknown_role in [false, true] {
        let mut lookup = native_lookup();
        let scripted = if unknown_role {
            let origin = lookup.origin.as_origin();
            lookup.origin = RequestOrigin { database_writable: None, ..origin }.into_owned();
            vec![]
        } else {
            let observed = replace(
                &context(),
                &[("physical_incarnation", Val::Text("different-native-database-generation".into()))],
            );
            vec![Ok(vec![crate::plan_cache::reads::grants::fixture::platform()]), Ok(vec![observed])]
        };
        let mut reader = reader_with_identity(scripted, IdentityDetail::AzureDatabase);
        let error = reader.capture_grant_participants(&lookup).await.err().unwrap();
        assert_eq!(
            CollectionStop::from_error(&error),
            if unknown_role { CollectionStop::SourceUnavailable } else { CollectionStop::SourceChanged }
        );
        assert_eq!(reader.query_count(), if unknown_role { 0 } else { 2 });
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn only_verified_same_resource_peers_survive_and_masked_resources_never_gain_a_roster() {
    for masked in [false, true] {
        let original = if masked { replace(&native_row(), &[("grant_pool_id", Val::Null)]) } else { native_row() };
        let peer = replace(&native_row(), &[("session_id", Val::Int(43)), ("grant_session_id", Val::Int(43))]);
        let other_resource = replace(
            &peer,
            &[("session_id", Val::Int(44)), ("grant_session_id", Val::Int(44)), ("grant_semaphore_id", Val::Int(1))],
        );
        let changed = replace(
            &peer,
            &[("session_id", Val::Int(45)), ("grant_session_id", Val::Int(45)), ("grant_sql_handle", Val::Null)],
        );
        let foreign = replace(
            &peer,
            &[("session_id", Val::Int(46)), ("grant_session_id", Val::Int(46)), ("scope_basis", Val::Int(5))],
        );
        let mut reader = reader_with_identity(
            replies(vec![original, peer, other_resource, changed, foreign], true),
            IdentityDetail::AzureDatabase,
        );
        let (capture, participants, _) = reader.capture_grant_participants(&native_lookup()).await.unwrap();
        assert!(!capture.complete_scope, "unverified grants still count against population coverage");
        assert_eq!(capture.observations.len(), if masked { 1 } else { 2 });
        let GrantParticipants::Observed { resource, peers, .. } = participants else { panic!() };
        assert_eq!(peers, u32::from(!masked));
        assert_eq!(resource.is_none(), masked);
        assert_eq!(reader.query_count(), 5, "peer metadata uses the existing native frame");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

/// Azure SQL Database hides the pool of every query, and names the group only for the request.
#[tokio::test]
async fn without_any_pool_the_workload_group_of_the_requests_tells_who_shares_the_memory() {
    for group in [Val::Int(7), Val::Null] {
        let has_group = group != Val::Null;
        let hidden = [("grant_pool_id", Val::Null), ("grant_group_id", Val::Null), ("request_group_id", group)];
        let row_of = |session, group: Option<i64>| {
            let row = replace(&native_row_of(session), &hidden);
            group.map_or(row.clone(), |group| replace(&row, &[("request_group_id", Val::Int(group))]))
        };
        let has_memory = |row: NativeRow| {
            let granted = [("grant_granted_memory_kb", Val::Int(65_536)), ("wait_type", Val::Null)];
            replace(&row, &granted)
        };
        let elsewhere = has_memory(row_of(44, has_group.then_some(8)));
        let rows = vec![row_of(42, None), has_memory(row_of(43, None)), elsewhere];
        let mut reader = reader_with_identity(replies(rows, true), IdentityDetail::AzureDatabase);
        let (capture, participants, _) = reader.capture_grant_participants(&native_lookup()).await.unwrap();
        let GrantParticipants::Observed { resource, peers, .. } = participants else { panic!() };
        assert_eq!((peers, capture.observations.len()), if has_group { (1, 2) } else { (0, 1) });
        assert_eq!(
            resource.map(|resource| (resource.id.clone(), is_concluded(&resource))),
            has_group.then(|| ("7".into(), true))
        );
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_read_that_may_describe_one_request_describes_the_asked_one_and_counts_the_others() {
    let queue = vec![listed(43, Some(65_536), false), listed(42, None, false)];
    let io = crate::session::scripted::FakeRead::new(crowded(1, queue, vec![native_row()]));
    let options = crate::activity::reads::held::ReadOptions {
        budget: CollectionBudget { max_snapshot_rows: 1, ..Default::default() },
        identity: IdentityDetail::AzureDatabase,
    };
    let mut reader = crate::activity::reads::held::memory::fixture::reader_with_options(io, options);
    let (capture, participants, _) = reader.capture_grant_participants(&native_lookup()).await.unwrap();
    let GrantParticipants::Observed { resource, peers, .. } = participants else { panic!() };
    assert_eq!((capture.observations.len(), peers), (1, 0));
    let part = capture.choice.unwrap().part(1, resource.as_ref());
    assert_eq!(part, Some(SourcePart::Costliest(CostliestPart { read: 1, of: 2 })));
    let calls = &reader.session().calls;
    assert_eq!((calls[3].limit, calls[5].limit), (2, 2), "one native allowance plus its overflow sentinel");
    assert_eq!(calls[4].limit, 26, "the list is longer, and it ends too");
    assert_eq!(calls[5].parameters[2], SqlParameter::Text(",42:0,".into()));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn the_second_query_asks_for_those_who_were_chosen_and_one_who_has_ended_is_no_error() {
    let others = (301..=500).map(|session| listed(session, None, false));
    let everybody = [listed(200, Some(4096), false), listed(250, None, true)].into_iter().chain(others);
    let options = crate::activity::reads::held::ReadOptions {
        budget: CollectionBudget { max_snapshot_rows: 5, ..Default::default() },
        identity: IdentityDetail::AzureDatabase,
    };
    let found = vec![native_row(), native_row_of(200), native_row_of(250)];
    let io = crate::session::scripted::FakeRead::new(crowded(5, everybody.collect(), found));
    let mut reader = crate::activity::reads::held::memory::fixture::reader_with_options(io, options);
    let (capture, participants, _) = reader.capture_grant_participants(&with_two_others()).await.unwrap();
    let GrantParticipants::Observed { peers, resource, .. } = participants else { panic!() };
    assert_eq!((capture.observations.len(), peers), (3, 2));
    let SqlParameter::Text(asked) = &reader.session().calls[5].parameters[2] else { panic!() };
    assert_eq!(asked, ",42:0,43:0,44:0,200:0,250:0,");
    // The list ends at 125 rows. Two of them were chosen, and sessions 43 and 44 aren't among them.
    let part = CostliestPart { read: 3, of: 3 + 123 };
    assert_eq!(capture.choice.unwrap().part(3, resource.as_ref()), Some(SourcePart::CostliestOfMore(part)));
}

/// Session 43 had or awaited memory with another statement, and session 44 with the same one as the request itself.
fn with_two_others() -> GrantLookup {
    let seen = [(42, 0), (43, 2), (44, 0)].map(|(id, start)| {
        let row = replace(&native_row(), &[("session_id", Val::Int(id)), ("statement_start", Val::Int(start))]);
        ChainMember::of(&rows::record(&row).unwrap().unwrap().facts)
    });
    GrantLookup { ran: Some(seen.iter().filter_map(RecordedWork::of).collect()), ..native_lookup() }
}

#[tokio::test]
async fn what_everybody_ran_who_had_or_awaited_memory_comes_with_one_query_whether_they_are_still_there_or_not() {
    let another = replace(&native_row(), &[("session_id", Val::Int(45)), ("grant_session_id", Val::Int(45))]);
    for (what, now, observed) in [("it still waits", native_row(), true), ("it has ended", another, false)] {
        let mut replies = replies(vec![now], true);
        replies[4] = Ok(vec![details(0, "SELECT * FROM dbo.orders"), details(1, "DELETE dbo.lines")]);
        let mut reader = reader_with_identity(replies, IdentityDetail::AzureDatabase);
        let (capture, participants, texts) = reader.capture_grant_participants(&with_two_others()).await.unwrap();
        assert_eq!(matches!(participants, GrantParticipants::Observed { .. }), observed, "{what}");
        assert_eq!(capture.observations.len(), usize::from(observed), "{what}");
        assert_eq!(reader.query_count(), 5, "{what}");
        let texts = texts.unwrap();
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
async fn a_late_or_refused_text_costs_only_the_texts_and_never_the_grants() {
    for failure in [ReadError::Stopped(CollectionStop::TimedOut), refusal(ErrorCode::PermissionDenied, 300)] {
        let mut replies = replies(vec![native_row()], true);
        replies[4] = Err(failure);
        // A question of the collector is approved, and only such a read keeps its session after a statement that was late.
        let mut reader = reader_with_identity(replies, IdentityDetail::AzureDatabase)
            .map_fixture_session(|session| session.with_binding(Pinned));
        let (capture, participants, texts) = reader.capture_grant_participants(&with_two_others()).await.unwrap();
        assert!(matches!(participants, GrantParticipants::Observed { .. }));
        assert_eq!(capture.observations.len(), 1);
        let texts = texts.unwrap();
        assert_eq!(texts.missing.iter().map(|one| one.part).collect::<Vec<_>>(), [AnswerPart::Statements]);
        assert!(texts.answers.iter().all(|answer| !answer.is_known()));
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

/// Two different things can be missing: who the server is, or a request that ended during the read. Whoever is told the wrong
/// one asks the administrator for a right that is there, or waits for a request that was never gone.
#[test]
fn a_read_of_the_queue_says_whether_the_server_or_a_request_is_missing() {
    let found = |id: &str| {
        let mut row = crate::test_support::request_memory::observation(id, super::super::ExecutionGrantState::Waiting);
        crate::test_support::request_memory::associated(&mut row);
        row
    };
    let gone = crate::test_support::request_memory::observation("43", super::super::ExecutionGrantState::Waiting);
    let why = |grants, complete_scope| {
        let read = GrantRead {
            context: crate::test_support::request_memory::context(),
            complete_scope,
            hidden: HiddenServer::default(),
            participants: None,
            choice: None,
            grants,
            unread_counts: vec![],
            unfit_rows: vec![],
            texts: None,
        };
        read.coverage().unwrap().why_partial
    };
    assert_eq!(why(vec![found("42"), gone], false), Some(WhyPartial::RequestsGone));
    assert_eq!(why(vec![found("42"), found("44")], false), Some(WhyPartial::UnknownServer));
    assert_eq!(why(vec![found("42")], true), None);
}

/// What a question about one request saves is only true if the last look at the server came after everything else.
#[tokio::test]
async fn an_answer_whose_server_was_checked_before_it_was_read_is_refused() {
    use crate::activity::reads::held::telemetry::{HeldProof, HeldRequest, resources::GrantRequest};
    use culprit_protocol::source_read::{ReadAuthority, SameAs};
    let lookup = native_lookup();
    let original = lookup.origin.as_origin();
    let read = NativeReadContext {
        target: original.target.clone(),
        partition: original.partition.clone(),
        observed_from: original.observed_at.into(),
        observed_until: original.observed_at.into(),
        database_writable: original.database_writable,
    };
    let execution = SourceReadExecutionScope::at(ReadAuthority::Local, SameAs::Request, &read).unwrap();
    for (execution, is_true) in [(None, true), (Some(execution), false)] {
        let mut answers = replies(vec![native_row()], true);
        // The grants are from a later moment than both looks at the server.
        let later = [("observed_at", Val::Text("2020-01-01T06:00:01Z".into()))];
        answers[3] = Ok(vec![replace(&native_row(), &later)]);
        let mut reader = reader_with_identity(answers, IdentityDetail::AzureDatabase);
        let question = GrantRequest::About(Box::new(GrantLookup { execution, ..native_lookup() }));
        let (_, proof) = question.observe(&mut reader).await.unwrap();
        assert_eq!(HeldProof::verify(Some(&proof), &mut reader).await.unwrap(), is_true);
    }
}

#[test]
fn memory_is_asked_about_only_for_a_request_whose_place_is_known() {
    let (writer, ..) = crate::test_support::page_waits::writer();
    let mut focus = writer.waiter.participant;
    focus.original.wait.as_mut().unwrap().class = Some(ActivityWaitClass::ExecutionGrant);
    assert!(GrantLookup::for_request(&focus, None, None).is_ok());
    focus.database_writable = None;
    assert!(focus.is_valid(), "a poll can miss the role of its database");
    assert!(GrantLookup::for_request(&focus, None, None).is_err());
}
