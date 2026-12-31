use super::fixture::{lookup, lookup_with};
use super::*;
use crate::activity::reads::held::blocking;
use crate::activity::reads::held::fixture::awaiting_command;
use crate::activity::reads::held::page_targets::fixture::{
    context, header, healthy_resources, one_look, page_wait, reader, successful_replies, without_object,
};
use crate::row::{NativeRow, Val, replace};
use crate::session::{ReadError, scripted::refusal};
use crate::sql_parameter::SqlParameter;
use culprit_model::{ErrorCode, NativeIdentity};
use culprit_protocol::{
    CollectionStop, SourceShutdown,
    activity::{AnswerPart, MissingReason},
    request_work::RequestOrigin,
};

#[tokio::test]
async fn focus_uses_only_the_original_native_request_and_retains_baseline_context_separately() {
    let original_row = page_wait(42, "PAGELATCH_EX", "7:1:4144");
    let original_app = crate::activity::reads::held::rows::record(&original_row)
        .unwrap()
        .unwrap()
        .facts
        .client
        .and_then(|client| client.application);
    let lookup = lookup(&original_row);
    let current_row = replace(&original_row, &[("program_name", Val::Text("later native client".into()))]);
    let mut native = reader(successful_replies(vec![current_row]));
    let (capture, check) = native.read_page_wait_focus(&lookup, None).await.unwrap();
    assert!(check.permits_page_lookup(lookup.origin.as_origin().observed_at));
    let point = &capture.snapshot.observations[0];
    assert!(point.target.is_some());
    assert_eq!(point.request.client.as_ref().unwrap().application.as_deref(), Some("later native client"));
    assert_eq!(original_app.as_deref(), Some("app"));
    let query = &native.session().calls[1];
    assert!(query.sql.contains("r.session_id=@P2 AND r.request_id=@P3"));
    assert!(!query.sql.contains("LIKE 'PAGELATCH"));
    assert_eq!(query.parameters.len(), 4);
    for (parameter, expected) in query.parameters.iter().zip([1, 42, 0, 1]) {
        assert!(matches!(parameter, SqlParameter::Integer(value) if *value == expected));
    }
    assert_eq!(native.query_count(), 10, "same bounded deep phases, without a broad population read");
    assert_eq!(native.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn focused_work_rejects_a_changed_role_on_the_same_member_and_process_before_request_or_sql_reads() {
    let original = lookup(&page_wait(42, "PAGELATCH_EX", "7:1:4144"));
    let changed = replace(&context(), &[("updateability", Val::Text("READ_ONLY".into()))]);
    let authority = crate::activity::reads::held::database_context::fixture::test_azure_authority(&changed).unwrap();
    assert_eq!(
        authority.source_partition().unwrap(),
        *original.origin.as_origin().partition,
        "role is deliberately excluded the member/epoch key"
    );
    let mut owner = reader(vec![Ok(vec![changed])]);
    let error = owner.read_page_wait_focus(&original, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(owner.query_count(), 1);
    assert_eq!(owner.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn unknown_original_or_current_role_never_authorizes_focused_request_sql_or_page_reads() {
    let base = lookup(&page_wait(42, "PAGELATCH_EX", "7:1:4144"));
    let missing_role = lookup_with(&base, None, None, Some(None), None, None);
    let mut owner = reader(vec![]);
    let error = owner.read_page_wait_focus(&missing_role, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceUnavailable);
    assert_eq!(owner.query_count(), 0);
    let unknown = replace(&context(), &[("updateability", Val::Null)]);
    let mut owner = reader(vec![Ok(vec![unknown])]);
    let error = owner.read_page_wait_focus(&base, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceUnavailable);
    assert_eq!(owner.query_count(), 1);
    assert_eq!(owner.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn boxed_baseline_native_recovery_epoch_is_accepted_by_the_same_focused_reader() {
    let original = page_wait(42, "PAGELATCH_EX", "7:1:4144");
    let local = replace(&original, &[("edition", Val::Int(3)), ("major", Val::Int(16))]);
    let platform = crate::instance::fixture::metadata();
    let ticks = crate::instance::fixture::epoch(100);
    let authority_row = crate::activity::reads::held::page_targets::fixture::boxed_context();
    let mut authority_reader =
        reader(vec![Ok(vec![platform.clone()]), Ok(vec![ticks.clone()]), Ok(vec![authority_row.clone()])]);
    authority_reader.fixture_options_mut().identity = crate::activity::reads::held::IdentityDetail::Endpoint;
    let native_authority =
        crate::activity::reads::held::database_context::initial(&mut authority_reader).await.unwrap();
    let authority = native_authority.capture_context().unwrap();
    let lookup = lookup_with(
        &lookup(&original),
        Some(authority.database.into()),
        Some(native_authority.source_partition().unwrap()),
        None,
        None,
        Some(authority.epoch.unwrap()),
    );
    let mut supplied = successful_replies(vec![local]);
    supplied.remove(6).unwrap();
    supplied.remove(3).unwrap();
    supplied[0] = Ok(vec![authority_row.clone()]);
    let last = supplied.len() - 1;
    supplied[last] = Ok(vec![authority_row]);
    supplied.insert(0, Ok(vec![ticks.clone()]));
    supplied.insert(0, Ok(vec![platform.clone()]));
    let last = supplied.len() - 1;
    supplied.insert(last, Ok(vec![platform]));
    supplied.insert(last + 1, Ok(vec![ticks]));
    let mut native = reader(supplied);
    native.fixture_options_mut().identity = crate::activity::reads::held::IdentityDetail::Endpoint;
    let (capture, check) = native.read_page_wait_focus(&lookup, None).await.unwrap();
    assert!(check.permits_page_lookup(lookup.origin.as_origin().observed_at));
    assert!(capture.snapshot.observations[0].target.is_some());
    assert!(capture.context.database.incarnation.is_none());
    assert_eq!(
        capture.snapshot.observations[0].target.as_ref().unwrap().database.qualifiers["database_guid"],
        "native-database-guid"
    );
    assert_eq!(native.query_count(), 10);
    assert!(native.session().calls.iter().all(|call| !call.sql.contains("sys.dm_user_db_resource_governance")));
    assert_eq!(native.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_changed_request_or_wait_never_takes_the_place_of_the_original_one() {
    let original = page_wait(42, "PAGELATCH_EX", "7:1:4144");
    let lookup = lookup(&original);
    for (field, value, request, wait) in [
        (
            "session_generation",
            Val::Text("2020-01-01T07:01:00".into()),
            PageWaitRequestState::Changed,
            PageWaitRelation::Unqualified,
        ),
        (
            "request_generation",
            Val::Text("2020-01-01T07:59:00".into()),
            PageWaitRequestState::Changed,
            PageWaitRelation::Unqualified,
        ),
        ("statement_start", Val::Int(2), PageWaitRequestState::Changed, PageWaitRelation::Unqualified),
        ("statement_start", Val::Null, PageWaitRequestState::Unverified, PageWaitRelation::Unqualified),
        ("wait_type", Val::Null, PageWaitRequestState::SameStatement, PageWaitRelation::NoLongerObserved),
        (
            "wait_resource",
            Val::Text("7:1:4145".into()),
            PageWaitRequestState::SameStatement,
            PageWaitRelation::Different,
        ),
    ] {
        let changed = replace(&original, &[(field, value)]);
        // Nobody knows whether a request without its statement still waits. Then nobody looks at the page either.
        let is_over = request != PageWaitRequestState::Unverified;
        let mut replies = vec![Ok(vec![context()]), Ok(vec![changed])];
        replies.extend(one_look(header(0, 4144)).into_iter().filter(|_| is_over));
        replies.push(Ok(vec![context()]));
        let mut native = reader(replies);
        let (capture, check) = native.read_page_wait_focus(&lookup, None).await.unwrap();
        assert_eq!(check.request, request, "{field}");
        assert_eq!(check.wait, wait, "{field}");
        assert!(capture.snapshot.observations.is_empty(), "nothing of the later request is kept");
        assert_eq!(check.page.is_some(), is_over, "{field}");
        assert_eq!(native.query_count(), if is_over { 5 } else { 3 });
        assert!(native.session().calls.iter().all(|call| !call.sql.contains("sys.dm_exec_sql_text(")));
        assert_eq!(native.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn absent_original_does_not_get_replaced_by_another_active_page_waiter() {
    let lookup = lookup(&page_wait(42, "PAGELATCH_EX", "7:1:4144"));
    let mut native = reader(after_the_wait(header(0, 4144)));
    let (capture, check) = native.read_page_wait_focus(&lookup, None).await.unwrap();
    assert_eq!(check.request, PageWaitRequestState::Missing);
    assert!(!check.permits_page_lookup(lookup.origin.as_origin().observed_at));
    assert!(capture.snapshot.observations.is_empty());
    assert_eq!(native.query_count(), 5);
    assert!(native.session().calls[1].sql.contains("r.session_id=@P2 AND r.request_id=@P3"));
}

/// The replies of a follow-up whose request has gone.
fn after_the_wait(page: NativeRow) -> Vec<crate::session::ReadResult<Vec<NativeRow>>> {
    let mut replies = vec![Ok(vec![context()]), Ok(vec![context()])];
    replies.extend(one_look(page));
    replies.push(Ok(vec![context()]));
    replies
}

/// The question also names two others who waited: another statement, and one more session with the first statement.
async fn with_waiters(row: &NativeRow) -> PageWaitLookup {
    let others = [
        replace(&page_wait(43, "PAGELATCH_EX", "7:1:4144"), &[("statement_start", Val::Int(2))]),
        page_wait(44, "PAGELATCH_EX", "7:1:4144"),
    ];
    let asked = blocking::fixture::asked([vec![row.clone()], others.to_vec()].concat()).await;
    PageWaitLookup { ran: Some(asked.iter().filter_map(RecordedWork::of).collect()), ..lookup(row) }
}

fn text_row(ordinal: i64, text: &str) -> NativeRow {
    NativeRow::of(&[
        ("ordinal", Val::Int(ordinal)),
        ("missing", Val::Null),
        ("encrypted", Val::Null),
        ("bytes", Val::Int(text.len() as i64 * 2)),
        ("payload", Val::Text(text.into())),
        ("module_name", Val::Null),
        ("last_handle", Val::Null),
        ("last_database", Val::Null),
    ])
}

#[tokio::test]
async fn what_the_waiters_ran_is_the_last_question_whether_the_wait_goes_on_or_not() {
    let row = page_wait(42, "PAGELATCH_EX", "7:1:4144");
    let lookup = with_waiters(&row).await;
    for (what, mut replies, found, queries) in [
        ("it still waits", successful_replies(vec![row.clone()]), 1, 11),
        ("it is gone", after_the_wait(header(0, 4144)), 0, 6),
    ] {
        replies.push(Ok(vec![text_row(0, "UPDATE dbo.orders SET n=1"), text_row(1, "DELETE dbo.lines")]));
        let mut native = reader(replies);
        let (capture, check) = native.read_page_wait_focus(&lookup, None).await.unwrap();
        assert_eq!(capture.snapshot.observations.len(), found, "{what}");
        assert_eq!(native.query_count(), queries, "{what}: one query more, whatever the number of waiters");
        let texts = crate::statement_texts::query_by_handle();
        assert_eq!(native.session().calls.last().unwrap().sql, texts, "{what}");
        let texts = check.texts.unwrap();
        assert!(texts.missing.is_empty(), "{what}");
        let sessions: Vec<_> = texts.answers.iter().map(|answer| answer.key.session.id.as_str()).collect();
        assert_eq!(sessions, ["42", "43", "44"], "{what}");
        assert!(texts.answers.iter().all(|answer| answer.statement.is_available()), "{what}");
        assert_eq!(native.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_late_or_refused_text_costs_only_itself_and_never_the_page() {
    let row = page_wait(42, "PAGELATCH_EX", "7:1:4144");
    let lookup = with_waiters(&row).await;
    for (failure, reason) in [
        (ReadError::Stopped(CollectionStop::TimedOut), Some(MissingReason::NotInTime)),
        (refusal(ErrorCode::PermissionDenied, 300), None),
    ] {
        let mut replies = successful_replies(vec![row.clone()]);
        replies.push(Err(failure));
        let mut native = reader(replies);
        let (capture, check) = native.read_page_wait_focus(&lookup, None).await.unwrap();
        assert!(capture.snapshot.observations[0].target.is_some());
        assert_eq!(native.query_count(), 11, "nothing but a refused schema lock sends it again");
        let texts = check.texts.unwrap();
        let [missing] = texts.missing.as_slice() else { panic!("one part is missing") };
        assert_eq!(missing.part, AnswerPart::Statements);
        assert!(reason.is_none_or(|reason| missing.reason == reason));
        assert!(texts.answers.iter().all(|answer| !answer.is_known()));
        assert_eq!(native.close().await, SourceShutdown::Quiescent);
    }
}

/// What the read says about the page alone, and with how many statements.
async fn alone(resource: &str, replies: Vec<crate::session::ReadResult<Vec<NativeRow>>>) -> (PageAlone, u32) {
    let lookup = lookup(&page_wait(42, "PAGELATCH_EX", resource));
    let mut native = reader(replies);
    let (capture, check) = native.read_page_wait_focus(&lookup, None).await.unwrap();
    assert!(capture.snapshot.observations.is_empty());
    let queries = native.query_count();
    assert_eq!(native.close().await, SourceShutdown::Quiescent);
    (check.page.unwrap(), queries)
}

#[tokio::test]
async fn a_page_is_read_once_after_its_wait_and_says_whom_it_belongs_to() {
    let (page, queries) = alone("7:1:4144", after_the_wait(header(0, 4144))).await;
    assert_eq!((page.resolution, queries), (PageWaitResolution::ReadOnce, 5));
    assert_eq!(page.address, PageWaitAddress { database_id: 7, file_id: 1, page_id: 4144 });
    let read = page.read.unwrap();
    assert_eq!((page.checked_at, &read.observed_at), (read.observed_at.clone(), &read.observed_at));
    let owner = read.owner().unwrap();
    assert_eq!((owner.name.as_str(), owner.index_name.as_deref()), ("orders", Some("PK_orders")));
    assert_eq!(read.lookup(), None);

    let (hidden, _) = alone("7:1:4144", after_the_wait(without_object(&header(0, 4144)))).await;
    let read = hidden.read.unwrap();
    assert!(read.owner().is_none());
    assert_eq!(read.lookup().unwrap().permission, "VIEW DEFINITION");
}

#[tokio::test]
async fn a_page_that_nobody_can_read_says_why() {
    let nothing = || vec![Ok(vec![context()]), Ok(vec![context()]), Ok(vec![context()])];
    let (space, queries) = alone("7:1:8088", nothing()).await;
    assert_eq!(
        (space.resolution, space.read, queries),
        (PageWaitResolution::ReadOnce, None, 3),
        "the number is enough"
    );
    let (elsewhere, queries) = alone("9:1:4144", nothing()).await;
    assert_eq!((elsewhere.resolution, queries), (PageWaitResolution::OutsideDatabase, 3));

    let refused = |code, number| {
        let mut replies = after_the_wait(header(0, 4144));
        replies[3] = Err(refusal(code, number));
        replies
    };
    let (denied, _) = alone("7:1:4144", refused(ErrorCode::PermissionDenied, 297)).await;
    assert_eq!((denied.resolution, denied.read), (PageWaitResolution::PermissionDenied, None));
    let (unsupported, _) = alone("7:1:4144", refused(ErrorCode::Unsupported, 208)).await;
    assert_eq!((unsupported.resolution, unsupported.read), (PageWaitResolution::Unsupported, None));

    let gone = ["database_id", "file_id", "page_id", "object_id", "index_id", "partition_id"];
    let gone = replace(&header(0, 4144), &gone.map(|field| (field, Val::Null)));
    let (gone, _) = alone("7:1:4144", after_the_wait(gone)).await;
    assert_eq!(gone.resolution, PageWaitResolution::ReadOnce);
    let gone = gone.read.unwrap();
    assert!(gone.owner().is_none() && gone.lookup().is_none(), "the file no longer has this page");
}

/// Tempdb belongs to everybody, so a request of any other database waits for its pages.
#[tokio::test]
async fn a_page_of_tempdb_is_read_for_a_request_of_another_database() {
    let system_table = replace(
        &header(0, 122),
        &[
            ("target_database_id", Val::Int(2)),
            ("database_id", Val::Int(2)),
            ("object_id", Val::Int(34)),
            ("catalog_object_id", Val::Int(34)),
            ("schema_name", Val::Text("sys".into())),
            ("object_name", Val::Text("sysschobjs".into())),
        ],
    );
    let waiter = page_wait(42, "PAGELATCH_EX", "2:1:122");
    let lookup = lookup(&waiter);
    for (still_waits, frame) in [(false, context()), (true, waiter)] {
        let mut replies = after_the_wait(system_table.clone());
        replies[1] = Ok(vec![frame]);
        let mut native = reader(replies);
        let (capture, check) = native.read_page_wait_focus(&lookup, None).await.unwrap();
        assert_eq!(check.permits_page_lookup(lookup.origin.as_origin().observed_at), still_waits);
        assert!(capture.snapshot.observations.is_empty());
        let page = check.page.unwrap();
        assert_eq!(page.read.unwrap().owner().unwrap().name, "sysschobjs");
        let sql = &native.session().calls[3].sql;
        assert!(sql.contains("sys.dm_db_page_info(2,") && sql.contains("tempdb.sys.all_objects"), "{sql}");
        assert_eq!(native.query_count(), 5);
        assert_eq!(native.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_page_is_not_read_when_the_poll_was_too_long_ago() {
    let mut lookup = lookup(&page_wait(42, "PAGELATCH_EX", "7:1:4144"));
    lookup.origin = RequestOrigin { observed_at: "2020-01-01T05:57:59Z", ..lookup.origin.as_origin() }.into_owned();
    let mut native = reader(vec![Ok(vec![context()]), Ok(vec![context()]), Ok(vec![context()])]);
    let (_, check) = native.read_page_wait_focus(&lookup, None).await.unwrap();
    assert_eq!(check.request, PageWaitRequestState::Missing);
    assert!(check.page.is_none(), "the table would say nothing about the wait any more");
    assert_eq!(native.query_count(), 3);
    assert_eq!(native.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_page_is_not_read_while_the_database_is_busy() {
    let lookup = lookup(&page_wait(42, "PAGELATCH_EX", "7:1:4144"));
    let busy = replace(&healthy_resources(), &[("avg_cpu_percent", Val::Float(80.0))]);
    let mut native = reader(vec![Ok(vec![context()]), Ok(vec![context()]), Ok(vec![busy])]);
    let error = native.read_page_wait_focus(&lookup, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Pressure);
    assert_eq!(native.query_count(), 3);
    assert_eq!(native.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn source_epoch_or_target_change_stops_before_the_original_target_query() {
    let original = page_wait(42, "PAGELATCH_EX", "7:1:4144");
    let lookup = lookup(&original);
    for (field, value) in [("physical_incarnation", "replacement"), ("database_name", "another-db")] {
        let mut native = reader(vec![Ok(vec![replace(&context(), &[(field, Val::Text(value.into()))])])]);
        let error = native.read_page_wait_focus(&lookup, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert_eq!(native.query_count(), 1);
        assert_eq!(native.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_non_native_statement_token_is_rejected_before_any_work() {
    let base = lookup(&page_wait(42, "PAGELATCH_EX", "7:1:4144"));
    let invalid = lookup_with(&base, None, None, None, Some(NativeIdentity::new("looks like a statement")), None);
    let mut native = reader(vec![]);
    assert!(native.read_page_wait_focus(&invalid, None).await.is_err());
    assert_eq!(native.query_count(), 0);
}

#[tokio::test]
async fn changed_request_at_the_pre_header_check_cannot_be_mapped_as_the_original_wait() {
    let row = page_wait(42, "PAGELATCH_EX", "7:1:4144");
    let lookup = lookup(&row);
    let mut supplied = successful_replies(vec![row]);
    let checked = supplied[2].as_ref().unwrap()[0].clone();
    supplied[2] = Ok(vec![replace(&checked, &[("checked_begin", Val::Int(2))])]);
    supplied.truncate(3);
    supplied.push(Ok(vec![context()]));
    let mut native = reader(supplied);
    let (capture, check) = native.read_page_wait_focus(&lookup, None).await.unwrap();
    let point = &capture.snapshot.observations[0];
    assert!(point.target.is_none());
    assert_eq!(point.before_check.as_ref().unwrap().request, PageWaitRequestState::Changed);
    assert_eq!(check.request, PageWaitRequestState::Changed);
    assert!(!check.permits_page_lookup(lookup.origin.as_origin().observed_at));
    assert_eq!(native.query_count(), 4);
    assert!(native.session().calls.iter().all(|call| !call.sql.contains("FROM sys.dm_db_page_info")));
}

/// The next command of the same request, while it still waits for the same page.
fn next_command() -> [(&'static str, Val); 3] {
    [("sql_handle", Val::Text("AB".repeat(64))), ("statement_start", Val::Int(0)), ("statement_end", Val::Int(-1))]
}

#[tokio::test]
async fn a_request_that_awaits_its_next_command_is_followed_to_its_page() {
    let row = awaiting_command(&page_wait(42, "PAGELATCH_EX", "7:1:4144"));
    let lookup = lookup(&row);
    assert!(lookup.origin.as_origin().statement_identity.is_none());
    let mut native = reader(successful_replies(vec![row]));
    let (capture, check) = native.read_page_wait_focus(&lookup, None).await.unwrap();
    assert_eq!(check.request, PageWaitRequestState::SameStatement);
    assert_eq!(check.wait, PageWaitRelation::OriginalObserved);
    assert!(check.permits_page_lookup(lookup.origin.as_origin().observed_at));
    let point = &capture.snapshot.observations[0];
    assert_eq!(point.target.as_ref().unwrap().object.as_ref().unwrap().index_name.as_deref(), Some("PK_orders"));
    assert_eq!(point.request.command.as_deref(), Some("AWAITING COMMAND"));
    assert_eq!((&point.statement_identity, &point.plan_identity), (&None, &None), "a later statement never fills it");
    assert!(!point.request.statement.is_available());
    assert_eq!(native.query_count(), 9, "every page read, but no text of a statement that isn't there");
    assert_eq!(native.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_request_between_commands_is_the_same_only_while_nothing_about_it_changes() {
    let original = awaiting_command(&page_wait(42, "PAGELATCH_EX", "7:1:4144"));
    let lookup = lookup(&original);
    let later = |name| vec![(name, Val::Text("2020-01-01T07:59:01".into()))];
    let changed = (PageWaitRequestState::Changed, PageWaitRelation::Unqualified);
    let same = |wait| (PageWaitRequestState::SameStatement, wait);
    for (what, change, expected) in [
        ("another login on the same session ID", later("session_generation"), changed),
        ("another request with the same ID", later("request_generation"), changed),
        ("its next command", next_command().to_vec(), changed),
        ("no wait", vec![("wait_type", Val::Null)], same(PageWaitRelation::NoLongerObserved)),
        ("another page", vec![("wait_resource", Val::Text("7:1:4145".into()))], same(PageWaitRelation::Different)),
    ] {
        let mut replies = after_the_wait(header(0, 4144));
        replies[1] = Ok(vec![replace(&original, &change)]);
        let mut native = reader(replies);
        let (capture, check) = native.read_page_wait_focus(&lookup, None).await.unwrap();
        assert_eq!((check.request, check.wait), expected, "{what}");
        assert!(capture.snapshot.observations.is_empty(), "{what}");
        assert_eq!(check.page.unwrap().resolution, PageWaitResolution::ReadOnce, "{what}");
        assert_eq!(native.query_count(), 5, "{what}: the page was read once, and not for the next command");
        assert_eq!(native.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_command_that_starts_between_the_two_looks_stops_the_page_read() {
    let row = awaiting_command(&page_wait(42, "PAGELATCH_EX", "7:1:4144"));
    let lookup = lookup(&row);
    let mut supplied = successful_replies(vec![row]);
    let checked = supplied[2].as_ref().unwrap()[0].clone();
    let [(_, handle), (_, start), (_, end)] = next_command();
    supplied[2] =
        Ok(vec![replace(&checked, &[("checked_sql_handle", handle), ("checked_begin", start), ("checked_end", end)])]);
    supplied.truncate(3);
    supplied.push(Ok(vec![context()]));
    let mut native = reader(supplied);
    let (capture, check) = native.read_page_wait_focus(&lookup, None).await.unwrap();
    assert_eq!(check.request, PageWaitRequestState::Changed);
    assert!(!check.permits_page_lookup(lookup.origin.as_origin().observed_at));
    assert!(capture.snapshot.observations[0].target.is_none());
    assert_eq!(native.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_request_between_commands_is_never_looked_up_on_another_replica_or_after_a_restart() {
    let row = awaiting_command(&page_wait(42, "PAGELATCH_EX", "7:1:4144"));
    let lookup = lookup(&row);
    for (what, change) in [
        ("another replica", ("replica_id", "a0b1c2d3-730d-4b83-8e49-d482241c7288")),
        ("a restart", ("physical_incarnation", "replacement")),
    ] {
        let moved = replace(&context(), &[(change.0, Val::Text(change.1.into()))]);
        let mut before = reader(vec![Ok(vec![moved.clone()])]);
        let error = before.read_page_wait_focus(&lookup, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{what}");
        assert_eq!(before.query_count(), 1, "{what}: the session number was never asked for");
        assert_eq!(before.close().await, SourceShutdown::Quiescent);

        let mut supplied = successful_replies(vec![row.clone()]);
        *supplied.last_mut().unwrap() = Ok(vec![moved]);
        let mut between = reader(supplied);
        let error = between.read_page_wait_focus(&lookup, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{what} between the reads");
        assert_eq!(between.close().await, SourceShutdown::Quiescent);
    }
}

/// Its place names the run of the server that it was seen in, and so does the request. If they name two, nobody knows which
/// one it was.
#[tokio::test]
async fn a_request_that_names_two_runs_of_its_server_gets_no_page() {
    let base = lookup(&page_wait(42, "PAGELATCH_EX", "7:1:4144"));
    let of_two_runs = lookup_with(&base, None, None, None, None, Some("another-run".into()));
    let mut owner = reader(vec![Ok(vec![context()])]);
    let error = owner.read_page_wait_focus(&of_two_runs, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(owner.query_count(), 1);
    assert_eq!(owner.close().await, SourceShutdown::Quiescent);
}
