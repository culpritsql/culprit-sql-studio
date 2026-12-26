use super::fixture::{epoch_fields, row};
use super::*;
use crate::ID;
use crate::activity::reads::held::{IdentityDetail, ReadOptions};
use crate::activity::reads::visibility::MISSING_RIGHT_ERRORS;
use crate::instance::fixture::{epoch, metadata, metadata_of};
use crate::row::{Val, replace};
use crate::session::ReadError;
use crate::session::scripted::{FakeRead, refusal};
use culprit_model::{DatabaseIdentity, ErrorCode};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionTarget};

fn reader(
    replies: Vec<crate::session::ReadResult<Vec<NativeRow>>>,
    identity: IdentityDetail,
) -> ActivityReader<FakeRead> {
    ActivityReader::new(
        FakeRead::new(replies),
        ReadOptions { budget: CollectionBudget::default(), identity },
        "fixture.invalid".into(),
        1433,
    )
}

#[tokio::test]
async fn boxed_authority_reuses_single_native_platform_and_process_projection_without_azure_views() {
    let mut reader =
        reader(vec![Ok(vec![metadata()]), Ok(vec![epoch(100)]), Ok(vec![row(3)])], IdentityDetail::Endpoint);
    let authority = initial(&mut reader).await.unwrap();
    assert!(authority.is_qualified());
    let context = authority.capture_context().unwrap();
    assert!(context.database.incarnation.is_none(), "local native GUID is not a global database namespace");
    let other_host = DatabaseIdentity::server(ID, "shop", "another-host.invalid", 1433, None);
    assert_ne!(
        CollectionTarget::from(context.database.clone()).telemetry_id().unwrap(),
        CollectionTarget::from(other_host).telemetry_id().unwrap()
    );
    assert!(context.epoch.is_some());
    assert_eq!(context.at, "2020-01-01T06:00:00.000000000Z");
    let identity = authority.native_identity().unwrap();
    assert_eq!(identity.qualifiers["recovery_fork_guid"], "native-recovery-fork");
    assert_eq!(reader.query_count(), 3);
    assert!(reader.session().calls.iter().all(|call| !call.sql.contains("sys.dm_user_db_resource_governance")
        && !call.sql.contains("FROM sys.dm_exec_requests")
        && !call.sql.contains("JOIN sys.dm_exec_requests")
        && !call.sql.contains("sys.dm_db_page_info")));
    assert!(reader.session().calls[2].sql.contains(crate::activity::reads::held::page_server_reads::CAPABILITY));
    assert!(reader.session().calls[2].sql.contains("LEFT JOIN sys.database_recovery_status"));
}

#[tokio::test]
async fn azure_context_reads_its_bounded_guarded_process_epoch_without_the_boxed_recovery_catalog() {
    let platform = crate::instance::fixture::azure_metadata();
    let mut reader = reader(vec![Ok(vec![platform]), Ok(vec![row(5)]), Ok(vec![row(5)])], IdentityDetail::Endpoint);
    let initial = initial(&mut reader).await.unwrap();
    assert!(initial.is_qualified());
    assert!(initial.instance.is_none());
    let final_context = recheck(&mut reader, &initial).await.unwrap();
    assert!(initial.same_source(&final_context));
    assert_eq!(reader.query_count(), 3, "two initial phases and one known-Azure recheck");
    assert!(reader.session().calls.iter().all(|call| !call.sql.contains("sys.database_recovery_status")));
    assert!(reader.session().calls[1].sql.contains("sys.dm_user_db_resource_governance"));
    assert!(reader.session().calls[1].sql.contains("FROM sys.dm_os_sys_info OPTION(MAXDOP 1)"));
    assert!(reader.session().calls[1].sql.contains("HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','VIEW DATABASE STATE')=1"));
    assert!(
        reader.session().calls[1]
            .sql
            .contains("HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','VIEW DATABASE PERFORMANCE STATE')=1")
    );
    assert!(reader.session().calls[1].sql.contains("IS_SRVROLEMEMBER('##MS_ServerStateReader##')=1"));
    let guard = format!("ERROR_NUMBER() NOT IN({MISSING_RIGHT_ERRORS}) THROW");
    assert!(reader.session().calls[1].sql.contains(&guard));
    assert_eq!(initial.source_instance().unwrap().native.id, "91487244-730d-4b83-8e49-d482241c7288");
}

#[tokio::test]
async fn azure_null_process_id_qualifies_epoch_from_sys_info_startup_ticks_and_rejects_zero_pid() {
    let azure_null_pid = replace(&row(5), &[("local_process_id", Val::Null)]);
    let mut owner =
        reader(vec![Ok(vec![azure_null_pid.clone()]), Ok(vec![azure_null_pid])], IdentityDetail::AzureDatabase);
    let before = initial(&mut owner).await.unwrap();
    let after = recheck(&mut owner, &before).await.unwrap();
    assert!(before.is_qualified());
    assert!(before.same_source(&after));
    assert!(before.capture_context().unwrap().epoch.is_some());
    assert!(before.source_partition().unwrap().is_qualified());
    assert_eq!(owner.query_count(), 2);

    let zero_pid = replace(&row(5), &[("local_process_id", Val::Int(0))]);
    let mut invalid = reader(vec![Ok(vec![zero_pid])], IdentityDetail::AzureDatabase);
    let error = initial(&mut invalid).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
}

#[tokio::test]
async fn missing_or_masked_azure_member_process_and_role_facts_do_not_gain_authority_from_equal_unknowns() {
    for changes in [
        vec![("replica_id", Val::Null)],
        epoch_fields(false),
        vec![("local_started_ticks", Val::Null)],
        vec![("updateability", Val::Null)],
    ] {
        let unqualified = replace(&row(5), &changes);
        let mut owner =
            reader(vec![Ok(vec![unqualified.clone()]), Ok(vec![unqualified])], IdentityDetail::AzureDatabase);
        let before = initial(&mut owner).await.unwrap();
        let after = recheck(&mut owner, &before).await.unwrap();
        assert!(!before.is_qualified());
        assert!(!before.same_source(&after));
        assert!(before.capture_context().unwrap().epoch.is_none());
        assert!(!before.source_partition().unwrap().is_qualified());
        assert_eq!(owner.query_count(), 2);
    }
}

/// Azure reports version 12 for both of its services, so there the edition answers.
#[tokio::test]
async fn a_poll_asks_a_server_to_keep_its_memory_only_where_it_knows_the_hint() {
    for (edition, major, known) in [(3, 14, false), (3, 15, true), (2, 17, true), (8, 12, true), (5, 12, true)] {
        let own = [("major", Val::Int(major)), ("server_version", Val::Text(format!("{major}.0.1000.1")))];
        let row = replace(&row(edition), &own);
        let (replies, identity) = if edition == 5 {
            (vec![Ok(vec![row])], IdentityDetail::AzureDatabase)
        } else {
            let platform = replace(&metadata_of(edition), &[("major", Val::Text(major.to_string()))]);
            (vec![Ok(vec![platform]), Ok(vec![epoch(100)]), Ok(vec![row])], IdentityDetail::Endpoint)
        };
        let mut reader = reader(replies, identity);
        assert!(!reader.fixture_request_fields().memory_hint, "nothing is known about the server yet");
        initial(&mut reader).await.unwrap();
        assert_eq!(reader.fixture_request_fields().memory_hint, known, "edition {edition}, version {major}");
    }
}

/// SQL Server runs nothing of a statement with a hint that it doesn't know. Without this way back a poll would never
/// show anything on such a server.
#[tokio::test]
async fn a_server_that_refuses_the_hint_is_asked_once_more_without_it() {
    let refused = |number| Err(refusal(ErrorCode::QueryFailed, number));
    let seen = || Ok(vec![row(5)]);
    let mut poll = reader(vec![seen(), refused(10715), seen()], IdentityDetail::AzureDatabase);
    initial(&mut poll).await.unwrap();
    poll.observe_census_baseline().await.unwrap();
    let [_, first, second] = poll.session().calls.as_slice() else { panic!("{}", poll.query_count()) };
    assert!(first.sql.contains(crate::activity::MEMORY_HINT));
    assert_eq!(second.sql, first.sql.replace(crate::activity::MEMORY_HINT, ""));
    assert_eq!(second.parameters, first.parameters);

    for refusals in [vec![208], vec![1222], vec![10715, 10715]] {
        let sent = 1 + refusals.len() as u32;
        let replies = std::iter::once(seen()).chain(refusals.into_iter().map(refused)).collect();
        let mut poll = reader(replies, IdentityDetail::AzureDatabase);
        initial(&mut poll).await.unwrap();
        assert!(poll.observe_census_baseline().await.is_err());
        assert_eq!(poll.query_count(), sent, "nothing else is asked again");
    }
}

/// SQL Server documents no ReplicaID outside Hyperscale. These rows are written from its documentation.
fn without_replica_id(tier: Val, role: &str, started: i64) -> NativeRow {
    replace(
        &row(5),
        &[
            ("replica_id", Val::Null),
            ("database_edition", tier),
            ("updateability", Val::Text(role.into())),
            ("local_started_ticks", Val::Int(started)),
        ],
    )
}

async fn azure(row: NativeRow) -> Context {
    initial(&mut reader(vec![Ok(vec![row])], IdentityDetail::AzureDatabase)).await.unwrap()
}

#[tokio::test]
async fn a_database_without_replica_ids_is_followed_through_its_copy_and_the_start_of_its_process() {
    let general = || Val::Text("GeneralPurpose".into());
    let first = azure(without_replica_id(general(), "READ_WRITE", 100)).await;
    let later = azure(without_replica_id(general(), "READ_WRITE", 100)).await;
    assert!(first.is_qualified());
    assert!(first.same_source(&later));
    let member = first.source_instance().unwrap();
    assert_eq!((member.namespace.id.as_str(), member.native.id.as_str()), ("logical-guid", "READ_WRITE"));
    assert_eq!(first.source_partition().unwrap(), later.source_partition().unwrap());

    let scaled = azure(without_replica_id(Val::Text("BusinessCritical".into()), "READ_WRITE", 100)).await;
    assert!(scaled.is_qualified());
    assert!(!first.same_source(&scaled), "another tier runs elsewhere");
    let readable = azure(without_replica_id(general(), "READ_ONLY", 100)).await;
    assert_ne!(readable.source_instance(), first.source_instance());

    for tier in [Val::Text("Hyperscale".into()), Val::Text("another tier".into()), Val::Null] {
        let unknown = azure(without_replica_id(tier, "READ_WRITE", 100)).await;
        assert!(!unknown.is_qualified());
        assert!(unknown.source_instance().is_none());
    }
}

#[tokio::test]
async fn two_readable_copies_of_a_database_share_a_name_and_never_a_question() {
    use crate::activity::reads::held::participants::matches_owner;
    let premium = || Val::Text("Premium".into());
    let first = azure(without_replica_id(premium(), "READ_ONLY", 100)).await;
    let second = azure(without_replica_id(premium(), "READ_ONLY", 200)).await;
    assert_eq!(first.source_instance(), second.source_instance());
    assert_ne!(first.capture_context().unwrap().epoch, second.capture_context().unwrap().epoch);
    assert!(!first.same_source(&second));

    let (target, partition) =
        (CollectionTarget::from(first.activity.database.clone()), first.source_partition().unwrap());
    let actor = culprit_model::ActivityKey {
        session: culprit_model::NativeActivityIdentity { id: "42".into(), generation: "start".into() },
        request: None,
        transaction: None,
    };
    let focus = culprit_protocol::request_work::RequestOrigin {
        target: &target,
        partition: &partition,
        database_writable: Some(false),
        observed_at: &first.activity.at,
        actor: &actor,
        statement_identity: None,
        code: None,
    };
    let epoch = partition.native_epoch().unwrap();
    matches_owner(focus, epoch, &first).unwrap();
    let refused = matches_owner(focus, epoch, &second).unwrap_err();
    assert_eq!(CollectionStop::from_error(&refused), CollectionStop::SourceChanged);
}

#[tokio::test]
async fn current_tick_progress_does_not_change_the_native_process_epoch_but_regressed_ticks_are_invalid() {
    let before_row = row(5);
    let after_row = replace(&before_row, &[("local_now_ticks", Val::Int(2_000))]);
    let mut owner = reader(vec![Ok(vec![before_row]), Ok(vec![after_row])], IdentityDetail::AzureDatabase);
    let before = initial(&mut owner).await.unwrap();
    let after = recheck(&mut owner, &before).await.unwrap();
    assert!(before.same_source(&after));
    assert_eq!(before.capture_context().unwrap().epoch, after.capture_context().unwrap().epoch);
    let invalid = replace(&row(5), &[("local_now_ticks", Val::Int(99))]);
    let mut owner = reader(vec![Ok(vec![invalid])], IdentityDetail::AzureDatabase);
    let error = initial(&mut owner).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
}

#[tokio::test]
async fn absent_native_recovery_or_file_facts_do_not_fabricate_an_epoch() {
    for field in ["database_guid", "recovery_fork_guid", "database_file_guid"] {
        let mut reader = reader(
            vec![Ok(vec![metadata()]), Ok(vec![epoch(100)]), Ok(vec![replace(&row(3), &[(field, Val::Null)])])],
            IdentityDetail::Endpoint,
        );
        let context = initial(&mut reader).await.unwrap();
        assert!(!context.is_qualified(), "{field}");
        assert!(context.capture_context().unwrap().epoch.is_none());
        assert!(!context.same_source(&context), "None/None is never a qualified source epoch");
        assert_eq!(reader.query_count(), 3);
    }
}

#[tokio::test]
async fn recovery_or_process_changes_invalidate_the_same_file_and_database_number() {
    for change in ["fork", "database", "process"] {
        let next = match change {
            "fork" => replace(&row(3), &[("recovery_fork_guid", Val::Text("another fork".into()))]),
            "database" => replace(&row(3), &[("database_guid", Val::Text("another database".into()))]),
            _ => row(3),
        };
        let mut reader = reader(
            vec![
                Ok(vec![metadata()]),
                Ok(vec![epoch(100)]),
                Ok(vec![row(3)]),
                Ok(vec![metadata()]),
                Ok(vec![epoch(if change == "process" { 200 } else { 100 })]),
                Ok(vec![next]),
            ],
            IdentityDetail::Endpoint,
        );
        let first = initial(&mut reader).await.unwrap();
        let after = recheck(&mut reader, &first).await.unwrap();
        assert_eq!(first.database_id, after.database_id);
        assert_eq!(first.database_file_guid, after.database_file_guid);
        assert!(!first.same_source(&after), "{change}");
        assert_ne!(first.capture_context().unwrap().epoch, after.capture_context().unwrap().epoch);
        assert_eq!(reader.query_count(), 6);
    }
}

#[tokio::test]
async fn permission_gaps_stay_unqualified_but_terminal_native_failures_stop_before_more_sql() {
    let mut partial = reader(
        vec![Ok(vec![metadata()]), Err(refusal(ErrorCode::PermissionDenied, 300)), Ok(vec![row(3)])],
        IdentityDetail::Endpoint,
    );
    let authority = initial(&mut partial).await.unwrap();
    assert!(!authority.is_qualified());
    assert_eq!(authority.qualification_error.as_ref().map(|failure| failure.code()), Some(ErrorCode::PermissionDenied));
    assert!(authority.capture_context().unwrap().epoch.is_none());
    assert_eq!(partial.query_count(), 3);
    let mut terminal =
        reader(vec![Ok(vec![metadata()]), Err(ReadError::Stopped(CollectionStop::TimedOut))], IdentityDetail::Endpoint);
    assert!(initial(&mut terminal).await.is_err());
    assert_eq!(terminal.query_count(), 2);
}
