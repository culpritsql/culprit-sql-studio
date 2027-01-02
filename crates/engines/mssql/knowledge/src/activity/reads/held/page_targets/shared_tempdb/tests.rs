use super::fixture::{on_a_server, replies, replies_about_a_server, resource, tempdb, tempdb_header, wait};
use super::*;
use crate::activity::reads::held::fixture::details;
use crate::activity::reads::held::page_targets::{
    context,
    fixture::{boxed_context, header, page_wait, participant},
};
use crate::activity::reads::held::{ActivityReader, IdentityDetail, ReadOptions};
use crate::instance::fixture::{epoch, metadata};
use crate::request_work::page_waits::{PageIndexOperations, PageTargetScope, PageWaitTargetKind};
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::{FakeRead, refusal};
use crate::session::{ReadError, ReadResult};
use crate::sql_parameter::SqlParameter;
use culprit_protocol::{CollectionBudget, SourceShutdown};

/// One statement that joins both views took up to 700 ms to compile while the processors were busy.
#[test]
fn the_facts_about_tempdb_come_from_one_view_at_a_time() {
    let asked = metadata_sql("@P1");
    for view in ["sys.databases", "sys.database_recovery_status"] {
        let asking: Vec<_> = asked.split(";\n").filter(|statement| statement.contains(view)).collect();
        assert!(matches!(asking.as_slice(), [one] if !one.contains("JOIN")), "{view}: {asking:?}");
    }
}

fn native_reader(replies: Vec<ReadResult<Vec<NativeRow>>>) -> ActivityReader<FakeRead> {
    ActivityReader::new(
        FakeRead::new(replies),
        ReadOptions { budget: CollectionBudget::default(), identity: IdentityDetail::Endpoint },
        "fixture.invalid".into(),
        1433,
    )
}

#[tokio::test]
async fn shared_tempdb_headers_keep_the_original_application_request_and_verify_the_selected_file_before_publication() {
    let resource = resource().await;
    let mut scripted = replies_about_a_server();
    scripted.extend([Ok(vec![metadata()]), Ok(vec![epoch(100)]), Ok(vec![boxed_context()]), Ok(vec![tempdb(Some(1))])]);
    let mut reader = native_reader(scripted);
    let captured = reader.capture_shared_tempdb_page_wait_targets(&resource).await.unwrap();
    assert_eq!(reader.query_count(), 11);
    assert_eq!(captured.collection_target(), CollectionTarget::Shared(resource.clone()));
    assert_eq!(captured.context.writable, Some(true), "the connected application has its own native role");
    assert_eq!(captured.database_writable(), None, "that role is not an independently scoped tempdb fact");
    assert!(
        matches!(captured.source_partition().unwrap(),SourcePartition::InstanceLocal{member:Some(member),epoch:Some(_)} if member==resource)
    );
    let row = &captured.snapshot.observations[0];
    let target = row.target.as_ref().unwrap();
    assert_eq!(row.request.key.session.id, "42");
    assert_eq!(row.request.database.as_deref(), Some("shop"));
    assert_eq!(target.header.database_id, 2);
    assert_eq!(target.kind, PageWaitTargetKind::Pfs);
    assert!(target.object.is_none());
    assert!(matches!(target.scope, PageTargetScope::SharedResource { .. }));
    assert!(matches!(row.index_operations, Some(PageIndexOperations::Unavailable)));
    assert!(reader.session().calls.iter().filter(|call| call.sql.contains("FROM sys.dm_db_page_info(2,")).count() == 2);
    assert!(!reader.session().calls.iter().any(|call| call.sql.contains("FROM sys.dm_db_page_info(DB_ID()")));
    assert!(!reader.session().calls.iter().any(|call| call.sql.contains("sys.dm_db_index_operational_stats")));
    assert!(reader.verify_page_wait_context(&captured.guard).await.unwrap());
    assert_eq!(reader.query_count(), 12);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(reader.session().closed, 1);
}

#[tokio::test]
async fn another_native_member_cannot_authorize_a_tempdb_read_from_the_configured_route() {
    let mut resource = resource().await;
    resource.native.id = "other-instance".into();
    let mut reader = native_reader(vec![Ok(vec![metadata()]), Ok(vec![epoch(100)]), Ok(vec![boxed_context()])]);
    let error = reader.capture_shared_tempdb_page_wait_targets(&resource).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(reader.query_count(), 3);
    assert!(!reader.session().calls.iter().any(|call| call.sql.contains("tempdb.sys")));
}

#[tokio::test]
async fn a_server_that_refuses_its_start_time_lacks_a_right_for_its_tempdb_pages() {
    let (resource, refused) = (resource().await, || Err(refusal(ErrorCode::PermissionDenied, 300)));
    let without = || native_reader(vec![Ok(vec![metadata()]), refused(), Ok(vec![boxed_context()])]);
    let says_the_right = |error: Error| {
        assert_eq!(error.code, ErrorCode::PermissionDenied);
        assert!(error.message.contains("GRANT VIEW SERVER PERFORMANCE STATE"), "{}", error.message);
    };
    let mut reader = without();
    says_the_right(reader.capture_shared_tempdb_page_wait_targets(&resource).await.err().unwrap());
    assert_eq!(reader.query_count(), 3);
    // Whoever asks about one wait also names the run of the server. That it can't be compared doesn't make it another one.
    let run = SourcePartition::InstanceLocal { member: Some(resource.clone()), epoch: Some("this run".into()) };
    let mut reader = without();
    says_the_right(context::initial_shared_focus(&mut reader, &resource, &run).await.err().unwrap());
    assert_eq!(reader.query_count(), 3);
    // The right can also go while the read runs.
    let mut scripted = replies_about_a_server();
    scripted[11] = refused();
    says_the_right(native_reader(scripted).capture_shared_tempdb_page_wait_targets(&resource).await.err().unwrap());
}

#[tokio::test]
async fn tempdb_database_recreation_and_file_replacement_cannot_pass_the_existing_source_guard() {
    let resource = resource().await;
    for field in ["tempdb_created_without_offset", "tempdb_database_guid", "tempdb_recovery_fork_guid"] {
        let mut scripted = replies_about_a_server();
        let value =
            if field == "tempdb_created_without_offset" { "2020-01-01T04:01:00" } else { "replaced-native-identity" };
        scripted[13] = Ok(vec![replace(&tempdb(None), &[(field, Val::Text(value.into()))])]);
        let mut reader = native_reader(scripted);
        let error = reader.capture_shared_tempdb_page_wait_targets(&resource).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{field}");
        assert_eq!(reader.query_count(), 11);
    }
    let mut scripted = replies_about_a_server();
    scripted.extend([
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![boxed_context()]),
        Ok(vec![replace(&tempdb(Some(1)), &[("file_guid", Val::Text("replaced-file".into()))])]),
    ]);
    let mut reader = native_reader(scripted);
    let captured = reader.capture_shared_tempdb_page_wait_targets(&resource).await.unwrap();
    assert!(!reader.verify_page_wait_context(&captured.guard).await.unwrap());
}

#[tokio::test]
async fn shared_permission_gaps_keep_observed_waits_without_running_a_header_function() {
    let resource = resource().await;
    let denied = replace(&tempdb(None), &[("tempdb_page_permission", Val::Int(0))]);
    let mut reader = native_reader(vec![
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![boxed_context()]),
        Ok(vec![denied]),
        Ok(vec![on_a_server(&wait())]),
        Ok(vec![details(0, "INSERT dbo.work VALUES(1)")]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![boxed_context()]),
    ]);
    let captured = reader.capture_shared_tempdb_page_wait_targets(&resource).await.unwrap();
    assert_eq!(captured.snapshot.observations[0].resolution, PageWaitResolution::PermissionDenied);
    assert!(captured.snapshot.observations[0].target.is_none());
    assert!(reader.session().calls.iter().all(|call| !call.sql.contains("FROM sys.dm_db_page_info")));
    assert_eq!(reader.query_count(), 7, "nobody asks again for facts that weren't there");
}

#[tokio::test]
async fn missing_tempdb_database_identity_keeps_the_application_wait_without_reading_headers() {
    let resource = resource().await;
    for field in ["tempdb_created_without_offset", "tempdb_database_guid", "tempdb_recovery_fork_guid"] {
        let missing = replace(&tempdb(None), &[(field, Val::Null)]);
        let mut reader = native_reader(vec![
            Ok(vec![metadata()]),
            Ok(vec![epoch(100)]),
            Ok(vec![boxed_context()]),
            Ok(vec![missing]),
            Ok(vec![on_a_server(&wait())]),
            Ok(vec![details(0, "INSERT dbo.work VALUES(1)")]),
            Ok(vec![metadata()]),
            Ok(vec![epoch(100)]),
            Ok(vec![boxed_context()]),
        ]);
        let captured = reader.capture_shared_tempdb_page_wait_targets(&resource).await;
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        let captured = captured.unwrap();
        let row = &captured.snapshot.observations[0];
        assert_eq!(row.request.database.as_deref(), Some("shop"), "{field}");
        assert_eq!(row.resolution, PageWaitResolution::UnverifiedSource, "{field}");
        assert!(row.target.is_none(), "{field}");
        assert!(reader.session().calls.iter().all(|call| !call.sql.contains("FROM sys.dm_db_page_info")), "{field}");
        assert_eq!(reader.query_count(), 7, "{field}");
    }
}

#[tokio::test]
async fn missing_tempdb_file_identity_cannot_map_a_page_or_verify_a_previously_mapped_file() {
    let resource = resource().await;
    for missing_at in [vec![6], vec![8], vec![6, 8]] {
        let mut scripted = replies_about_a_server();
        for index in missing_at {
            scripted[index] = Ok(vec![replace(&tempdb_header(0), &[("file_guid", Val::Null)])]);
        }
        let mut reader = native_reader(scripted);
        let captured = reader.capture_shared_tempdb_page_wait_targets(&resource).await;
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        let captured = captured.unwrap();
        let row = &captured.snapshot.observations[0];
        assert_eq!(row.request.database.as_deref(), Some("shop"));
        assert_eq!(row.resolution, PageWaitResolution::UnverifiedSource);
        assert!(row.target.is_none());
        assert_eq!(reader.query_count(), 11);
    }
    let mut scripted = replies_about_a_server();
    scripted.extend([
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![boxed_context()]),
        Ok(vec![replace(&tempdb(Some(1)), &[("file_guid", Val::Null)])]),
    ]);
    let mut reader = native_reader(scripted);
    let captured = reader.capture_shared_tempdb_page_wait_targets(&resource).await.unwrap();
    let verified = reader.verify_page_wait_context(&captured.guard).await;
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert!(captured.snapshot.observations[0].target.is_some());
    assert!(!verified.unwrap());
    assert_eq!(reader.query_count(), 12);
}

#[tokio::test]
async fn a_cancelled_shared_header_read_stops_followup_and_unconfirmed_shutdown_is_not_quiet() {
    let resource = resource().await;
    let mut scripted = replies_about_a_server();
    scripted[6] = Err(ReadError::Stopped(CollectionStop::Cancelled));
    let mut reader = native_reader(scripted);
    reader.fixture_session_mut().shutdown = SourceShutdown::Unconfirmed;
    let error = reader.capture_shared_tempdb_page_wait_targets(&resource).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
    assert_eq!(reader.query_count(), 7);
    assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(reader.session().closed, 1);
}

#[tokio::test]
async fn one_scan_population_can_preserve_app_pages_and_shared_tempdb_pages_without_duplicate_header_roundtrips() {
    let app = replace(&page_wait(43, "PAGELATCH_EX", "7:1:4145"), &[("edition", Val::Int(3)), ("major", Val::Int(16))]);
    let mut scripted = replies();
    scripted[4] = Ok(vec![wait(), app.clone()]);
    scripted[5] = Ok(vec![participant(0, &wait()), participant(1, &app)]);
    scripted[6] = Ok(vec![tempdb_header(0), header(0, 4145)]);
    scripted[7] = Ok(vec![details(0, "INSERT dbo.work VALUES(1)")]);
    scripted[8] = Ok(vec![tempdb_header(0), header(0, 4145)]);
    scripted[9] = Ok(vec![participant(0, &wait()), participant(1, &app)]);
    let mut reader = native_reader(scripted);
    let captured = reader.capture_scan_page_wait_targets(true).await.unwrap();
    assert!(matches!(captured.collection_target(), CollectionTarget::Database(_)));
    assert_eq!(captured.snapshot.observations.len(), 2);
    assert!(matches!(
        captured.snapshot.observations[0].target.as_ref().unwrap().scope,
        PageTargetScope::SharedResource { .. }
    ));
    assert!(matches!(
        captured.snapshot.observations[1].target.as_ref().unwrap().scope,
        PageTargetScope::RequestDatabase
    ));
    let texts = crate::statement_texts::query();
    let scans = reader.session().calls.iter().filter(|call| call.sql != texts);
    assert_eq!(scans.filter(|call| call.sql.contains("FROM sys.dm_exec_requests r")).count(), 1);
    let headers =
        reader.session().calls.iter().filter(|call| call.sql.contains("FROM sys.dm_db_page_info")).collect::<Vec<_>>();
    assert_eq!(headers.len(), 2);
    for call in headers {
        assert!(call.sql.contains("sys.dm_db_page_info(DB_ID()"));
        assert!(call.sql.contains("sys.dm_db_page_info(2,"));
        assert!(call.sql.contains("LEFT JOIN tempdb.sys.all_objects"));
        let asked = ["    7    1       4145", "    2    1       4144"].map(|page| SqlParameter::Text(page.into()));
        assert_eq!(call.parameters, asked, "each database has a parameter of its own");
        assert!(call.limit <= 8);
    }
    assert_eq!(reader.query_count(), 11);
}

#[tokio::test]
async fn an_explicit_shared_focus_keeps_its_original_request_and_never_discovers_another_waiter() {
    let original = crate::activity::reads::held::page_targets::fixture::page_wait(42, "PAGELATCH_EX", "2:1:4144");
    let mut authority = native_reader(vec![Ok(vec![metadata()]), Ok(vec![epoch(100)]), Ok(vec![boxed_context()])]);
    let native = crate::activity::reads::held::database_context::initial(&mut authority).await.unwrap();
    let original_context = native.capture_context().unwrap();
    let lookup = crate::request_work::page_waits::capture::fixture::lookup_with(
        &crate::request_work::page_waits::capture::fixture::lookup(&original),
        Some(original_context.database.into()),
        Some(native.source_partition().unwrap()),
        None,
        None,
        Some(original_context.epoch.unwrap()),
    );
    let resource = resource().await;
    let partition = SourcePartition::InstanceLocal {
        member: Some(resource.clone()),
        epoch: Some(native.instance.as_ref().unwrap().capture_epoch().unwrap()),
    };
    let mut reader = native_reader(replies());
    let (capture, check) = reader.read_page_wait_focus(&lookup, Some((&resource, &partition))).await.unwrap();
    assert!(check.permits_page_lookup(lookup.origin.as_origin().observed_at));
    assert_eq!(capture.snapshot.observations.len(), 1);
    assert!(matches!(
        capture.snapshot.observations[0].target.as_ref().unwrap().scope,
        PageTargetScope::SharedResource { .. }
    ));
    assert!(reader.session().calls[4].sql.contains("r.session_id=@P2 AND r.request_id=@P3"));
    assert!(!reader.session().calls[4].sql.contains("sys.dm_os_waiting_tasks"));
    assert_eq!(reader.query_count(), 11);
}

#[tokio::test]
async fn stale_shared_execution_generation_refuses_before_tempdb_metadata_activity_or_headers() {
    let original = crate::activity::reads::held::page_targets::fixture::page_wait(42, "PAGELATCH_EX", "2:1:4144");
    let mut authority = native_reader(vec![Ok(vec![metadata()]), Ok(vec![epoch(100)]), Ok(vec![boxed_context()])]);
    let native = crate::activity::reads::held::database_context::initial(&mut authority).await.unwrap();
    let current = native.capture_context().unwrap();
    let lookup = crate::request_work::page_waits::capture::fixture::lookup_with(
        &crate::request_work::page_waits::capture::fixture::lookup(&original),
        Some(current.database.into()),
        Some(native.source_partition().unwrap()),
        None,
        None,
        Some(current.epoch.unwrap()),
    );
    let resource = resource().await;
    for stale_member in [false, true] {
        let mut member = resource.clone();
        if stale_member {
            member.native.id = "other-native-instance".into();
        }
        let expected = SourcePartition::InstanceLocal {
            member: Some(member),
            epoch: Some("stale-measured-native-generation".into()),
        };
        let mut reader = native_reader(vec![Ok(vec![metadata()]), Ok(vec![epoch(100)]), Ok(vec![boxed_context()])]);
        let error = reader.read_page_wait_focus(&lookup, Some((&resource, &expected))).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert_eq!(reader.query_count(), 3);
        assert!(!reader.session().calls.iter().any(|call| call.sql.contains("tempdb.")
            || call.sql.contains("FROM sys.dm_exec_requests r")
            || call.sql.contains("sys.dm_db_page_info(")));
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_shared_subject_is_not_permission_to_inspect_other_foreign_databases() {
    let resource = resource().await;
    let foreign =
        replace(&page_wait(42, "PAGELATCH_EX", "3:1:4144"), &[("edition", Val::Int(3)), ("major", Val::Int(16))]);
    let mut reader = native_reader(vec![
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![boxed_context()]),
        Ok(vec![tempdb(None)]),
        Ok(vec![on_a_server(&foreign)]),
        Ok(vec![details(0, "INSERT dbo.work VALUES(1)")]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![boxed_context()]),
        Ok(vec![tempdb(None)]),
    ]);
    let captured = reader.capture_shared_tempdb_page_wait_targets(&resource).await.unwrap();
    assert_eq!(captured.snapshot.observations[0].resolution, PageWaitResolution::OutsideDatabase);
    assert!(captured.snapshot.observations[0].target.is_none());
    assert!(reader.session().calls.iter().all(|call| !call.sql.contains("FROM sys.dm_db_page_info")));
}

#[tokio::test]
async fn native_process_changes_and_total_query_exhaustion_never_publish_a_shared_target() {
    let resource = resource().await;
    let mut scripted = replies_about_a_server();
    scripted[11] = Ok(vec![epoch(101)]);
    let mut reader = native_reader(scripted);
    let error = reader.capture_shared_tempdb_page_wait_targets(&resource).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(reader.query_count(), 11);

    let mut reader = native_reader(replies_about_a_server());
    reader = reader.map_fixture_session(|session| session.with_query_limit(10));
    let error = reader.capture_shared_tempdb_page_wait_targets(&resource).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
    assert_eq!(reader.query_count(), 10);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn unavailable_shared_proof_does_not_remove_readable_application_pages_from_a_combined_scan() {
    let app = replace(&page_wait(43, "PAGELATCH_EX", "7:1:4145"), &[("edition", Val::Int(3)), ("major", Val::Int(16))]);
    let denied = replace(&tempdb(None), &[("tempdb_page_permission", Val::Int(0))]);
    let mut scripted = replies();
    scripted[3] = Ok(vec![denied]);
    scripted[4] = Ok(vec![wait(), app.clone()]);
    scripted[5] = Ok(vec![participant(0, &app)]);
    scripted[6] = Ok(vec![header(0, 4145)]);
    scripted[7] = Ok(vec![details(0, "INSERT dbo.work VALUES(1)")]);
    scripted[8] = Ok(vec![header(0, 4145)]);
    scripted[9] = Ok(vec![participant(0, &app)]);
    scripted.truncate(13);
    let mut reader = native_reader(scripted);
    let captured = reader.capture_scan_page_wait_targets(true).await.unwrap();
    assert_eq!(captured.snapshot.observations.len(), 2);
    assert_eq!(captured.snapshot.observations[0].resolution, PageWaitResolution::PermissionDenied);
    assert!(captured.snapshot.observations[0].target.is_none());
    assert!(matches!(
        captured.snapshot.observations[1].target.as_ref().unwrap().scope,
        PageTargetScope::RequestDatabase
    ));
    assert!(!reader.session().calls.iter().any(|call| call.sql.contains("FROM sys.dm_db_page_info(2,")));
}

#[tokio::test]
async fn an_azure_database_route_does_not_invent_a_tempdb_instance_from_a_replica_or_database_id() {
    let resource = resource().await;
    let mut reader = crate::activity::reads::held::page_targets::fixture::reader(vec![Ok(vec![
        crate::activity::reads::held::page_targets::fixture::context(),
    ])]);
    let error = reader.capture_shared_tempdb_page_wait_targets(&resource).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::Unsupported);
    assert_eq!(reader.query_count(), 1);
    assert!(
        !reader
            .session()
            .calls
            .iter()
            .any(|call| call.sql.contains("tempdb.sys") || call.sql.contains("FROM sys.dm_db_page_info"))
    );
}

#[tokio::test]
async fn managed_instance_product_version_twelve_uses_observed_function_support_for_shared_and_application_pages() {
    let platform = replace(&metadata(), &[("edition", Val::Int(8)), ("major", Val::Text("12".into()))]);
    let context = replace(&boxed_context(), &[("edition", Val::Int(8)), ("major", Val::Int(12))]);
    let waiting = replace(&wait(), &[("edition", Val::Int(8)), ("major", Val::Int(12))]);
    let mut supplied = replies_about_a_server();
    for index in [0, 10] {
        supplied[index] = Ok(vec![platform.clone()]);
    }
    for index in [2, 12] {
        supplied[index] = Ok(vec![context.clone()]);
    }
    supplied[4] = Ok(vec![on_a_server(&waiting)]);
    for index in [5, 9] {
        supplied[index] = Ok(vec![participant(0, &waiting)]);
    }
    let resource = resource().await;
    let mut native = native_reader(supplied);
    let captured = native.capture_shared_tempdb_page_wait_targets(&resource).await.unwrap();
    assert_eq!(captured.snapshot.observations[0].target.as_ref().unwrap().kind, PageWaitTargetKind::Pfs);
    assert!(matches!(captured.collection_target(), CollectionTarget::Shared(_)));
    assert_eq!(native.query_count(), 11);

    let waiting =
        replace(&page_wait(42, "PAGELATCH_EX", "7:1:4144"), &[("edition", Val::Int(8)), ("major", Val::Int(12))]);
    let mut native = native_reader(vec![
        Ok(vec![platform.clone()]),
        Ok(vec![epoch(100)]),
        Ok(vec![context.clone()]),
        Ok(vec![waiting.clone()]),
        Ok(vec![participant(0, &waiting)]),
        Ok(vec![header(0, 4144)]),
        Ok(vec![details(0, "INSERT dbo.orders VALUES(1)")]),
        Ok(vec![header(0, 4144)]),
        Ok(vec![participant(0, &waiting)]),
        Ok(vec![platform]),
        Ok(vec![epoch(100)]),
        Ok(vec![context]),
    ]);
    let captured = native.capture_page_wait_targets().await.unwrap();
    assert!(matches!(
        captured.snapshot.observations[0].target.as_ref().unwrap().scope,
        PageTargetScope::RequestDatabase
    ));
    assert_eq!(native.query_count(), 10);
}

#[tokio::test]
async fn unsupported_boxed_versions_or_missing_native_functions_never_start_shared_tempdb_work() {
    let resource = resource().await;
    for (edition, major, available) in [(3, 14, true), (8, 12, false), (3, 16, false)] {
        let platform = replace(&metadata(), &[("edition", Val::Int(edition)), ("major", Val::Text(major.to_string()))]);
        let context = replace(
            &boxed_context(),
            &[
                ("edition", Val::Int(edition)),
                ("major", Val::Int(major)),
                ("page_info_available", Val::Int(i64::from(available))),
            ],
        );
        let mut native = native_reader(vec![Ok(vec![platform]), Ok(vec![epoch(100)]), Ok(vec![context])]);
        let error = native.capture_shared_tempdb_page_wait_targets(&resource).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::Unsupported);
        assert_eq!(native.query_count(), 3);
        assert!(
            native
                .session()
                .calls
                .iter()
                .all(|call| !call.sql.contains("FROM tempdb.") && !call.sql.contains("FROM sys.dm_db_page_info"))
        );
    }
}
