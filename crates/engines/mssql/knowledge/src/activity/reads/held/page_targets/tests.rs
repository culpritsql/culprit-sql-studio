use super::fixture::{
    CHECK_AFTER, FINAL_CONTEXT, HEADER_AFTER, HEADER_BEFORE, SQL_TEXT, boxed_context, context, header,
    healthy_resources, page_wait, participant, reader, reader_with_identity, successful_replies, without_object,
};
use super::*;
use crate::activity::reads::held::IdentityDetail;
use crate::activity::reads::held::fixture::details;
use crate::activity::reads::held::page_targets::{fields, sql, sql::PagesOf};
use crate::request_work::page_waits::PageTargetIdentityBasis;
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadError;
use crate::session::scripted::refusal;
use culprit_model::SourceState;
use culprit_protocol::SourceShutdown;

mod index_operations;
mod paired;
mod whole_server;

#[test]
fn a_login_without_the_right_to_see_tasks_misses_the_rows_of_tasks_and_no_other() {
    use crate::reads::{DeclaredRecipe, Hidden};
    let parts = declared::PageWaitTargets::RECIPE.parts.iter().filter(|part| part.rights == crate::rights::TASKS);
    let hides: Vec<_> = parts
        .flat_map(|part| part.hides)
        .filter_map(|hidden| if let Hidden::Rows(hides) = hidden { Some(hides) } else { None })
        .collect();
    let [hides] = hides.as_slice() else { panic!("one rule about rows") };
    let request = page_wait(42, "PAGELATCH_EX", "7:1:4144");
    assert!(!hides(&request) && !hides(&NativeRow::of(&[("session_id", Val::Int(42))])));
    assert!(hides(&replace(&request, &[("task_address", Val::Text("0000000000000042".into()))])));
}

#[tokio::test]
async fn boxed_native_recovery_and_file_context_qualify_local_mapping_without_a_guessed_incarnation() {
    let selected = replace(&boxed_context(), &[("database_file_create_lsn", Val::Null)]);
    let wait =
        replace(&page_wait(42, "PAGELATCH_EX", "7:1:4144"), &[("edition", Val::Int(3)), ("major", Val::Int(16))]);
    let participant = participant(0, &wait);
    let native_instance = crate::instance::fixture::metadata();
    let native_epoch = crate::instance::fixture::epoch(100);
    let native_header = replace(&header(0, 4144), &[("file_create_lsn", Val::Null)]);
    let replies = vec![
        Ok(vec![native_instance.clone()]),
        Ok(vec![native_epoch.clone()]),
        Ok(vec![selected.clone()]),
        Ok(vec![wait]),
        Ok(vec![participant.clone()]),
        Ok(vec![native_header.clone()]),
        Ok(vec![details(0, "SELECT 1")]),
        Ok(vec![native_header]),
        Ok(vec![participant]),
        // The last proof is one call.
        Ok(vec![native_instance]),
        Ok(vec![native_epoch]),
        Ok(vec![selected]),
    ];
    let mut reader = reader_with_identity(replies, IdentityDetail::Endpoint);
    let capture = reader.capture_page_wait_targets().await.unwrap();
    let target = capture.snapshot.observations[0].target.as_ref().unwrap();
    assert_eq!(
        capture.snapshot.observations[0].observed_address,
        Some(PageWaitAddress { database_id: 7, file_id: 1, page_id: 4144 })
    );
    assert_eq!(target.identity_basis, PageTargetIdentityBasis::LocalDatabaseFileEpoch);
    assert_eq!(target.database.id, "7");
    assert!(target.database.qualifiers.contains_key("instance_epoch"));
    assert_eq!(target.file.id, "native-file-guid");
    assert!(!target.file.qualifiers.contains_key("create_lsn"));
    assert!(!target.database.qualifiers.contains_key("database_file_create_lsn"));
    assert!(capture.context.epoch.is_some());
    assert!(capture.context.database.incarnation.is_none());
    assert_eq!(target.database.qualifiers["database_guid"], "native-database-guid");
    assert_eq!(target.database.qualifiers["recovery_fork_guid"], "native-recovery-fork");
    assert_eq!(reader.query_count(), 10);
}

#[tokio::test]
async fn denied_boxed_authority_preserves_waits_but_never_reads_headers_or_verifies_none_equals_none() {
    let selected = boxed_context();
    let wait =
        replace(&page_wait(42, "PAGELATCH_EX", "7:1:4144"), &[("edition", Val::Int(3)), ("major", Val::Int(16))]);
    let denied = || Err(refusal(ErrorCode::PermissionDenied, 300));
    let mut reader = reader_with_identity(
        vec![
            Ok(vec![crate::instance::fixture::metadata()]),
            denied(),
            Ok(vec![selected.clone()]),
            Ok(vec![wait]),
            Ok(vec![details(0, "SELECT 1")]),
            Ok(vec![crate::instance::fixture::metadata()]),
            denied(),
            Ok(vec![selected.clone()]),
            Ok(vec![crate::instance::fixture::metadata()]),
            denied(),
            Ok(vec![selected]),
        ],
        IdentityDetail::Endpoint,
    );
    let capture = reader.capture_page_wait_targets().await.unwrap();
    assert_eq!(capture.snapshot.observations[0].resolution, PageWaitResolution::PermissionDenied);
    assert!(capture.snapshot.observations[0].target.is_none());
    assert!(!reader.verify_page_wait_context(&capture.guard).await.unwrap());
    assert!(reader.session().calls.iter().all(|call| !call.sql.contains("FROM sys.dm_db_page_info")));
}

#[tokio::test]
async fn a_request_that_advances_keeps_its_original_wait_and_independently_qualified_current_header() {
    let row = page_wait(42, "PAGELATCH_EX", "7:1:4144");
    let checked = replace(&participant(0, &row), &[("checked_begin", Val::Int(2))]);
    let mut replies = successful_replies(vec![row]);
    replies[2] = Ok(vec![checked]);
    replies[SQL_TEXT] = Ok(vec![details(0, "SELECT 1")]);
    let mut reader = reader(replies);
    let capture = reader.capture_page_wait_targets().await.unwrap();
    let observation = &capture.snapshot.observations[0];
    assert_eq!(observation.resolution, PageWaitResolution::ObservedAtBothBounds);
    assert_eq!(observation.before_check.as_ref().unwrap().request, PageWaitRequestState::Changed);
    assert_eq!(observation.before_check.as_ref().unwrap().wait, PageWaitRelation::Unqualified);
    assert!(observation.target.is_some());
    assert!(observation.statement_identity.is_none());
    // The row that showed the wait names this statement, whatever the request runs now.
    assert!(matches!(&observation.request.statement, DefinitionPayload::Available { text, .. } if text == "SELECT ?"));
}
#[tokio::test]
async fn first_or_second_azure_pressure_deferral_stops_optional_work_without_more_sql_or_identity_probes() {
    for guard in [3, 6] {
        for (rows, stop) in [
            (vec![replace(&healthy_resources(), &[("avg_cpu_percent", Val::Float(80.0))])], CollectionStop::Pressure),
            (
                vec![replace(&healthy_resources(), &[("avg_instance_cpu_percent", Val::Null)])],
                CollectionStop::PressureUnavailable,
            ),
            (vec![], CollectionStop::PressureUnavailable),
        ] {
            let mut replies = successful_replies(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")]);
            replies[guard] = Ok(rows);
            let mut native = reader(replies);
            let error = native.capture_page_wait_targets().await.err().unwrap();
            assert_eq!(CollectionStop::from_error(&error), stop);
            assert_eq!(native.query_count(), guard as u32 + 1, "no SQL after a pressure deferral");
            assert_eq!(
                native.session().calls.iter().filter(|call| call.sql.contains("FROM sys.dm_db_page_info")).count(),
                usize::from(guard == 6)
            );
            assert_eq!(native.close().await, SourceShutdown::Quiescent);
            assert_eq!(native.session().closed, 1);
        }
    }
    let mut replies = successful_replies(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")]);
    replies[3] = Ok(vec![]);
    let mut native = reader(replies);
    let (snapshot, coverage) = crate::scan::areas::page_waits::collect_from(&mut native, false).await;
    assert!(snapshot.is_none());
    assert_eq!(coverage.outcomes()[0].state, SourceState::Unavailable);
    assert!(coverage.outcomes()[0].reason_text().unwrap().contains("resource sample"));
    assert_eq!(native.query_count(), 4);
    assert_eq!(native.session().closed, 1);
}
#[tokio::test]
async fn short_positive_waits_share_page_lookups_without_claiming_a_holder_or_fetching_plans() {
    let rows = vec![page_wait(42, "PAGELATCH_EX", "7:1:4144"), page_wait(43, "PAGEIOLATCH_SH", "7:1:4144")];
    let mut reader = reader(successful_replies(rows));
    let capture = reader.capture_page_wait_targets().await.unwrap();
    assert_eq!(reader.query_count(), 10);
    assert!(capture.snapshot.is_valid());
    assert_eq!(capture.snapshot.observations.len(), 2);
    for row in &capture.snapshot.observations {
        assert_eq!(row.resolution, PageWaitResolution::ObservedAtBothBounds);
        assert_eq!(row.observed_address, Some(PageWaitAddress { database_id: 7, file_id: 1, page_id: 4144 }));
        assert_eq!(row.target.as_ref().unwrap().kind, PageWaitTargetKind::IndexLeaf);
        assert_eq!(row.target.as_ref().unwrap().object.as_ref().unwrap().index_name.as_deref(), Some("PK_orders"));
        assert_eq!(row.target.as_ref().unwrap().header.partition_id.as_deref(), Some("9007199254740993"));
        assert!(row.statement_identity.is_some());
        assert!(row.plan_identity.is_some());
        assert_eq!(row.request.client.as_ref().unwrap().application.as_deref(), Some("app"));
        assert_eq!(row.request.elapsed_ms, Some(culprit_model::Counter::new(1)));
    }
    assert_eq!(capture.snapshot.observations[0].resource.kind, WaitResourceKind::MemoryPage);
    assert_eq!(capture.snapshot.observations[1].resource.kind, WaitResourceKind::PageIo);
    assert!(!format!("{:?}", capture.snapshot).contains("private-page-canary"));
    for index in [HEADER_BEFORE, HEADER_AFTER] {
        assert_eq!(reader.session().calls[index].limit, 1);
        assert!(reader.session().calls[index].sql.contains("'LIMITED'"));
    }
    for call in &reader.session().calls {
        assert!(call.sql.contains("/* culprit */"));
        assert!(!call.sql.contains("ORDER BY") || call.sql.contains("sys.dm_db_resource_stats"));
        for forbidden in [
            "DBCC",
            "dm_db_database_page_allocations",
            "dm_os_buffer_descriptors",
            "dm_exec_query_plan",
            "GROUP BY",
            "database_recovery_status",
        ] {
            assert!(!call.sql.contains(forbidden), "{forbidden}");
        }
    }
    assert!(reader.session().calls[1].sql.contains("r.database_id=DB_ID()"));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(reader.session().closed, 1);
}

#[tokio::test]
async fn native_header_changes_and_object_reuse_withhold_mapping_but_not_the_original_wait() {
    for (column, value) in [
        ("alloc_unit_id", Val::Int(123)),
        ("partition_id", Val::Int(123)),
        ("file_guid", Val::Text("replacement-file".into())),
        ("file_create_lsn", Val::Text("123".into())),
        ("object_modified_without_offset", Val::Text("2020-01-01T05:00:00".into())),
        ("page_type", Val::Int(2)),
    ] {
        let mut replies = successful_replies(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")]);
        replies[HEADER_AFTER] = Ok(vec![replace(&header(0, 4144), &[(column, value)])]);
        let capture = reader(replies).capture_page_wait_targets().await.unwrap();
        let row = &capture.snapshot.observations[0];
        assert_eq!(row.resolution, PageWaitResolution::ChangedMetadata, "{column}");
        assert!(row.target.is_none());
        assert!(row.statement_identity.is_some(), "page metadata changes do not erase checked request identity");
        assert_eq!(row.after_check.as_ref().unwrap().request, PageWaitRequestState::SameStatement);
        assert_eq!(row.request.wait.as_ref().unwrap().native_type.as_deref(), Some("PAGELATCH_EX"));
        assert!(capture.snapshot.is_valid());
    }
}

#[tokio::test]
async fn legitimate_page_writes_do_not_turn_lsn_or_next_links_into_identity_guards() {
    let mut replies = successful_replies(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")]);
    replies[HEADER_AFTER] = Ok(vec![replace(
        &header(0, 4144),
        &[("page_lsn", Val::Text("00000002:00000003:0004".into())), ("next_page_page_id", Val::Int(5000))],
    )]);
    let capture = reader(replies).capture_page_wait_targets().await.unwrap();
    let row = &capture.snapshot.observations[0];
    assert_eq!(row.resolution, PageWaitResolution::ObservedAtBothBounds);
    assert_eq!(row.target.as_ref().unwrap().header.next_page_id, Some(5000));
}

#[tokio::test]
async fn recycled_requests_or_plan_drift_do_not_receive_an_unqualified_statement_or_plan_link() {
    for (column, value) in [
        ("checked_session_id", Val::Null),
        ("checked_session_generation", Val::Text("2020-01-01T07:01:00".into())),
        ("checked_request_generation", Val::Text("2020-01-01T07:59:00".into())),
        ("checked_begin", Val::Int(2)),
        ("checked_sql_handle", Val::Text("EF".repeat(64))),
        ("checked_plan_handle", Val::Text("EF".repeat(64))),
        ("checked_wait_resource", Val::Text("7:1:999".into())),
        ("checked_query_hash", Val::Text("9999999999999999".into())),
    ] {
        let row = page_wait(42, "PAGELATCH_EX", "7:1:4144");
        let checked = replace(&participant(0, &row), &[(column, value)]);
        let mut replies = successful_replies(vec![row]);
        replies[CHECK_AFTER] = Ok(vec![checked]);
        let capture = reader(replies).capture_page_wait_targets().await.unwrap();
        let row = &capture.snapshot.observations[0];
        assert_eq!(row.resolution, PageWaitResolution::ObservedAtBothBounds);
        assert!(row.target.is_some(), "{column}: current header qualification is independent");
        if column == "checked_plan_handle" {
            assert!(row.statement_identity.is_some());
            assert!(row.plan_identity.is_none());
            assert_eq!(row.after_check.as_ref().unwrap().request, PageWaitRequestState::SameStatement);
        } else if column == "checked_wait_resource" {
            assert!(row.statement_identity.is_some());
            assert!(row.plan_identity.is_some());
            assert_eq!(row.after_check.as_ref().unwrap().wait, PageWaitRelation::Different);
        } else {
            assert!(row.statement_identity.is_none());
            assert!(row.plan_identity.is_none());
            assert!(matches!(
                row.after_check.as_ref().unwrap().request,
                PageWaitRequestState::Changed | PageWaitRequestState::Missing
            ));
        }
        assert_eq!(row.request.key.session.id, "42");
    }
}

#[tokio::test]
async fn an_ended_or_changed_wait_does_not_erase_checked_statement_identity_or_current_page_headers() {
    for (native_wait, native_resource, relation) in [
        (Val::Null, Val::Text(String::new()), PageWaitRelation::NoLongerObserved),
        (Val::Text("WRITELOG".into()), Val::Text(String::new()), PageWaitRelation::Different),
        (Val::Text("PAGELATCH_EX".into()), Val::Text("7:1:999".into()), PageWaitRelation::Different),
    ] {
        let row = page_wait(42, "PAGELATCH_EX", "7:1:4144");
        let checked = replace(
            &participant(0, &row),
            &[("checked_wait_type", native_wait), ("checked_wait_resource", native_resource)],
        );
        let mut replies = successful_replies(vec![row]);
        replies[2] = Ok(vec![checked.clone()]);
        replies[CHECK_AFTER] = Ok(vec![checked]);
        let captured = reader(replies).capture_page_wait_targets().await.unwrap();
        let observation = &captured.snapshot.observations[0];
        assert_eq!(observation.resolution, PageWaitResolution::ObservedAtBothBounds);
        assert_eq!(observation.before_check.as_ref().unwrap().request, PageWaitRequestState::SameStatement);
        assert_eq!(observation.after_check.as_ref().unwrap().wait, relation);
        assert_eq!(observation.request.wait.as_ref().unwrap().native_type.as_deref(), Some("PAGELATCH_EX"));
        assert_eq!(observation.resource.native.id, "7:1:4144");
        assert!(observation.statement_identity.is_some());
        assert!(observation.plan_identity.is_some());
    }
}

#[tokio::test]
async fn missing_statement_locator_keeps_independent_header_evidence_without_fetching_sql_or_forging_a_query_link() {
    let row = replace(&page_wait(42, "PAGELATCH_EX", "7:1:4144"), &[("sql_handle", Val::Null)]);
    let mut reader = reader(successful_replies(vec![row]));
    let captured = reader.capture_page_wait_targets().await.unwrap();
    let observation = &captured.snapshot.observations[0];
    assert_eq!(observation.resolution, PageWaitResolution::ObservedAtBothBounds);
    assert!(observation.target.is_some());
    for check in [&observation.before_check, &observation.after_check] {
        let check = check.as_ref().unwrap();
        assert_eq!(check.request, PageWaitRequestState::SameStatement, "it still has no statement");
        assert_eq!(check.wait, PageWaitRelation::OriginalObserved);
    }
    assert!(observation.statement_identity.is_none());
    assert!(observation.plan_identity.is_none());
    assert!(reader.session().calls.iter().all(|call| !call.sql.contains("dm_exec_sql_text")));
}

#[tokio::test]
async fn unsupported_or_denied_page_sources_still_preserve_native_waits_without_header_reads() {
    for (column, value, resolution) in [
        ("page_info_available", Val::Int(0), PageWaitResolution::Unsupported),
        ("page_permission", Val::Int(0), PageWaitResolution::PermissionDenied),
    ] {
        let context = replace(&context(), &[(column, value)]);
        let mut reader = reader(vec![
            Ok(vec![context.clone()]),
            Ok(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")]),
            Ok(vec![details(0, "SELECT 1")]),
            Ok(vec![context]),
        ]);
        let capture = reader.capture_page_wait_targets().await.unwrap();
        assert_eq!(capture.snapshot.observations[0].resolution, resolution);
        assert_eq!(reader.query_count(), 4);
        assert!(reader.session().calls.iter().all(|call| !call.sql.contains("FROM sys.dm_db_page_info")));
    }
}

#[tokio::test]
async fn foreign_tempdb_and_unrecognized_addresses_never_reach_the_header_function() {
    for (address, resolution) in
        [("2:1:4144", PageWaitResolution::OutsideDatabase), ("7:bad:4", PageWaitResolution::UnrecognizedAddress)]
    {
        let mut reader = reader(vec![
            Ok(vec![context()]),
            Ok(vec![page_wait(42, "PAGELATCH_EX", address)]),
            Ok(vec![details(0, "SELECT 1")]),
            Ok(vec![context()]),
        ]);
        let capture = reader.capture_page_wait_targets().await.unwrap();
        let original = &capture.snapshot.observations[0];
        assert_eq!(original.resolution, resolution);
        assert_eq!(original.resource.native.id, address);
        assert_eq!(
            original.observed_address,
            (resolution == PageWaitResolution::OutsideDatabase).then_some(PageWaitAddress {
                database_id: 2,
                file_id: 1,
                page_id: 4144
            })
        );
        assert!(original.target.is_none());
        assert_eq!(reader.query_count(), 4);
        assert!(reader.session().calls.iter().all(|call| !call.sql.contains("FROM sys.dm_db_page_info")));
    }
}

#[tokio::test]
async fn distinct_page_and_participant_limits_are_partial_without_querying_overflow_addresses() {
    let rows =
        (0..9).map(|index| page_wait(42 + index, "PAGELATCH_EX", &format!("7:1:{}", 4144 + index))).collect::<Vec<_>>();
    let mut replies = successful_replies(rows.clone());
    let admitted = rows[..8].iter().enumerate().map(|(index, row)| participant(index, row)).collect::<Vec<_>>();
    replies[2] = Ok(admitted.clone());
    replies[CHECK_AFTER] = Ok(admitted);
    let headers = (0..8).map(|index| header(index, 4144 + index as i64)).collect::<Vec<_>>();
    replies[HEADER_BEFORE] = Ok(headers.clone());
    replies[HEADER_AFTER] = Ok(headers);
    let mut reader = reader(replies);
    let capture = reader.capture_page_wait_targets().await.unwrap();
    assert!(capture.limited);
    assert_eq!(capture.snapshot.observations.len(), 9);
    assert_eq!(capture.snapshot.observations[8].resolution, PageWaitResolution::Limit);
    assert_eq!(reader.session().calls[HEADER_BEFORE].limit, 8);
    let SqlParameter::Text(pages) = &reader.session().calls[HEADER_BEFORE].parameters[0] else { panic!() };
    assert!(pages.contains("4151") && !pages.contains("4152"), "{pages}");

    let rows = (0..65).map(|index| page_wait(42 + index, "PAGELATCH_EX", "7:1:4144")).collect::<Vec<_>>();
    let mut replies = successful_replies(rows.clone());
    let admitted = rows[..64].iter().enumerate().map(|(index, row)| participant(index, row)).collect::<Vec<_>>();
    replies[2] = Ok(admitted.clone());
    replies[CHECK_AFTER] = Ok(admitted);
    replies[SQL_TEXT] = Ok(vec![details(0, "SELECT 1")]);
    // Nobody among those that a cut list left out has waited for long.
    replies.insert(2, Ok(vec![context()]));
    let mut reader = crate::activity::reads::held::page_targets::fixture::reader(replies);
    let (snapshot, coverage) = crate::scan::areas::page_waits::collect_from(&mut reader, false).await;
    assert_eq!(snapshot.unwrap().observations.len(), 64);
    assert_eq!(coverage.outcomes()[0].state, SourceState::Partial);
    let asked = &reader.session().calls[1].parameters[..];
    assert!(
        matches!(
            asked,
            [SqlParameter::Integer(65), SqlParameter::NullText, SqlParameter::Integer(0), SqlParameter::Integer(1)]
        ),
        "nobody asked about single sessions"
    );
    assert_eq!(reader.session().closed, 1);
}

#[tokio::test]
async fn opt_in_spec_an_empty_coordinator_capture_is_partial_and_does_not_read_pages_or_sql() {
    let mut reader = reader(vec![Ok(vec![context()]), Ok(vec![context()]), Ok(vec![context()])]);
    let (snapshot, coverage) = crate::scan::areas::page_waits::collect_from(&mut reader, false).await;
    assert!(snapshot.unwrap().observations.is_empty());
    assert_eq!(coverage.outcomes()[0].state, SourceState::Partial);
    assert_eq!(reader.query_count(), 3);
    assert_eq!(reader.session().closed, 1);
}

#[tokio::test]
async fn no_plan_or_catalog_visibility_preserves_native_header_without_inventing_labels() {
    let row = page_wait(42, "PAGELATCH_EX", "7:1:4144");
    let checked =
        replace(&participant(0, &row), &[("checked_plan_handle", Val::Null), ("checked_plan_hash", Val::Null)]);
    let missing = without_object(&header(0, 4144));
    let mut replies = successful_replies(vec![row]);
    replies[2] = Ok(vec![checked.clone()]);
    replies[CHECK_AFTER] = Ok(vec![checked]);
    replies[HEADER_BEFORE] = Ok(vec![missing.clone()]);
    replies[HEADER_AFTER] = Ok(vec![missing]);
    let capture = reader(replies).capture_page_wait_targets().await.unwrap();
    let row = &capture.snapshot.observations[0];
    assert_eq!(row.resolution, PageWaitResolution::ObservedAtBothBounds);
    assert!(row.target.as_ref().unwrap().object.is_none());
    assert_eq!(row.target.as_ref().unwrap().kind, PageWaitTargetKind::Unclassified);
    assert!(row.plan_identity.is_none());
    assert_eq!(row.target.as_ref().unwrap().header.object_id.as_deref(), Some("9007199"));
    let lookup = row.target.as_ref().unwrap().object_lookup.as_ref().unwrap();
    assert_eq!((&*lookup.command, &*lookup.permission), ("SELECT OBJECT_NAME(9007199, 7)", "VIEW DEFINITION"));
}

#[test]
fn only_an_object_that_the_login_cannot_see_has_to_be_looked_up() {
    let lookup = |row: NativeRow| object_lookup(&HeaderRecord::decode(&row).unwrap());
    assert_eq!(lookup(header(0, 4144)), None);
    let hidden = without_object(&header(0, 4144));
    assert!(lookup(hidden.clone()).is_some());
    for no_object in [Val::Null, Val::Int(0), Val::Int(99)] {
        assert_eq!(lookup(replace(&hidden, &[("object_id", no_object)])), None);
    }
}

#[tokio::test]
async fn unqualified_index_layouts_keep_header_facts_without_rowstore_leaf_claims() {
    for native_type in [Val::Null, Val::Int(5), Val::Int(6), Val::Int(7)] {
        let changed = replace(&header(0, 4144), &[("index_type", native_type)]);
        let mut replies = successful_replies(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")]);
        replies[HEADER_BEFORE] = Ok(vec![changed.clone()]);
        replies[HEADER_AFTER] = Ok(vec![changed]);
        let capture = reader(replies).capture_page_wait_targets().await.unwrap();
        let target = capture.snapshot.observations[0].target.as_ref().unwrap();
        assert_eq!(target.kind, PageWaitTargetKind::Unclassified);
        assert_eq!(target.header.page_type, Some(1));
        assert_eq!(target.header.index_id.as_deref(), Some("1"));
    }
}

#[tokio::test]
async fn limited_null_header_version_uses_only_observed_native_layout_and_rowstore_catalog_facts() {
    for (changes, expected) in [
        (vec![], PageWaitTargetKind::IndexLeaf),
        (vec![("page_type", Val::Int(2)), ("page_level", Val::Int(1))], PageWaitTargetKind::IndexBranch),
        (vec![("page_header_version", Val::Int(99))], PageWaitTargetKind::Unclassified),
        (vec![("page_level", Val::Null)], PageWaitTargetKind::Unclassified),
        (vec![("index_type", Val::Null)], PageWaitTargetKind::Unclassified),
        (vec![("page_type", Val::Int(99))], PageWaitTargetKind::Unclassified),
    ] {
        let limited = replace(&header(0, 4144), &[("page_header_version", Val::Null)]);
        let limited = replace(&limited, &changes);
        let mut replies = successful_replies(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")]);
        replies[HEADER_BEFORE] = Ok(vec![limited.clone()]);
        replies[HEADER_AFTER] = Ok(vec![limited]);
        let mut reader = reader(replies);
        let capture = reader.capture_page_wait_targets().await.unwrap();
        let target = capture.snapshot.observations[0].target.as_ref().unwrap();
        assert_eq!(target.kind, expected, "{changes:?}");
        assert_eq!(
            target.header.header_version,
            if changes.first().is_some_and(|(name, _)| *name == "page_header_version") { Some(99) } else { None }
        );
        assert!(capture.snapshot.is_valid());
        for index in [HEADER_BEFORE, HEADER_AFTER] {
            assert!(reader.session().calls[index].sql.contains("'LIMITED'"));
            assert!(!reader.session().calls[index].sql.contains("'DETAILED'"));
        }
    }
}

#[tokio::test]
async fn missing_file_authority_and_null_page_headers_never_become_none_equals_none_proof() {
    for (columns, resolution) in [
        (vec![("file_guid", Val::Null)], PageWaitResolution::UnverifiedSource),
        (
            vec![("database_id", Val::Null), ("file_id", Val::Null), ("page_id", Val::Null)],
            PageWaitResolution::Unavailable,
        ),
    ] {
        let missing = replace(&header(0, 4144), &columns);
        let mut replies = successful_replies(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")]);
        replies[HEADER_BEFORE] = Ok(vec![missing.clone()]);
        replies[HEADER_AFTER] = Ok(vec![missing]);
        let capture = reader(replies).capture_page_wait_targets().await.unwrap();
        assert_eq!(capture.snapshot.observations[0].resolution, resolution);
        assert!(capture.snapshot.observations[0].target.is_none());
        if resolution == PageWaitResolution::UnverifiedSource {
            assert!(capture.snapshot.observations[0].statement_identity.is_none());
            assert!(capture.snapshot.observations[0].plan_identity.is_none());
        }
        assert!(capture.snapshot.is_valid());
    }
}

#[tokio::test]
async fn allocation_page_types_remain_distinct_without_extra_reads_or_last_leaf_claims() {
    for (native_type, kind) in [
        (8, PageWaitTargetKind::Gam),
        (9, PageWaitTargetKind::Sgam),
        (10, PageWaitTargetKind::Iam),
        (11, PageWaitTargetKind::Pfs),
        (99, PageWaitTargetKind::Unclassified),
    ] {
        let changed = replace(&header(0, 4144), &[("page_type", Val::Int(native_type))]);
        let mut replies = successful_replies(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")]);
        replies[HEADER_BEFORE] = Ok(vec![changed.clone()]);
        replies[HEADER_AFTER] = Ok(vec![changed]);
        let expected_queries = replies.len() as u32;
        let mut reader = reader(replies);
        let capture = reader.capture_page_wait_targets().await.unwrap();
        let observation = &capture.snapshot.observations[0];
        let target = observation.target.as_ref().unwrap();
        assert_eq!(target.kind, kind);
        assert_eq!(target.header.page_type, Some(native_type as u32));
        assert_eq!(observation.request.wait.as_ref().unwrap().native_type.as_deref(), Some("PAGELATCH_EX"));
        assert!(observation.index_operations.is_none(), "an allocation map does not acquire index point counters");
        assert_eq!(reader.query_count(), expected_queries);
        assert_eq!(
            reader.session().calls.iter().filter(|call| call.sql.contains("FROM sys.dm_db_page_info")).count(),
            2
        );
        assert!(reader.session().calls.iter().all(|call| !call.sql.contains("'DETAILED'")));
    }
}

#[tokio::test]
async fn completed_allocation_waits_keep_their_original_participant_and_qualified_page_mechanism() {
    let original = page_wait(42, "PAGELATCH_UP", "7:1:4144");
    let ended =
        replace(&participant(0, &original), &[("checked_wait_type", Val::Null), ("checked_wait_resource", Val::Null)]);
    let pfs = replace(&header(0, 4144), &[("page_type", Val::Int(11))]);
    let mut replies = successful_replies(vec![original]);
    replies[HEADER_BEFORE] = Ok(vec![pfs.clone()]);
    replies[HEADER_AFTER] = Ok(vec![pfs]);
    replies[CHECK_AFTER] = Ok(vec![ended]);
    let capture = reader(replies).capture_page_wait_targets().await.unwrap();
    let observed = &capture.snapshot.observations[0];
    assert_eq!(observed.after_check.as_ref().unwrap().wait, PageWaitRelation::NoLongerObserved);
    assert_eq!(observed.target.as_ref().unwrap().kind, PageWaitTargetKind::Pfs);
    assert_eq!(observed.request.wait.as_ref().unwrap().native_type.as_deref(), Some("PAGELATCH_UP"));
    assert!(observed.statement_identity.is_some());
    assert!(capture.snapshot.is_valid());
}

#[tokio::test]
async fn allocation_page_reuse_withholds_the_old_class_and_unknown_header_versions_stay_unclassified() {
    let gam = replace(&header(0, 4144), &[("page_type", Val::Int(8))]);
    let sgam = replace(&header(0, 4144), &[("page_type", Val::Int(9))]);
    let mut replies = successful_replies(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")]);
    replies[HEADER_BEFORE] = Ok(vec![gam]);
    replies[HEADER_AFTER] = Ok(vec![sgam]);
    let capture = reader(replies).capture_page_wait_targets().await.unwrap();
    let observed = &capture.snapshot.observations[0];
    assert_eq!(observed.resolution, PageWaitResolution::ChangedMetadata);
    assert!(observed.target.is_none());
    assert_eq!(observed.resource.native.id, "7:1:4144");
    assert!(observed.request.wait.is_some());

    let unfamiliar = replace(&header(0, 4144), &[("page_type", Val::Int(11)), ("page_header_version", Val::Int(42))]);
    let mut replies = successful_replies(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")]);
    replies[HEADER_BEFORE] = Ok(vec![unfamiliar.clone()]);
    replies[HEADER_AFTER] = Ok(vec![unfamiliar]);
    let capture = reader(replies).capture_page_wait_targets().await.unwrap();
    assert_eq!(capture.snapshot.observations[0].target.as_ref().unwrap().kind, PageWaitTargetKind::Unclassified);
}

#[tokio::test]
async fn cancellation_deadline_and_budget_stops_forbid_further_native_work_and_close_withholds_fresh_data() {
    for stop in [
        CollectionStop::Cancelled,
        CollectionStop::TimedOut,
        CollectionStop::ByteLimit,
        CollectionStop::QueryLimit,
        CollectionStop::Pressure,
    ] {
        let mut reader = reader(vec![
            Ok(vec![context()]),
            Ok(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")]),
            Err(ReadError::Stopped(stop)),
        ]);
        let (snapshot, coverage) = crate::scan::areas::page_waits::collect_from(&mut reader, false).await;
        assert!(snapshot.is_none());
        assert_eq!(reader.query_count(), 3);
        assert_eq!(reader.session().closed, 1);
        assert_eq!(coverage.outcomes()[0].state, SourceState::Unavailable);
    }
    let mut reader = reader(successful_replies(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")]));
    reader.fixture_session_mut().shutdown = SourceShutdown::Unconfirmed;
    let (snapshot, coverage) = crate::scan::areas::page_waits::collect_from(&mut reader, false).await;
    assert!(snapshot.is_none());
    assert_eq!(coverage.outcomes()[0].state, SourceState::Unavailable);
    assert_eq!(reader.session().closed, 1);
}

#[tokio::test]
async fn changed_database_epoch_and_regressed_native_clock_cannot_qualify_metadata() {
    for (column, value) in [
        ("physical_incarnation", Val::Text("replacement-physical".into())),
        ("database_created_without_offset", Val::Text("2020-01-01T04:00:00".into())),
        ("observed_at", Val::Text("2020-01-01T05:59:59Z".into())),
    ] {
        let mut replies = successful_replies(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")]);
        replies[FINAL_CONTEXT] = Ok(vec![replace(&context(), &[(column, value)])]);
        let error = reader(replies).capture_page_wait_targets().await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{column}");
    }
}

/// A read that finds no page to look up ends earlier, and it needs the same proof.
#[tokio::test]
async fn a_clock_that_goes_back_ends_a_read_without_a_page_too() {
    for (last, is_proved) in [("2020-01-01T06:00:00Z", true), ("2020-01-01T05:59:59Z", false)] {
        let ends = replace(&context(), &[("observed_at", Val::Text(last.into()))]);
        let mut reader = reader(vec![
            Ok(vec![context()]),
            Ok(vec![page_wait(42, "PAGELATCH_EX", "7:bad:4")]),
            Ok(vec![details(0, "SELECT 1")]),
            Ok(vec![ends]),
        ]);
        let stopped = reader.capture_page_wait_targets().await.err().map(|error| CollectionStop::from_error(&error));
        assert_eq!(stopped, (!is_proved).then_some(CollectionStop::SourceChanged), "{last}");
        assert_eq!(reader.query_count(), 4);
    }
}

#[test]
fn address_and_native_field_decoding_preserve_signed_ids_and_reject_overflow_or_partial_headers() {
    for native in ["0:1:1", "7:0:1", "32768:1:1", "7:1:2147483648", "7:1:1:2", "7:1:-1", "7: 1:2"] {
        assert!(PageAddress::parse(native).is_none(), "{native}");
    }
    let address = PageAddress::parse("7:1:0").unwrap();
    assert_eq!(address.page, 0);
    let negative = replace(&header(0, 0), &[("object_id", Val::Int(-9007199)), ("alloc_unit_id", Val::Int(i64::MIN))]);
    let decoded = HeaderRecord::decode(&negative).unwrap();
    assert_eq!(decoded.header.object_id, Some(-9007199));
    assert_eq!(decoded.header.allocation_unit_id.as_deref(), Some("-9223372036854775808"));
    assert!(HeaderRecord::decode(&replace(&negative, &[("page_id", Val::Int(i64::MAX))])).is_err());
    let partial = HeaderRecord::decode(&replace(&header(0, 0), &[("file_id", Val::Null)])).unwrap();
    assert!(address.matches(&partial.header).is_err());
    let projection = sql::headers(PagesOf::RequestDatabase);
    for field in fields::NATIVE_FIELDS {
        assert!(projection.contains(&format!("p.{field}")), "{field}");
    }
}

/// Each statement about pages, and in how many databases it looks for them.
fn every_header() -> impl Iterator<Item = (String, usize)> {
    PagesOf::ALL.into_iter().map(|of| (sql::headers(of), if of == PagesOf::Both { 2 } else { 1 }))
}

#[test]
fn a_page_has_one_header_so_the_statement_needs_no_memory_grant() {
    for (statement, pages) in every_header() {
        assert_eq!(statement.matches("sys.dm_db_page_info(").count(), pages);
        // Without the TOP SQL Server reserves up to 17 MB, and in a memory incident the read never gets them.
        assert_eq!(statement.matches("SELECT TOP (1) i.* FROM sys.dm_db_page_info(").count(), pages, "{statement}");
    }
}

#[test]
fn a_page_that_is_not_there_does_not_take_the_headers_of_the_others_with_it() {
    for (statement, pages) in every_header() {
        let calls: Vec<_> = statement.split("sys.dm_db_page_info(").skip(1).collect();
        assert_eq!(calls.len(), pages);
        for call in calls {
            let call = call.split(") p\n").next().unwrap();
            // The statement about any database has no catalog there, and knows from its counters how long the file is.
            let present = if statement.contains("sys.dm_io_virtual_file_stats") {
                "a.page_id<f.pages"
            } else {
                "f.type=0 AND f.state=0 AND a.page_id<f.size"
            };
            // SQL Server may call the function before it filters, so its arguments must be a page that always exists.
            assert!(call.contains(&format!("CASE WHEN {present} THEN a.file_id ELSE 1 END")), "{call}");
            assert!(call.contains(&format!("CASE WHEN {present} THEN a.page_id ELSE 0 END")), "{call}");
            assert!(call.ends_with(&format!("WHERE {present}")), "{call}");
        }
    }
}

/// The function reads a page of whatever database it is asked for, and each page costs a read.
#[tokio::test]
async fn a_page_of_another_database_or_one_too_many_is_never_looked_at() {
    let mut reader = reader(vec![Ok(vec![context()])]);
    let initial = context::initial(&mut reader).await.unwrap();
    let page = |database, page| PageAddress { database, file: 1, page };
    let too_many = (0..=MAX_PAGES as u32).map(|at| page(7, 4144 + at)).collect();
    for asked in [BTreeSet::from([page(7, 4144), page(8, 4144)]), too_many] {
        assert!(reader.page_headers(&asked, &initial).await.is_err());
    }
    assert_eq!(reader.query_count(), 1);
}
