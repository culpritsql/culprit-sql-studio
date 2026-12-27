use super::fixture::{XML, guard, layout, observe, profile, request};
use super::*;
use crate::plan_capture as mssql;
use crate::row::{Val, invalid_data, replace};
use crate::session::ReadResult;
use crate::session::scripted::FakeRead;

mod session_authority;

fn page_counter(row: &NativeRow, capability: i64, value: Val) -> NativeRow {
    let mut fields = row
        .columns()
        .filter(|(name, _)| {
            !matches!(
                *name,
                "request_page_server_read_capability"
                    | "request_page_server_read_availability"
                    | "request_page_server_reads"
            )
        })
        .map(|(name, value)| (name, value.clone()))
        .collect::<Vec<_>>();
    fields.extend([
        ("request_page_server_read_capability", Val::Int(capability)),
        ("request_page_server_read_availability", Val::Int(capability)),
        ("request_page_server_reads", value),
    ]);
    NativeRow::of(&fields)
}

#[tokio::test]
async fn current_request_page_counts_remain_exact_through_the_existing_layout_request_and_final_guard() {
    for value in [Val::Null, Val::Int(0), Val::Int(9007199254740993), Val::Int(i64::MAX)] {
        let expected = match &value {
            Val::Int(value) => Some(value.to_string()),
            _ => None,
        };
        let mut io = FakeRead::new(vec![
            Ok(vec![page_counter(&layout(true, true), 1, Val::Null)]),
            Ok(vec![page_counter(&request(), 1, value)]),
            Ok(vec![profile(0), page_counter(&guard(&[]), 1, Val::Null)]),
        ]);
        let progress = observe(&mut io).await.unwrap();
        assert_eq!(progress.running, Some(true));
        assert_eq!(progress.page_server_reads, expected);
        assert_eq!(io.calls.len(), 3);
        assert!(io.calls[0].sql.contains("COL_LENGTH(N'sys.dm_exec_requests',N'page_server_reads')=8"));
        assert!(io.calls[1].sql.contains("r.page_server_reads ELSE CAST(NULL AS bigint)"));
        assert!(io.calls[2].sql.contains("request_page_server_read_capability"));
    }
}

#[tokio::test]
async fn unavailable_or_changed_request_layout_never_becomes_a_zero_or_retry() {
    for capability in [0, 2, 3] {
        let mut io = FakeRead::new(vec![
            Ok(vec![page_counter(&layout(true, true), capability, Val::Null)]),
            Ok(vec![page_counter(&request(), capability, Val::Null)]),
            Ok(vec![profile(0), page_counter(&guard(&[]), capability, Val::Null)]),
        ]);
        assert!(observe(&mut io).await.unwrap().page_server_reads.is_none());
        assert!(io.calls[1].sql.contains("r.percent_complete,CAST(NULL AS bigint)"));
        assert_eq!(io.calls.len(), 3);
    }
    for changed in [0, 2, 3] {
        let mut io = FakeRead::new(vec![
            Ok(vec![page_counter(&layout(true, true), 1, Val::Null)]),
            Ok(vec![page_counter(&request(), 1, Val::Int(9371))]),
            Ok(vec![profile(0), page_counter(&guard(&[]), changed, Val::Null)]),
        ]);
        let progress = observe(&mut io).await.unwrap();
        assert_eq!(progress.running, None);
        assert!(progress.page_server_reads.is_none());
        assert_eq!(io.calls.len(), 3);
    }
}

#[tokio::test]
async fn request_profile_denial_or_unverified_role_cannot_publish_optional_counts() {
    let denied = culprit_model::Error::new(culprit_model::ErrorCode::PermissionDenied, "controlled metadata denial");
    let mut io = FakeRead::new(vec![Err(ReadError::Source(denied))]);
    assert!(observe(&mut io).await.is_err());
    assert_eq!(io.calls.len(), 1);
    let request = replace(&page_counter(&request(), 1, Val::Int(9371)), &[("database_updateability", Val::Null)]);
    let mut io = FakeRead::new(vec![Ok(vec![page_counter(&layout(true, true), 1, Val::Null)]), Ok(vec![request])]);
    let progress = observe(&mut io).await.unwrap();
    assert!(progress.page_server_reads.is_none());
    assert_eq!(io.calls.len(), 2);
}

#[tokio::test]
async fn a_recycled_request_or_changed_native_role_cannot_keep_the_first_requests_page_counter() {
    for changes in [
        vec![("checked_request_generation", Val::Text("2020-01-01T11:00:00.500".into()))],
        vec![("database_updateability", Val::Text("READ_ONLY".into()))],
        vec![("selected_database_id", Val::Int(8))],
    ] {
        let mut io = FakeRead::new(vec![
            Ok(vec![page_counter(&layout(true, true), 1, Val::Null)]),
            Ok(vec![page_counter(&request(), 1, Val::Int(9007199254740993))]),
            Ok(vec![profile(0), page_counter(&guard(&changes), 1, Val::Null)]),
        ]);
        let progress = observe(&mut io).await.unwrap();
        assert_eq!(progress.running, None);
        assert!(progress.page_server_reads.is_none());
        assert_eq!(io.calls.len(), 3);
    }
}

#[tokio::test]
async fn one_selected_request_uses_native_generations_handles_offsets_and_the_guarded_operator_batch() {
    let mut io =
        FakeRead::new(vec![Ok(vec![layout(true, true)]), Ok(vec![request()]), Ok(vec![profile(0), guard(&[])])]);
    let progress = observe(&mut io).await.unwrap();
    assert_eq!(progress.running, Some(true));
    assert!(progress.plan.is_some());
    assert_eq!(progress.nodes.len(), 1);
    assert_eq!(progress.nodes[0].rows, Some(10.0));
    assert_eq!(io.calls.len(), 3);
    let sql = &io.calls[1].sql;
    assert!(
        sql.contains("TOP(2)")
            && sql.contains("r.database_id=DB_ID()")
            && sql.contains("s.is_user_process=1")
            && sql.contains("r.session_id<>@@SPID")
    );
    assert!(
        sql.contains("x.request_id=r.request_id")
            && sql.contains("x.sql_handle=r.sql_handle")
            && sql.contains("x.plan_handle=r.plan_handle")
    );
    let sql = &io.calls[2].sql;
    for required in [
        "r.request_id=p.request_id",
        "r.sql_handle=p.sql_handle",
        "r.plan_handle=p.plan_handle",
        "CAST(r.start_time AS datetime2(7))=CONVERT(datetime2(7),@P4,126)",
        "CAST(s.login_time AS datetime2(7))=CONVERT(datetime2(7),@P3,126)",
        "r.statement_start_offset=@P7",
        "r.statement_end_offset=@P8",
        "THEN 'guard' ELSE 'profile' END AS row_kind",
    ] {
        assert!(sql.contains(required), "{required}");
    }
    assert_eq!(io.calls[2].parameters.len(), 9);
}

#[tokio::test]
async fn empty_or_multiple_mars_requests_with_reused_node_ids_never_choose_a_representative() {
    for count in [0, 2] {
        let row = NativeRow::of(&[
            ("request_count", Val::Int(count)),
            ("observed_at", Val::Text("2020-01-01T12:00:00Z".into())),
        ]);
        let mut io = FakeRead::new(vec![Ok(vec![layout(true, true)]), Ok(vec![row])]);
        let progress = observe(&mut io).await.unwrap();
        assert_eq!(progress.running, None);
        assert!(progress.plan.is_none() && progress.nodes.is_empty() && progress.statement.is_none());
        assert_eq!(io.calls.len(), 2);
    }
    let mut io = FakeRead::new(vec![Ok(vec![layout(true, true)]), Ok(vec![request(), request()])]);
    assert!(observe(&mut io).await.is_err());
    assert_eq!(io.calls.len(), 2);
}

#[tokio::test]
async fn reused_session_request_plan_statement_or_scope_withholds_all_progress_even_with_no_profile_rows() {
    for changes in [
        vec![("checked_session_generation", Val::Text("2020-01-01T10:01:00.000".into()))],
        vec![("checked_request_generation", Val::Text("2020-01-01T11:01:00.000".into()))],
        vec![("checked_request_id", Val::Int(1))],
        vec![("checked_sql_handle", Val::Text("EF".repeat(64)))],
        vec![("checked_plan_handle", Val::Text("EF".repeat(64)))],
        vec![("checked_begin", Val::Int(2))],
        vec![("checked_database_id", Val::Int(8))],
        vec![("request_count", Val::Int(0)), ("checked_request_id", Val::Null)],
        vec![("request_count", Val::Int(2))],
        vec![("reader_session_id", Val::Int(91))],
        vec![("reader_session_generation", Val::Text("2020-01-01T09:01:00.000".into()))],
        vec![("observed_at", Val::Text("2020-01-01T11:59:59Z".into()))],
        vec![("database_updateability", Val::Text("READ_ONLY".into()))],
        vec![("selected_database_name", Val::Text("another".into()))],
    ] {
        let mut io = FakeRead::new(vec![Ok(vec![layout(true, true)]), Ok(vec![request()]), Ok(vec![guard(&changes)])]);
        let progress = observe(&mut io).await.unwrap();
        assert_eq!(progress.running, None);
        assert!(progress.plan.is_none() && progress.nodes.is_empty() && progress.statement.is_none());
        assert_eq!(io.calls.len(), 3);
    }
}

#[tokio::test]
async fn a_missing_guard_or_duplicate_operator_cannot_certify_a_partially_read_native_point() {
    for rows in [vec![], vec![profile(0)], vec![guard(&[]), guard(&[])], vec![profile(0), profile(0), guard(&[])]] {
        let mut io = FakeRead::new(vec![Ok(vec![layout(true, true)]), Ok(vec![request()]), Ok(rows)]);
        assert!(observe(&mut io).await.is_err());
        assert_eq!(io.calls.len(), 3);
    }
}

#[tokio::test]
async fn known_absent_profiles_or_unknown_role_keep_only_independent_request_metadata() {
    for (profiles, role) in [(false, Val::Text("READ_WRITE".into())), (true, Val::Null)] {
        let row = replace(&request(), &[("database_updateability", role)]);
        let mut io = FakeRead::new(vec![Ok(vec![layout(false, profiles)]), Ok(vec![row])]);
        let progress = observe(&mut io).await.unwrap();
        assert_eq!(progress.running, Some(true));
        assert!(progress.statement.is_some());
        assert!(progress.plan.is_none() && progress.nodes.is_empty());
        assert_eq!(io.calls.len(), 2);
        assert!(!io.calls[1].sql.contains("dm_exec_query_statistics_xml"));
    }
}

#[tokio::test]
async fn missing_duplicate_or_foreign_native_xml_statement_never_uses_the_pasted_plan_fallback() {
    let another = XML.replace("0x0123456789ABCDEF", "0x9999999999999999");
    let duplicate = XML.replace(
        "</Statements>",
        &format!("{} </Statements>", XML.split("<Statements>").nth(1).unwrap().split("</Statements>").next().unwrap()),
    );
    for xml in [another, duplicate] {
        let row = replace(&request(), &[("live_plan", Val::Text(xml.clone())), ("cached_plan", Val::Text(xml))]);
        let mut io = FakeRead::new(vec![Ok(vec![layout(true, true)]), Ok(vec![row]), Ok(vec![profile(0), guard(&[])])]);
        let progress = observe(&mut io).await.unwrap();
        assert_eq!(progress.running, Some(true));
        assert!(progress.plan.is_none() && progress.nodes.is_empty());
    }
}

#[tokio::test]
async fn an_object_that_is_being_changed_leaves_the_counters_and_says_why_the_plan_is_missing() {
    let held_back = ["statement_text", "live_plan", "cached_plan"].map(|column| (column, Val::Null));
    let row = replace(&replace(&request(), &held_back), &[("being_changed", Val::Bool(true))]);
    let mut io = FakeRead::new(vec![Ok(vec![layout(true, true)]), Ok(vec![row]), Ok(vec![profile(0), guard(&[])])]);
    let progress = observe(&mut io).await.unwrap();
    assert_eq!((progress.running, progress.elapsed_ms, progress.cpu_ms), (Some(true), Some(500.0), Some(20.0)));
    assert!(progress.statement.is_none() && progress.plan.is_none());
    assert_eq!(progress.note, Some(message!("provider.mssql.progress.being_changed").into()));
}

#[tokio::test]
async fn unrelated_profile_nodes_are_not_attached_to_a_different_selected_plan() {
    let mut io = FakeRead::new(vec![
        Ok(vec![layout(true, true)]),
        Ok(vec![request()]),
        Ok(vec![profile(0), profile(1), guard(&[])]),
    ]);
    let progress = observe(&mut io).await.unwrap();
    assert!(progress.plan.is_some());
    assert!(progress.nodes.is_empty());
}

#[tokio::test]
async fn cancellation_query_limits_and_native_failures_issue_no_fallback_read() {
    let failures: Vec<ReadResult<Vec<NativeRow>>> = vec![
        Err(ReadError::Stopped(CollectionStop::Cancelled)),
        Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed)),
        Err(ReadError::Stopped(CollectionStop::QueryLimit)),
        Err(ReadError::Source(invalid_data())),
    ];
    for failure in failures {
        let mut io = FakeRead::new(vec![Ok(vec![layout(true, true)]), Ok(vec![request()]), failure]);
        assert!(observe(&mut io).await.is_err());
        assert_eq!(io.calls.len(), 3);
    }
    let mut io = FakeRead::new(vec![Ok(vec![layout(true, true)]), Err(ReadError::Stopped(CollectionStop::TimedOut))]);
    assert!(observe(&mut io).await.is_err());
    assert_eq!(io.calls.len(), 2);
}

#[test]
fn strict_native_plan_entry_keeps_unique_unhashed_payloads_but_refuses_missing_or_duplicate_hashes() {
    assert!(mssql::parse_native_statement(XML, Some("0x0123456789ABCDEF")).is_ok());
    assert!(mssql::parse_native_statement(XML, Some("0x9999999999999999")).is_err());
    let without_hash = XML.replace(" QueryHash=\"0x0123456789ABCDEF\"", "");
    assert!(mssql::parse_native_statement(&without_hash, None).is_ok());
    assert!(mssql::parse_native_statement(&without_hash, Some("0x0123456789ABCDEF")).is_err());
    let statement = XML.split("<Statements>").nth(1).unwrap().split("</Statements>").next().unwrap();
    let multiple = XML.replace("</Statements>", &format!("{statement}</Statements>"));
    assert!(mssql::parse_native_statement(&multiple, Some("0x0123456789ABCDEF")).is_err());
    assert!(mssql::parse_native_statement(&multiple, None).is_err());
}
