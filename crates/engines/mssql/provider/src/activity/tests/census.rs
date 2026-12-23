use super::*;
use culprit_model::identity::SessionLifecycle;
use culprit_mssql_knowledge::activity::reads::held::fixture::details;
use culprit_mssql_knowledge::activity::reads::held::fixture::{census_row, reader, replace};
use culprit_protocol::activity::ActivityBlockingStatus;

#[tokio::test]
async fn quiet_user_sessions_keep_library_lifetimes_and_exact_counters_without_a_sql_text_read() {
    let mut reader = reader(vec![Ok(vec![census_row(55, None, "Sleeping")])], IdentityDetail::Endpoint);
    let (live, _) = crate::live::collect_native_from(&mut reader, false).await.unwrap();
    assert_eq!(reader.query_count(), 1);
    assert_eq!(reader.session().closed, 1);
    assert!(!reader.session().calls.iter().any(|call| call.sql.contains("sys.dm_exec_sql_text")));
    let participant = &live.census.rows[0];
    assert!(participant.sql.is_none());
    let point = &participant.point;
    assert!(point.idle && point.elapsed_ms.is_none() && point.key.request.is_none());
    assert_eq!(point.session_counters.logical_reads, Some(culprit_model::Counter::new(9_007_199_254_740_993)));
    assert!(point.request_counters.is_none());
    assert_eq!(point.blocking_status, ActivityBlockingStatus::Known);
    let context = point.session_context.as_ref().unwrap();
    assert_eq!(context.lifecycle, SessionLifecycle::Idle);
    assert_eq!(context.client_library.as_deref(), Some("owned driver library"));
    assert_eq!(context.client_process_id.as_deref(), Some("0"));
    assert!(context.login_age_ms.is_some());
    let native = context.native.as_deref().unwrap();
    assert!(native.tds_protocol_version.is_none() && native.request_connection_id.is_none());
    assert_eq!(native.elapsed_ms.as_deref(), Some("123456"));
    assert_ne!(native.elapsed_ms, context.login_age_ms.map(String::from));
    assert!(reader.session().calls[0].sql.contains("s.total_elapsed_time AS session_elapsed_ms"));
    assert_eq!(native.session_database_id.as_deref(), Some("7"));
    assert_eq!(native.session_database_name.as_deref(), Some("shop"));
    assert!(native.request_database_id.is_none());
    assert_eq!(native.times.last_request_start_without_offset.as_deref(), Some("2020-01-01T07:55:00.0000000"));
}

#[tokio::test]
async fn quiet_rows_do_not_expand_the_existing_active_request_sql_enrichment_population() {
    // metadata(42) normally names session55 as its blocker. This control is an unrelated quiet row,
    // so it must not enter the already supported blocker/prior-batch enrichment population.
    let active = replace(&census_row(42, Some(0), "Running"), &[("blocking_session_id", Val::Int(0))]);
    let mut reader = reader(
        vec![Ok(vec![active, census_row(55, None, "Sleeping")]), Ok(vec![details(42, "SELECT 1")])],
        IdentityDetail::Endpoint,
    );
    let (live, _) = crate::live::collect_native_from(&mut reader, false).await.unwrap();
    assert_eq!(live.census.rows.len(), 2);
    assert_eq!(reader.query_count(), 2);
    assert_eq!(reader.session().closed, 1);
    assert_eq!(reader.session().calls[1].sql, sql::details(false, sql::QueryPolicy::Activity));
    assert!(!xml_parameter(&reader.session().calls[1]).contains("session=\"55\""));
    assert!(!reader.session().calls.iter().any(|call| call.sql.contains("most_recent_sql_handle")));
    let active = live.census.rows.iter().find(|row| row.point.key.session.id == "42").unwrap();
    assert!(active.point.key.request.is_some());
    assert_eq!(active.sql.as_deref(), Some("SELECT 1"));
}

#[tokio::test]
async fn same_session_projection_preserves_signed_native_elapsed_zero_unknown_and_range_without_an_extra_query() {
    for (value, expected) in [
        (Val::Null, None),
        (Val::Int(0), Some("0")),
        (Val::Int(i32::MAX.into()), Some("2147483647")),
        (Val::Int(-1), Some("-1")),
        (Val::Int(i32::MIN.into()), Some("-2147483648")),
    ] {
        let row = replace(&census_row(55, None, "Sleeping"), &[("session_elapsed_ms", value)]);
        let mut reader = reader(vec![Ok(vec![row])], IdentityDetail::Endpoint);
        let result = crate::live::collect_native_from(&mut reader, false).await;
        assert_eq!(reader.session().closed, 1);
        let (live, _) = result.unwrap();
        let native = live.census.rows[0].point.session_context.as_ref().unwrap().native.as_deref().unwrap();
        assert_eq!(native.elapsed_ms.as_deref(), expected);
        assert_eq!(reader.query_count(), 1);
    }
}

#[tokio::test]
async fn malformed_or_missing_native_elapsed_is_refused_and_the_original_source_owner_is_closed() {
    for value in
        [Some(Val::Int(i64::from(i32::MIN) - 1)), Some(Val::Int(i64::from(i32::MAX) + 1)), Some(Val::Float(1.5)), None]
    {
        let row = census_row(55, None, "Sleeping");
        let row = if let Some(value) = value {
            replace(&row, &[("session_elapsed_ms", value)])
        } else {
            Rec::of(
                &row.columns()
                    .filter(|(name, _)| *name != "session_elapsed_ms")
                    .map(|(name, value)| (name, value.clone()))
                    .collect::<Vec<_>>(),
            )
        };
        let mut reader = reader(vec![Ok(vec![row])], IdentityDetail::Endpoint);
        let result = crate::live::collect_native_from(&mut reader, false).await;
        assert_eq!(reader.session().closed, 1);
        assert!(result.is_err());
        assert_eq!(reader.query_count(), 1);
    }
}
