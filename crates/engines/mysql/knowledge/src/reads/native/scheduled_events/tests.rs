use super::test_support::*;
use super::*;
use crate::jobs::MysqlEventStatus;
use crate::reads::testing::Read;
use culprit_protocol::SourceShutdown;
fn budget() -> CollectionBudget {
    crate::jobs::event_budget(&CollectionBudget::default())
}
#[test]
fn persisted_event_status_last_start_nulls_and_native_clocks_share_one_bounded_catalog_projection() {
    crate::reads::testing::complete(async {
        let target = target();
        let mut io = reader(vec![event("nightly")]);
        let captured = capture(&mut io, target, &budget()).await.unwrap();
        assert_eq!(captured.snapshot.metadata.scheduler_setting, Some(MysqlEventSchedulerSetting::Off));
        let point = &captured.snapshot.observations[0].row;
        assert_eq!(point.status, Some(MysqlEventStatus::Disabled));
        assert_eq!(point.last_started_without_offset, None);
        assert_eq!(point.time_zone.as_deref(), Some("SYSTEM"));
        assert!(point.observed_at.as_str().ends_with('Z'));
        assert!(point.created_without_offset.as_ref().is_some_and(|time| !time.ends_with('Z')));
        assert_eq!(io.queries.len(), 9);
        assert_eq!(io.finish(), SourceShutdown::Quiescent);
        let query = &io.queries[5];
        assert_eq!(query.1, vec![Value::from("shop"), Value::from(129_u64)]);
        for private in ["EVENT_DEFINITION", "DEFINER", "EVENT_COMMENT", "mysql.event", "ORDER BY", "COUNT("] {
            assert!(!query.0.contains(private), "{private}");
        }
    });
}
#[test]
fn native_permission_or_missing_layout_keeps_original_scheduler_setting_without_event_reads() {
    crate::reads::testing::complete(async {
        for denied in [false, true] {
            let mut rows = replies(vec![event("unused")]);
            rows[4] =
                if denied { Err(Error::new(ErrorCode::PermissionDenied, "native catalog denied")) } else { Ok(vec![]) };
            rows.remove(5).expect("remove the event response when catalog layout prevents that query");
            let mut io = Read::with(rows);
            let captured = capture(&mut io, target(), &budget()).await.unwrap();
            assert_eq!(captured.snapshot.metadata.scheduler_setting, Some(MysqlEventSchedulerSetting::Off));
            assert!(captured.snapshot.observations.is_empty());
            assert_eq!(captured.snapshot.sources[0].state, culprit_model::SourceState::Unavailable);
            assert_eq!(
                captured.snapshot.sources[0].error_code,
                Some(if denied { ErrorCode::PermissionDenied } else { ErrorCode::Unsupported })
            );
            assert_eq!(io.queries.len(), 8);
            assert!(!io.queries.iter().any(|(sql, _, _)| sql.contains("FROM information_schema.EVENTS")));
            let _ = io.finish();
        }
    });
}
#[test]
fn partial_or_unknown_visibility_null_status_and_truncated_rows_never_become_complete_empty_health() {
    crate::reads::testing::complete(async {
        for unknown in [false, true] {
            let events = if unknown { vec![event("one").with_fields(&[("status", Value::Null)])] } else { vec![] };
            let rows = if unknown { replies(events) } else { replies_to("SELECT", events) };
            let mut io = Read::with(rows);
            let captured = capture(&mut io, target(), &budget()).await.unwrap();
            let [source] = captured.snapshot.sources.as_slice() else { panic!("one source") };
            assert_eq!(source.state, culprit_model::SourceState::Partial);
            assert!(!source.complete_scope);
            assert_eq!(captured.snapshot.metadata.database_event_visibility, unknown);
            let lacks = culprit_model::MissingRight::Named { rights: vec!["EVENT".into()] };
            assert_eq!(source.missing_right, (!unknown).then_some(lacks));
            let _ = io.finish();
        }
        let mut limits = budget();
        limits.max_snapshot_rows = 2;
        let mut io = reader(vec![event("a"), event("b"), event("c")]);
        let captured = capture(&mut io, target(), &limits).await.unwrap();
        assert_eq!(captured.snapshot.observations.len(), 2);
        assert_eq!(captured.snapshot.sources[0].stopped, Some(CollectionStop::RowLimit));
        assert!(!captured.snapshot.sources[0].complete_scope);
        let _ = io.finish();
    });
}
#[test]
fn duplicate_foreign_malformed_and_late_lookahead_rows_refuse_without_partial_repair() {
    crate::reads::testing::complete(async {
        let mut limits = budget();
        limits.max_snapshot_rows = 1;
        for rows in [
            vec![event("a"), event("a")],
            vec![event("a"), event("b").with_fields(&[("event_schema", Value::from("other"))])],
            vec![event("a"), event("b").with_fields(&[("last_started", Value::from("2026-11-20T12:00:00Z"))])],
            vec![event("a"), event("b").with_fields(&[("observed_at", Value::from("2026-11-20T13:00:00Z"))])],
        ] {
            let mut io = reader(rows);
            assert!(capture(&mut io, target(), &limits).await.is_err());
            let _ = io.finish();
        }
    });
}
#[test]
fn native_member_process_connection_database_role_setting_and_clock_changes_refuse_original_authority() {
    crate::reads::testing::complete(async {
        for (index, field, value) in [
            (6, "connection_id", Value::UInt(56)),
            (6, "database_name", Value::from("other")),
            (6, "read_only", Value::UInt(1)),
            (6, "innodb_read_only", Value::UInt(1)),
            (7, "server_uuid", Value::from("bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee")),
            (7, "event_scheduler", Value::from("ON")),
            (7, "observed_at", Value::from("2026-11-20T11:00:00Z")),
            (8, "uptime", Value::UInt(99)),
        ] {
            let mut rows = replies(vec![event("one")]);
            let original = std::mem::replace(&mut rows[index], Ok(vec![])).unwrap().remove(0);
            rows[index] = Ok(vec![original.with_fields(&[(field, value)])]);
            if field == "connection_id" {
                // What the login may do is only known of the first connection.
                rows.push(Ok(crate::grants::test_support::answer("SELECT, EVENT")));
            }
            let mut io = Read::with(rows);
            assert!(capture(&mut io, target(), &budget()).await.is_err(), "{field}");
            assert!(field != "connection_id" || io.replies.is_empty());
            let _ = io.finish();
        }
    });
}
#[test]
fn terminal_native_fences_never_continue_into_a_later_source_or_context() {
    crate::reads::testing::complete(async {
        for stop in [
            CollectionStop::TimedOut,
            CollectionStop::Cancelled,
            CollectionStop::CancellationUnconfirmed,
            CollectionStop::QueryLimit,
            CollectionStop::ByteLimit,
        ] {
            let mut rows = replies(vec![event("one")]);
            rows[5] = Err(stop.error());
            let mut io = Read::with(rows);
            assert_eq!(CollectionStop::from_error(&capture(&mut io, target(), &budget()).await.err().unwrap()), stop);
            assert_eq!(io.queries.len(), 6);
            let _ = io.finish();
        }
    });
}
#[test]
fn native_scheduler_and_replica_statuses_preserve_null_and_unknown_instead_of_a_failure_result() {
    for (native, expected) in [
        ("REPLICA_SIDE_DISABLED", MysqlEventStatus::ReplicaSideDisabled),
        ("SLAVESIDE_DISABLED", MysqlEventStatus::SlavesideDisabled),
        ("NEW_NATIVE_STATE", MysqlEventStatus::Unknown),
    ] {
        let row = event("one").with_fields(&[("status", Value::from(native))]);
        assert_eq!(jobs::decode_event(&row, "shop").unwrap().status, Some(expected));
    }
    assert!(!supported(Flavor::Mariadb, "10.5.25-MariaDB"));
    assert!(supported(Flavor::Mariadb, "11.8.9-MariaDB"));
}

#[test]
fn denied_event_rows_and_nullable_configuration_keep_independent_native_context_without_retry() {
    crate::reads::testing::complete(async {
        let mut rows = replies(vec![]);
        rows[5] = Err(Error::new(ErrorCode::PermissionDenied, "event catalog denied"));
        let mut io = Read::with(rows);
        let captured = capture(&mut io, target(), &budget()).await.unwrap();
        assert!(captured.snapshot.observations.is_empty());
        assert_eq!(captured.snapshot.metadata.scheduler_setting, Some(MysqlEventSchedulerSetting::Off));
        assert_eq!(captured.snapshot.sources[0].error_code, Some(ErrorCode::PermissionDenied));
        assert_eq!(
            captured.snapshot.sources[0].missing_right,
            Some(culprit_model::MissingRight::Named { rights: vec!["EVENT".into()] })
        );
        assert_eq!(io.queries.len(), 9);
        let _ = io.finish();
        let mut rows = replies(vec![event("known").with_fields(&[("source_scheduler", Value::Null)])]);
        for index in [1, 7] {
            let original = std::mem::replace(&mut rows[index], Ok(vec![])).unwrap().remove(0);
            rows[index] = Ok(vec![original.with_fields(&[("event_scheduler", Value::Null)])]);
        }
        let mut io = Read::with(rows);
        let captured = capture(&mut io, target(), &budget()).await.unwrap();
        assert_eq!(captured.snapshot.metadata.scheduler_setting, None);
        assert_eq!(captured.snapshot.observations.len(), 1);
        let _ = io.finish();
    });
}
#[test]
fn mariadb_uses_its_native_uid_and_status_clock_without_requiring_statement_instrumentation() {
    crate::reads::testing::complete(async {
        let mut rows = replies(vec![event("maria").with_fields(&[
            ("status", Value::from("SLAVESIDE_DISABLED")),
            ("source_member", Value::from("AAAAAAAAAAAAAAAAAAAAAAAAAAA=")),
        ])]);
        for index in [0, 6] {
            let original = std::mem::replace(&mut rows[index], Ok(vec![])).unwrap().remove(0);
            rows[index] = Ok(vec![
                original
                    .with_fields(&[("version", Value::from("11.8.9-MariaDB")), ("performance_schema", Value::UInt(0))]),
            ]);
        }
        for index in [1, 7] {
            let original = std::mem::replace(&mut rows[index], Ok(vec![])).unwrap().remove(0);
            rows[index] =
                Ok(vec![original.with_fields(&[("server_uid", Value::from("AAAAAAAAAAAAAAAAAAAAAAAAAAA="))])]);
        }
        let mut io = Read::with(rows);
        let captured = capture(&mut io, target(), &budget()).await.unwrap();
        assert!(captured.snapshot.context.has_qualified_local_owner());
        assert!(io.queries[1].0.contains("@@GLOBAL.server_uid"));
        assert!(!io.queries[1].0.contains("server_uuid"));
        assert!(io.queries[2].0.contains("information_schema.GLOBAL_STATUS"));
        let event = &captured.snapshot.observations[0].row;
        assert_eq!(event.status, Some(MysqlEventStatus::SlavesideDisabled));
        let _ = io.finish();
    });
}
#[test]
fn actual_data_frame_member_socket_role_or_configuration_change_cannot_borrow_matching_endpoints() {
    crate::reads::testing::complete(async {
        for (field, value) in [
            ("source_member", Value::from("bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee")),
            ("source_connection_id", Value::UInt(56)),
            ("source_read_only", Value::UInt(1)),
            ("source_innodb_read_only", Value::UInt(1)),
            ("source_scheduler", Value::from("ON")),
            ("source_time_zone", Value::from("+01:00")),
        ] {
            for row in [event("one"), empty()] {
                let mut io = reader(vec![row.with_fields(&[(field, value.clone())])]);
                assert!(capture(&mut io, target(), &budget()).await.is_err(), "{field}");
                let _ = io.finish();
            }
        }
    });
}

#[test]
fn zero_native_connection_identity_cannot_authorize_a_catalog_or_fall_back_to_an_empty_result() {
    crate::reads::testing::complete(async {
        let mut rows = replies(vec![event("one")]);
        let original = std::mem::replace(&mut rows[0], Ok(vec![])).unwrap().remove(0);
        rows[0] = Ok(vec![original.with_fields(&[("connection_id", Value::UInt(0))])]);
        let mut io = Read::with(rows);
        assert_eq!(
            CollectionStop::from_error(&capture(&mut io, target(), &budget()).await.err().unwrap()),
            CollectionStop::SourceUnavailable
        );
        assert_eq!(io.queries.len(), 1);
        let _ = io.finish();
    });
}
