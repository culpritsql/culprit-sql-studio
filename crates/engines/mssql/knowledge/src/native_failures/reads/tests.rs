use super::fixture::{
    azure_database, database_ring, database_session, error_xml, newest_events, sys_health_config, xel_row,
};
use super::*;
use crate::instance::fixture::{azure_metadata, epoch, metadata};
use crate::native_failures::extended_events::MssqlExtendedEventKind;
use crate::row::{Val, replace};
use crate::scan::areas::native_failures::collect_from;
use crate::session::SqlServerSession;
use crate::session::scripted::FakeRead;
use culprit_model::{SourceState, coverage::UnreadLog};

fn attention_xml(at: &str, sql: &str) -> String {
    format!(
        "<event name=\"attention\" package=\"sqlserver\" timestamp=\"{at}\"><data name=\"duration\"><value>2500000</value></data><action name=\"session_id\" package=\"sqlserver\"><value>59</value></action><action name=\"client_app_name\" package=\"sqlserver\"><value>checkout-api</value></action><action name=\"sql_text\" package=\"sqlserver\"><value>{sql}</value></action></event>"
    )
}

#[tokio::test]
async fn same_buffer_file_offset_and_identical_events_stay_distinct_and_mid_buffer_caps_hold_back_watermarks() {
    let config = sys_health_config();
    let at = "2026-10-11T12:00:00.1234567Z";
    let identical = attention_xml(at, "SELECT 'secret-literal' WHERE order_id = 42");
    let fatal = error_xml("2026-10-11T12:00:00.2234567Z", 701, 17, false);
    let file_a = "/var/opt/mssql/log/system_health_0_100.xel";
    let rows = vec![
        xel_row(file_a, 512, at, &identical),
        xel_row(file_a, 512, at, &identical),
        xel_row(file_a, 1024, "2026-10-11T12:00:00.2234567Z", &fatal),
        xel_row(
            file_a,
            1024,
            "2026-10-11T12:00:00.3234567Z",
            &error_xml("2026-10-11T12:00:00.3234567Z", 1222, 16, false),
        ),
    ];

    // Limit = 3 cuts right inside buffer offset 1024 (row 2 and row 3 share offset 1024).
    let mut io = FakeRead::new(vec![Ok(vec![config.clone()]), Ok(rows.clone())]);
    let target = SystemHealthEventTarget::read(&mut io).await.unwrap();
    let before = XelBufferWatermark { file_name: file_a.into(), file_offset: 0 };
    let mid_buffer = target.read_incremental(&mut io, Some(&before), 3).await.unwrap();
    assert_eq!(mid_buffer.observations.len(), 3);
    assert_ne!(mid_buffer.observations[0].position, mid_buffer.observations[1].position);
    assert_eq!(
        mid_buffer.observations[0].kind,
        MssqlExtendedEventKind::Attention { native_duration: Some("2500000".into()) }
    );
    assert_eq!(mid_buffer.observations[1].kind, mid_buffer.observations[0].kind);
    assert!(!serde_json::to_string(&mid_buffer.observations).unwrap().contains("secret-literal"));
    assert!(mid_buffer.truncated);
    assert!(mid_buffer.partial_buffer, "cap occurred mid-buffer at offset 1024");
    assert!(!mid_buffer.complete_scope, "mid-buffer cap must retain partial coverage");
    assert_eq!(
        mid_buffer.completed_watermark,
        Some(XelBufferWatermark { file_name: file_a.into(), file_offset: 512 }),
        "never advance initial_offset to buffer 1024 before all of buffer 1024 has been read"
    );
    assert!(!io.calls[1].sql.contains("ORDER BY"), "a read that goes on needs the order of the files");
    assert!(io.calls.iter().all(|call| !call.sql.contains("dm_xe_session_targets")));

    // Complete read of all 4 rows advances watermark to 1024 and marks unfiltered full event set complete.
    let mut io_full = FakeRead::new(vec![Ok(vec![newest_events(4)]), Ok(rows)]);
    let complete = target.read_incremental(&mut io_full, None, 10).await.unwrap();
    assert_eq!(complete.observations.len(), 4);
    assert!(!complete.truncated && !complete.partial_buffer && !complete.has_row_gap);
    assert!(complete.complete_scope);
    assert_eq!(complete.completed_watermark, Some(XelBufferWatermark { file_name: file_a.into(), file_offset: 1024 }));

    // Predicated session (default system_health behavior) stays partial even when every returned row is read.
    let predicated_config = replace(&config, &[("has_event_predicate", Val::Int(1))]);
    let mut io_pred = FakeRead::new(vec![Ok(vec![predicated_config]), Ok(vec![newest_events(0)])]);
    let predicated_target = SystemHealthEventTarget::read(&mut io_pred).await.unwrap();
    let empty_predicated = predicated_target.read_incremental(&mut io_pred, None, 10).await.unwrap();
    assert!(!empty_predicated.complete_scope, "filtered system_health must never claim complete absence");
}

#[tokio::test]
async fn a_full_answer_keeps_the_newest_failures_and_leaves_out_the_oldest() {
    let file = "/var/opt/mssql/log/system_health_0_100.xel";
    let row = |offset: i64, second: u32| {
        let at = format!("2026-10-11T12:00:0{second}.0000000Z");
        xel_row(file, offset, &at, &error_xml(&at, 701, 17, false))
    };
    let buffer = |file_offset| Some(XelBufferWatermark { file_name: file.into(), file_offset });
    // The server sends the newest that fit, in any order: here three events in the buffer 1024 and two in the buffer 512.
    let events = [row(512, 1), row(512, 2), row(1024, 3), row(1024, 4), row(1024, 5)];
    for (limit, seconds, truncated, partial_buffer, watermark) in [
        (2, vec![4, 5], true, true, None),
        (3, vec![3, 4, 5], true, false, buffer(1024)),
        (4, vec![2, 3, 4, 5], true, true, buffer(1024)),
        (5, vec![1, 2, 3, 4, 5], false, false, buffer(1024)),
    ] {
        let mut sent = events[events.len().saturating_sub(limit + 1)..].to_vec();
        sent.rotate_left(1);
        let border = newest_events(events.len() as i64);
        let mut io = FakeRead::new(vec![Ok(vec![sys_health_config()]), Ok(vec![border]), Ok(sent)]);
        let target = SystemHealthEventTarget::read(&mut io).await.unwrap();
        let batch = target.read_incremental(&mut io, None, limit).await.unwrap();
        let kept: Vec<_> = batch.observations.iter().map(|event| event.timestamp.clone().unwrap()).collect();
        let expected: Vec<_> = seconds.iter().map(|second| format!("2026-10-11T12:00:0{second}.0000000Z")).collect();
        assert_eq!(kept, expected, "{limit}");
        assert_eq!((batch.truncated, batch.partial_buffer), (truncated, partial_buffer), "{limit}");
        assert_eq!((batch.complete_scope, batch.completed_watermark), (!truncated, watermark), "{limit}");
    }
}

#[tokio::test]
async fn a_flooded_server_gives_its_newest_failures_and_says_how_far_back_they_go() {
    let file = "/var/opt/mssql/log/system_health_0_100.xel";
    let at = "2026-10-11T12:00:05.0000000Z";
    let event = xel_row(file, 2048, at, &error_xml(at, 701, 17, false));
    let before = |time: &str| Some(UnreadLog::Before { time: canonical_time(time).unwrap() });
    let oldest = || ("oldest", Val::Text("2026-10-11T12:00:04.0000000".into()));
    let since = || ("read_since", Val::Text("2026-10-11T11:00:00.0000000Z".into()));
    for (found, changed, events, unread) in [
        // One more than fits: the time of the oldest that stays.
        (2, vec![oldest(), ("buffer_before", Val::Int(1024))], 2, before(at)),
        // All of the files that were read fit, but there was no time for an older one.
        (1, vec![since()], 1, before("2026-10-11T11:00:00.0000000Z")),
        (0, vec![since()], 0, before("2026-10-11T11:00:00.0000000Z")),
        // The newest file alone takes too long.
        (
            0,
            vec![("path", Val::Null), ("unread_file", Val::Text(file.into())), ("unread_bytes", Val::Int(104_857_600))],
            0,
            Some(UnreadLog::NewestFile { file: file.into(), bytes: 104_857_600 }),
        ),
        // Everything was read.
        (1, vec![], 1, None),
        (0, vec![], 0, None),
    ] {
        let border = replace(&newest_events(found), &changed);
        let sent = vec![event.clone(); events];
        let mut io = FakeRead::new(vec![Ok(vec![sys_health_config()]), Ok(vec![border]), Ok(sent)]);
        let target = SystemHealthEventTarget::read(&mut io).await.unwrap();
        let batch = target.read_incremental(&mut io, None, 1).await.unwrap();
        assert_eq!(batch.unread, unread);
        assert_eq!(batch.observations.len(), events.min(1));
        assert_eq!((batch.truncated, batch.complete_scope), (unread.is_some(), unread.is_none()));
        assert_eq!(io.calls.len(), if events == 0 { 2 } else { 3 }, "without an event there is no text to fetch");
        if found == 2 {
            let [.., SqlParameter::Text(path), SqlParameter::Integer(buffer), SqlParameter::Text(from), _] =
                io.calls[2].parameters.as_slice()
            else {
                panic!("{:?}", io.calls[2].parameters)
            };
            assert_eq!((path.as_str(), *buffer, from.as_str()), (file, 1024, "2026-10-11T12:00:04.0000000"));
        }
    }
    // Without a list of the files nobody knows which one takes too long, or its size.
    let unknown = replace(&newest_events(0), &[("unread_file", Val::Text("/log/system_health_*.xel".into()))]);
    let mut io = FakeRead::new(vec![Ok(vec![sys_health_config()]), Ok(vec![unknown])]);
    let target = SystemHealthEventTarget::read(&mut io).await.unwrap();
    let error = target.read_incremental(&mut io, None, 1).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
}

#[test]
fn each_kind_of_failure_is_asked_for_by_its_own_name() {
    let (times, texts) = (newest_events_sql(), system_health_events_sql(false));
    assert!(times.contains("CHOOSE(@kind,N'error_reported',N'attention',N'xml_deadlock_report')"), "{times}");
    assert!(times.contains("WHERE object_name=@name"), "{times}");
    for name in ["error_reported", "attention", "xml_deadlock_report"] {
        assert_eq!(texts.matches(&format!("WHERE object_name=N'{name}'")).count(), 1, "{texts}");
    }
    for sql in [&times, &texts] {
        // For a list of names SQL Server decodes every event of every file, and 50 MB of them already took longer than
        // the second that the read has.
        assert!(!sql.contains(" IN ("), "{sql}");
    }
    // Reading a full file at once can take longer than that second, and then nothing of it would be left.
    assert!(times.contains("SELECT TOP (@step)"), "{times}");
    assert!(times.contains("WHILE @kind<=3 AND SYSUTCDATETIME()<DATEADD(ms,700,@started)"), "{times}");
    // Sorting all events with their text would write tens of megabytes to tempdb, so the first pass must not have it.
    assert!(!times.contains("event_data"), "{times}");
}

#[test]
fn the_newest_events_are_found_without_query_memory() {
    let (times, texts) = (newest_events_sql(), system_health_events_sql(false));
    // Events of the same millisecond can be more than fit, and then the newest must stay. The key has them in that order.
    assert!(texts.contains("PRIMARY KEY(timestamp_utc,event)"), "{texts}");
    assert!(texts.ends_with("FROM @found f ORDER BY f.timestamp_utc DESC OPTION(MAXDOP 1)"), "{texts}");
    assert!(times.contains("PRIMARY KEY(path,kind,file_offset,event),UNIQUE(timestamp_utc,event)"), "{times}");
    // Each of these made the server sort: an order that no key has, the largest value in a condition, and an unknown
    // number of rows for a table with a key.
    assert_eq!(times.matches("ORDER BY").count(), 1, "{times}");
    assert_eq!(texts.matches("ORDER BY").count(), 1, "{texts}");
    assert!(times.contains("AND kind=@kind AND file_offset=@whole;"), "{times}");
    assert!(times.contains("OPTIMIZE FOR(@step=1)") && texts.contains("OPTIMIZE FOR(@every=1)"), "{times}\n{texts}");
}

#[tokio::test]
async fn the_files_of_a_new_server_are_found_by_their_bare_name() {
    for (configured, folder, pattern) in [
        ("system_health.xel", "", "system_health_*.xel"),
        ("/var/opt/mssql/log/system_health.xel", "/var/opt/mssql/log/", "system_health_*.xel"),
        (r"D:\Log\system_health.XEL", r"D:\Log\", "system_health_*.XEL"),
        (r"\\files\events\system_health.xel", r"\\files\events\", "system_health_*.xel"),
    ] {
        let config = replace(&sys_health_config(), &[("file_path", Val::Text(configured.into()))]);
        let mut io = FakeRead::new(vec![Ok(vec![config]), Ok(vec![newest_events(0)])]);
        let target = SystemHealthEventTarget::read(&mut io).await.unwrap();
        target.read_incremental(&mut io, None, 3).await.unwrap();
        let [_, SqlParameter::Text(sent_folder), SqlParameter::Text(sent_pattern)] = io.calls[1].parameters.as_slice()
        else {
            panic!("{:?}", io.calls[1].parameters)
        };
        assert_eq!((sent_folder.as_str(), sent_pattern.as_str()), (folder, pattern), "{configured}");
    }
    for refused in [
        r"log\system_health.xel",
        "log/system_health.xel",
        "D:system_health.xel",
        "https://files.fixture.invalid/events/system_health.xel",
        "system_*.xel",
        "system_health",
        "system_health.txt",
        ".xel",
        "/var/opt/mssql/log/.xel",
    ] {
        let config = replace(&sys_health_config(), &[("file_path", Val::Text(refused.into()))]);
        let mut io = FakeRead::new(vec![Ok(vec![config])]);
        let error = SystemHealthEventTarget::read(&mut io).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::Unsupported, "{refused}");
    }
}

#[tokio::test]
async fn a_scan_of_a_server_with_failures_stays_within_the_limit_of_its_statements() {
    let at = "2020-01-01T06:00:00.0000000Z";
    let event = xel_row("/var/opt/mssql/log/system_health_0_100.xel", 512, at, &error_xml(at, 701, 17, false));
    let limit = bounded_budget(&CollectionBudget::default()).max_queries;
    let mut io = FakeRead::new(vec![
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![sys_health_config()]),
        Ok(vec![newest_events(1)]),
        Ok(vec![event]),
        Ok(vec![sys_health_config()]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
    ])
    .with_query_limit(limit);
    let (found, coverage) = collect_from(&mut io, "sql.fixture.invalid", 1433).await;
    assert_eq!(found.map(|found| found.observations.len()), Some(1), "{:?}", coverage.outcomes());
}

#[tokio::test]
async fn missing_config_oversized_targets_permissions_and_database_session_guards_never_touch_azure_dl() {
    // Missing configuration -> Unsupported.
    let mut missing = FakeRead::new(vec![Ok(vec![])]);
    assert_eq!(SystemHealthEventTarget::read(&mut missing).await.unwrap_err().code, ErrorCode::Unsupported);

    // Oversized file target -> ByteLimit.
    let oversized = replace(&sys_health_config(), &[("max_file_size_mb", Val::Int(2048))]);
    let mut io_big = FakeRead::new(vec![Ok(vec![oversized])]);
    assert_eq!(
        CollectionStop::from_error(&SystemHealthEventTarget::read(&mut io_big).await.unwrap_err()),
        CollectionStop::ByteLimit
    );

    // Permission denied attaches explicit least-privilege hint without session changes.
    let denied = Error::new(ErrorCode::PermissionDenied, "VIEW SERVER STATE denied");
    let mut io_denied = FakeRead::new(vec![Err(ReadError::Source(denied))]);
    let err = SystemHealthEventTarget::read(&mut io_denied).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert!(err.hint.is_some());

    // Azure SQL Database missing `culprit_events` returns explicit setup guidance and never queries `dl`.
    let mut io_azure = FakeRead::new(vec![Ok(vec![azure_metadata()]), Ok(vec![azure_database()]), Ok(vec![])]);
    let (_, coverage) = collect_from(&mut io_azure, "azure.fixture.invalid", 1433).await;
    assert_eq!(
        coverage.outcomes().into_iter().find(|o| o.source == sources::NATIVE_FAILURES.name).unwrap().state,
        SourceState::Unavailable
    );
    assert!(io_azure.calls.iter().all(|call| !call.sql.contains("'dl'") && !call.sql.contains("N'dl'")));
    assert!(io_azure.calls.iter().any(|call| {
        call.parameters.iter().any(|param| matches!(param, SqlParameter::Text(value) if value == DATABASE_SESSION))
    }));

    // Approved database `culprit_events` ring-buffer exports cleanly with database incarnation + session epoch.
    let mut io_db_ok =
        FakeRead::new(vec![Ok(vec![azure_database()]), Ok(vec![database_session()]), Ok(vec![database_ring()])]);
    let db_context = database_identity::read_azure(&mut io_db_ok).await.unwrap();
    let captured = read_database_session(&mut io_db_ok, &db_context, "azure.fixture.invalid", 1433, 16).await.unwrap();
    assert!(captured.frame.complete_scope);
    let mut frame = captured.frame;
    frame.redact_statements(io_db_ok.engine().grammar());
    assert_eq!(frame.observations.len(), 1);
    assert!(crate::native_failures::extended_events::permits_unidentified_member(
        &frame.target,
        &frame.partition,
        crate::native_failures::extended_events::MSSQL_DATABASE_EVENTS_SOURCE,
    ));
    let snapshot = crate::native_failures::extended_events::MssqlExtendedEventsSnapshot::from_observations(
        crate::native_failures::extended_events::MSSQL_DATABASE_EVENTS_SOURCE.into(),
        frame.observed_from,
        frame.observed_until,
        None,
        frame.observations,
    )
    .unwrap();
    assert!(snapshot.is_valid());
}
