use super::fixture::file_row;
use super::*;
use crate::deadlock_history::reads::database;
use crate::plan_capture::fixture::{event, whole_graph};
use crate::row::{NativeRow, Val};
use crate::session::ReadResult;
use crate::session::scripted::FakeRead;

fn scan_configuration() -> NativeRow {
    crate::row::replace(
        &crate::deadlock_history::reads::system_health::fixture::configuration(),
        &[("observed_at", Val::Text("2026-10-11T12:10:00Z".into()))],
    )
}

fn recent_reader(file_events: ReadResult<Vec<NativeRow>>, final_configuration: NativeRow) -> FakeRead {
    FakeRead::new(vec![
        Ok(vec![NativeRow::of(&[
            ("edition", Val::Int(3)),
            ("db", Val::Text("shop".into())),
            ("observed_at", Val::Text("2026-10-11T12:10:00Z".into())),
        ])]),
        Ok(vec![scan_configuration()]),
        file_events,
        Ok(vec![final_configuration]),
    ])
}

#[tokio::test]
async fn configured_file_history_keeps_fractional_events_and_unresolved_membership_without_database_grading() {
    let a = "2026-10-11T12:05:01.1234567Z";
    let b = "2026-10-11T12:05:01.1234568Z";
    let unnamed = event(b).replace(r#" currentdbname="shop""#, "");
    let mut io = recent_reader(Ok(vec![file_row(a, &event(a)), file_row(b, &unnamed)]), scan_configuration());
    let report = recent(&mut io, 1.0).await.unwrap();
    assert_eq!(report.scope, Some(MeasurementScope::Server));
    assert_eq!(report.deadlocks.len(), 2);
    assert_ne!(report.deadlocks[0].id, report.deadlocks[1].id);
    assert!(report.deadlocks.iter().any(|graph| { graph.processes.iter().all(|process| process.database.is_none()) }));
    assert!(report.recent_only && report.note.is_some());
    assert_eq!(io.calls.len(), 4);
    assert!(
        io.calls.iter().all(|call| !call.sql.contains("dm_xe_session_targets") && !call.sql.contains("target_data"))
    );
    assert_eq!(io.closed, 0, "scan caller retains close ownership");
}

#[tokio::test]
async fn database_scoped_session_owns_report_scope_even_when_graph_database_names_are_missing() {
    use crate::deadlock_history::reads::database::fixture::{configuration, event, target};
    let server = NativeRow::of(&[
        ("edition", Val::Int(5)),
        ("db", Val::Text("shop".into())),
        ("observed_at", Val::Text("2020-01-01T07:00:00Z".into())),
    ]);
    let mut io =
        FakeRead::new(vec![Ok(vec![server.clone()]), Ok(vec![configuration()]), Ok(vec![target(&[event(1)])])]);
    let report = recent(&mut io, 1.0).await.unwrap();
    assert_eq!(report.scope, Some(MeasurementScope::Database));
    assert_eq!(report.deadlocks.len(), 1);
    assert!(report.deadlocks[0].processes.iter().all(|process| process.database.is_none()));
    assert_eq!(io.calls.len(), 3);
    assert_eq!(io.closed, 0, "the caller still owns close");

    let mut io = FakeRead::new(vec![Ok(vec![server]), Err(invalid_data().into())]);
    let unavailable = recent(&mut io, 1.0).await.unwrap();
    assert_eq!(unavailable.scope, None);
    assert!(unavailable.deadlocks.is_empty());
    assert!(unavailable.note.is_some());
    assert_eq!(io.calls.len(), 2, "an unavailable database source has no server-wide fallback");
}

#[tokio::test]
async fn database_report_requires_an_active_intact_target_before_showing_empty_recent_history() {
    use crate::deadlock_history::reads::database::fixture::{configuration, ring, target};
    let server = NativeRow::of(&[
        ("edition", Val::Int(5)),
        ("db", Val::Text("shop".into())),
        ("observed_at", Val::Text("2020-01-01T07:00:00Z".into())),
    ]);
    let mut missing = FakeRead::new(vec![Ok(vec![server.clone()]), Ok(vec![])]);
    let report = recent(&mut missing, 1.0).await.unwrap();
    assert_eq!(report.scope, None);
    assert!(report.note.unwrap().contains(&t!("provider.mssql.deadlocks.session_required")));
    assert_eq!(missing.calls.len(), 2);

    for (row, scope) in [(ring(&[], 0, 1), None), (target(&[]), Some(MeasurementScope::Database))] {
        let mut io = FakeRead::new(vec![Ok(vec![server.clone()]), Ok(vec![configuration()]), Ok(vec![row])]);
        let report = recent(&mut io, 1.0).await.unwrap();
        assert_eq!(report.scope, scope);
        assert!(report.recent_only && report.deadlocks.is_empty());
    }
}

#[tokio::test]
async fn unavailable_relative_or_changed_file_configuration_does_not_claim_empty_server_history() {
    use crate::row::replace;
    for configuration in
        [vec![], vec![replace(&scan_configuration(), &[("file_path", Val::Text("log/system_health.xel".into()))])]]
    {
        let mut io = FakeRead::new(vec![
            Ok(vec![NativeRow::of(&[
                ("edition", Val::Int(3)),
                ("db", Val::Text("shop".into())),
                ("observed_at", Val::Text("2026-10-11T12:10:00Z".into())),
            ])]),
            Ok(configuration),
        ]);
        let report = recent(&mut io, 1.0).await.unwrap();
        assert_eq!(report.scope, None);
        assert!(report.deadlocks.is_empty() && report.note.is_some());
        assert_eq!(io.calls.len(), 2, "no ring/runtime path fallback");
    }
    let mut io = recent_reader(Ok(vec![]), replace(&scan_configuration(), &[("event_session_id", Val::Int(2))]));
    let changed = recent(&mut io, 1.0).await.unwrap();
    assert_eq!(changed.scope, None);
    assert!(changed.deadlocks.is_empty() && changed.note.is_some());
    assert_eq!(io.calls.len(), 4);
}

#[tokio::test]
async fn recent_deadlock_refusals_show_only_classified_parser_diagnostics() {
    use crate::row::replace;
    let xml = "<RingBufferTarget>\n<private-event-sample></wrong></RingBufferTarget>";
    let server = NativeRow::of(&[
        ("edition", Val::Int(5)),
        ("db", Val::Text("sample".into())),
        ("observed_at", Val::Text("2026-10-11T12:10:00Z".into())),
    ]);
    let target = database::fixture::target_xml(xml);
    let mut io = FakeRead::new(vec![Ok(vec![server]), Ok(vec![database::fixture::configuration()]), Ok(vec![target])]);
    let report = recent(&mut io, 1.0).await.unwrap();
    assert_eq!(report.scope, None);
    let wire = serde_json::to_string(&report).unwrap();
    let note = report.note.unwrap();
    assert!(note.starts_with(&database_session_unreadable(&invalid_data()).render()));
    assert!(note.ends_with("mismatched XML tags at line 2, column 23"), "{note}");
    assert!(!wire.contains("private-event-sample"));

    let xml = "<deadlock>\n<private-file-event></wrong></deadlock>";
    let row = replace(
        &file_row("2026-10-11T12:05:01Z", xml),
        &[("file_name", Val::Text("/logs/private-file-marker/health.xel".into()))],
    );
    let mut io = recent_reader(Ok(vec![row]), scan_configuration());
    let report = recent(&mut io, 1.0).await.unwrap();
    assert_eq!(report.scope, None);
    let wire = serde_json::to_string(&report).unwrap();
    let note = report.note.unwrap();
    assert!(note.starts_with(&t!("provider.mssql.deadlocks.configured_file_unavailable")));
    assert!(note.ends_with("mismatched XML tags at line 2, column 21"), "{note}");
    assert!(!wire.contains("private-file-event") && !wire.contains("private-file-marker"));
}

#[tokio::test]
async fn successful_empty_file_history_has_observed_server_scope_without_proving_retention() {
    let mut io = recent_reader(Ok(vec![]), scan_configuration());
    let report = recent(&mut io, 1.0).await.unwrap();
    assert_eq!(report.scope, Some(MeasurementScope::Server));
    assert!(report.deadlocks.is_empty() && report.recent_only && report.note.is_some());
    assert_eq!(io.calls.len(), 4);
}

#[tokio::test]
async fn recent_refuses_invalid_and_out_of_range_windows_without_clamping() {
    for invalid_hours in [0.0, 0.5, -1.0, f64::NAN, f64::INFINITY, 24.0 * 30.0 + 1.0] {
        let mut io = FakeRead::new(vec![]);
        let err = recent(&mut io, invalid_hours)
            .await
            .expect_err("out-of-range deadlock window must be refused without clamping");
        assert_eq!(err.code, culprit_model::ErrorCode::InvalidInput, "hours={invalid_hours}");
        assert!(io.calls.is_empty(), "invalid window must fail before querying");
    }
}

/// OBJECT_NAME waits for an object that somebody is changing, and one of them would cost every lock of the list. SQL
/// Server lists all of its locks for each read of them.
#[test]
fn the_names_of_locks_never_wait_for_an_object_that_is_being_changed() {
    let sql = lock_waits_sql();
    let (guard, names) = sql.rsplit_once("END CATCH;").unwrap();
    assert!(guard.contains("SET LOCK_TIMEOUT 0;"), "{sql}");
    assert!(names.contains("CASE WHEN w.database_id=DB_ID() THEN (SELECT its_schema.name"), "{sql}");
    assert!(names.contains("WHEN w.resource='OBJECT' AND CHARINDEX(CONCAT(':',w.database_id,':',w.entity)"), "{sql}");
    assert_eq!(sql.matches("sys.dm_tran_locks").count(), 1);
}

/// The locks say themselves who waits for them. The view of the waiting tasks says it too, but it gets slow just when
/// hundreds of them wait.
#[test]
fn locks_are_listed_only_while_a_request_or_one_of_its_parallel_tasks_can_wait_for_one() {
    let sql = lock_waits_sql();
    let (condition, listed) = sql.split_once(" INSERT @waits SELECT request_session_id,request_mode").unwrap();
    assert!(condition.contains("IF NOT EXISTS(SELECT 1 FROM sys.dm_exec_requests WHERE session_id<>@@SPID"), "{sql}");
    assert!(condition.contains(" SET @list='read';\nELSE\nBEGIN\n"), "nobody waits, and that is known: {sql}");
    assert!(condition.contains("(wait_type LIKE 'LCK[_]M%' OR wait_type LIKE 'CX%'))"), "{sql}");
    assert!(
        listed.contains("FROM sys.dm_tran_locks WHERE request_status<>N'GRANT' AND request_session_id<>@@SPID"),
        "{sql}"
    );
    assert!(!sql.contains("sys.dm_os_waiting_tasks"), "{sql}");
}

/// Live says that it doesn't know the locks. An empty list would say that nobody waits.
#[tokio::test]
async fn a_list_of_locks_that_was_not_read_is_not_an_empty_one() {
    let row = |list: &str, session: Val| {
        NativeRow::of(&[
            ("list", Val::Text(list.into())),
            ("locks_held", Val::Int(300_000)),
            ("cpu_ms", Val::Int(400)),
            ("session_id", session),
            ("mode", Val::Text("X".into())),
            ("resource", Val::Text("KEY".into())),
            ("object_name", Val::Null),
            ("index_name", Val::Null),
        ])
    };
    let read = async |rows| lock_waits(&mut FakeRead::new(vec![Ok(rows)])).await;
    assert!(read(vec![row("read", Val::Null)]).await.unwrap().waits.is_empty());
    let waiting = read(vec![row("read", Val::Text("61".into())), row("read", Val::Text("61".into()))]).await.unwrap();
    assert_eq!(waiting.cost.cpu_ms, Some(400), "Live rests for as long as that asks for");
    assert_eq!(waiting.waits.iter().map(|wait| wait.session.as_str()).collect::<Vec<_>>(), ["61"]);
    for (list, message) in
        [("too-long", t!("provider.mssql.locks.too_many")), ("unknown", t!("provider.mssql.locks.not_counted"))]
    {
        assert_eq!(read(vec![row(list, Val::Null)]).await.unwrap_err().message, message);
    }
}

/// The collector and the app read it from the files of the server or from the ring buffer, and somebody imports a file of
/// events or pastes a graph that Management Studio saved.
#[tokio::test]
async fn one_deadlock_has_one_id_in_every_reader_and_a_value_never_changes_it() {
    use super::database::fixture as ring;
    use culprit_mssql_portable::plan::{ExtendedEventsFormat, deadlocks::parse_deadlock_xml};
    use culprit_protocol::own_logs::{LogRecords, SuppliedLog};

    let at = "2020-01-01T06:00:30.1533333Z";
    let read = async |value: &str| {
        let graph = whole_graph(value);
        let event = |name: &str| {
            format!(
                r#"<event name="{name}" package="sqlserver" timestamp="{at}"><action name="event_sequence" package="package0"><value>7</value></action><data name="xml_report"><value>{graph}</value></data></event>"#
            )
        };
        let file = native::fixture::decode(&file_row(at, &event("xml_deadlock_report"))).unwrap();
        let target = ring::target(&[event("database_xml_deadlock_report")]);
        let mut io = FakeRead::new(vec![Ok(vec![ring::configuration()]), Ok(vec![target])]);
        let window = ("2020-01-01T06:00:00Z", "2020-01-01T07:00:00Z");
        let buffer = ring::read(&mut io, "db", window.0, window.1, 10, false).await.unwrap();
        let exported = format!("<events>{}</events>", event("xml_deadlock_report"));
        let imported: LogRecords<_, ()> = crate::native_failures::extended_events::decode_supplied(
            &SuppliedLog { bytes: exported.as_bytes(), limits: Default::default(), complete: true, artifact: "file" },
            ExtendedEventsFormat::Xml,
        );
        [
            file.graphs[0].id.clone(),
            buffer[0].graphs[0].id.clone(),
            imported.events.unwrap().deadlocks[0].graph.id.clone(),
            parse_deadlock_xml(&graph, "pasted").unwrap()[0].id.clone(),
        ]
    };
    let ids = read("8194443284a0").await;
    assert_eq!(ids, std::array::from_fn(|_| ids[0].clone()));
    assert_eq!(ids, read("61a06abd401c").await);
}
