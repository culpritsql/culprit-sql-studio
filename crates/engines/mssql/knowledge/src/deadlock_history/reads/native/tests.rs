use super::fixture::{decode, read};
use super::*;
use crate::deadlock_history::reads::fixture::file_row;
use crate::plan_capture::fixture::{KEY_LOOKUP_XDL, event};
use crate::row::Val;
use crate::session::scripted::FakeRead;

#[tokio::test]
async fn malformed_file_rows_produce_a_position_without_the_graph_xml() {
    let xml = "<deadlock>\n<marker-plan value='marker-plan'></wrong></deadlock>";
    let mut io = FakeRead::new(vec![Ok(vec![file_row("2026-10-11T12:05:01Z", xml)])]);
    let error = read_file(
        &mut io,
        "/var/opt/mssql/log/system_health_*.xel",
        "2026-10-11T12:00:00Z",
        "2026-10-11T12:10:00Z",
        50,
        true,
    )
    .await
    .err()
    .unwrap()
    .error;
    assert_eq!(io.calls.len(), 1);
    assert!(io.calls[0].sql.contains("sys.fn_xe_file_target_read_file"));
    assert_eq!(error.code, culprit_model::ErrorCode::InvalidInput);
    assert!(!format!("{error:?}").contains("marker-plan"), "{error:?}");
    assert!(!serde_json::to_string(&error).unwrap().contains("marker-plan"), "{error:?}");
    assert!(error.message.contains("mismatched XML tags at line 2, column 34"), "{error}");
}

#[test]
fn original_file_xml_revalidation_keeps_its_safe_failure() {
    // The graph reader normalizes clipboard whitespace. The native file contract also checks the original XML.
    let at = "2026-10-11T12:05:01Z";
    let valid = event(at);
    assert!(decode(&file_row(at, &valid)).is_ok());
    let prefixed = format!("\u{feff}\u{feff}{valid}");
    assert_eq!(
        culprit_mssql_portable::plan::deadlocks::parse_with_time(&prefixed, "system_health", Some(at)).unwrap().len(),
        1
    );
    let row = crate::row::replace(
        &file_row(at, &prefixed),
        &[("file_name", Val::Text("/logs/private-file-marker/health.xel".into()))],
    );
    let error = decode(&row).err().unwrap();
    assert_eq!(error.code, culprit_model::ErrorCode::QueryFailed);
    assert_eq!(error.hint.as_deref(), Some("invalid syntax at line 1, column 2"));
    assert!(!serde_json::to_string(&error).unwrap().contains("private-file-marker"));
}

/// Where it stands in which file is part of the proof that it's unchanged, and the ID stays.
#[test]
fn a_deadlock_keeps_its_id_in_a_copy_of_its_file_and_at_another_place() {
    let at = "2026-10-11T12:05:01.1234567Z";
    let xml = event(at);
    let row = file_row(at, &xml);
    let first = decode(&row).unwrap();
    let replay = decode(&row).unwrap();
    assert_eq!(first.at, first.graphs[0].at.as_deref().unwrap());
    assert_eq!(first.at, "2026-10-11T12:05:01.123456700Z");
    assert_eq!((&first.proof, &first.graphs), (&replay.proof, &replay.graphs));
    for moved in [
        ("file_name", Val::Text("/var/opt/mssql/log/system_health_1_134388425128000000.xel".into())),
        ("file_offset", Val::Int(1024)),
    ] {
        let moved = decode(&crate::row::replace(&row, &[moved])).unwrap();
        assert_ne!(first.proof, moved.proof);
        assert_eq!(first.graphs, moved.graphs);
    }
    let later_at = "2026-10-11T12:05:01.1234568Z";
    let later = decode(&file_row(later_at, &event(later_at))).unwrap();
    assert_eq!(first.offset, later.offset, "multiple native events can share one file-buffer offset");
    assert_ne!(first.graphs[0].id, later.graphs[0].id);
    assert_eq!(first.graphs.len(), 1, "shared file history is not attributed by database labels");
}

#[test]
fn native_row_clock_precedes_identity_and_conflicting_or_invalid_event_clocks_are_refused() {
    let at = "2026-10-11T12:05:01.1234567Z";
    let bare = decode(&file_row(at, KEY_LOOKUP_XDL)).unwrap();
    let wrapped = decode(&file_row(at, &event(at))).unwrap();
    assert_eq!(bare.graphs, wrapped.graphs);
    assert_ne!(bare.proof, wrapped.proof, "the proof covers the original XML");
    for event_at in ["2026-10-11T12:05:01.1234568Z", "2026-10-11T12:05:01.1234567", "bad-clock"] {
        assert!(decode(&file_row(at, &event(event_at))).is_err());
    }
    assert!(decode(&file_row("2026-10-11T12:05:01.1234567", &event(at))).is_err());
    for missing in [
        r#"<event name="xml_deadlock_report" timestamp="2026-10-11T12:05:01.1234567Z"><data name="xml_report"><value/></data></event>"#,
        r#"<event name="xml_deadlock_report" timestamp="bad-clock"><data name="xml_report"><value/></data></event>"#,
    ] {
        assert!(decode(&file_row(at, missing)).is_err(), "a selected report without a graph is not empty success");
    }
}

#[tokio::test]
async fn the_app_gives_a_deadlock_the_id_that_the_collector_gives_it() {
    use crate::deadlock_history::reads::system_health::fixture::configuration;
    use crate::row::NativeRow;
    let at = "2020-01-01T06:00:01.1234567Z";
    let later = "2020-01-01T06:00:01.1234568Z";
    let rows = vec![file_row(at, &event(at)), file_row(later, &event(later))];
    let mut native = FakeRead::new(vec![Ok(rows.clone())]);
    let direct = read_file(
        &mut native,
        "/configured/system_health_*.xel",
        "2020-01-01T06:00:00Z",
        "2020-01-01T06:02:00Z",
        50,
        false,
    )
    .await
    .unwrap();
    let server = NativeRow::of(&[
        ("edition", Val::Int(3)),
        ("db", Val::Text("display-only-db".into())),
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
    ]);
    let mut interactive =
        FakeRead::new(vec![Ok(vec![server]), Ok(vec![configuration()]), Ok(rows), Ok(vec![configuration()])]);
    let report = crate::deadlock_history::reads::recent(&mut interactive, 1.0).await.unwrap();
    assert_eq!(report.deadlocks.len(), 2);
    let mut expected = direct.iter().flat_map(|event| &event.graphs).map(|graph| graph.id.clone()).collect::<Vec<_>>();
    let mut actual = report.deadlocks.iter().map(|graph| graph.id.clone()).collect::<Vec<_>>();
    expected.sort();
    actual.sort();
    assert_eq!(actual, expected, "scan and collector share one decoder");
    assert_ne!(actual[0], actual[1]);
    assert_eq!(report.scope, Some(culprit_model::MeasurementScope::Server));
    assert!(report.recent_only && report.note.is_some());
    assert_eq!((native.calls.len(), interactive.calls.len()), (1, 4));
    assert_eq!((native.closed, interactive.closed), (0, 0), "the same caller retains close ownership");
}

#[tokio::test]
async fn system_health_uses_native_configured_paths_and_rechecks_the_same_owner_without_flushing_views() {
    use crate::deadlock_history::reads::system_health::fixture::configuration;
    use crate::row::replace;
    for (path, pattern) in [
        ("/var/opt/mssql/log/system_health.xel", "/var/opt/mssql/log/system_health_*.xel"),
        (r"C:\SQL logs\health's events.xel", r"C:\SQL logs\health's events_*.xel"),
    ] {
        for newest_first in [false, true] {
            let configured = replace(&configuration(), &[("file_path", Val::Text(path.into()))]);
            let mut io = FakeRead::new(vec![Ok(vec![configured.clone()]), Ok(vec![]), Ok(vec![configured])]);
            assert!(
                read(
                    &mut io,
                    Origin::SystemHealth,
                    "unused-label",
                    "2020-01-01T06:00:00Z",
                    "2020-01-01T07:00:00Z",
                    10,
                    newest_first
                )
                .await
                .unwrap()
                .is_empty()
            );
            assert_eq!(io.calls.len(), 3);
            assert!(matches!(&io.calls[1].parameters[3], SqlParameter::Text(bound) if bound==pattern));
            assert!(!io.calls[1].sql.contains(path));
            let order = if newest_first { " DESC" } else { " ASC" };
            assert!(io.calls[1].sql.contains(order));
            assert!(
                io.calls
                    .iter()
                    .all(|call| !call.sql.contains("dm_xe_session_targets") && !call.sql.contains("target_data"))
            );
        }
    }
}

#[tokio::test]
async fn unavailable_or_changed_native_file_configuration_never_becomes_successful_empty_history() {
    use crate::deadlock_history::reads::system_health::fixture::configuration;
    use crate::row::replace;
    let mut io = FakeRead::new(vec![Ok(vec![replace(
        &configuration(),
        &[("file_path", Val::Text("log/system_health.xel".into()))],
    )])]);
    assert_eq!(
        read(&mut io, Origin::SystemHealth, "db", "2020-01-01T06:00:00Z", "2020-01-01T07:00:00Z", 10, false)
            .await
            .err()
            .unwrap()
            .code,
        culprit_model::ErrorCode::Unsupported
    );
    assert_eq!(io.calls.len(), 1);
    let mut dropped = FakeRead::new(vec![Ok(vec![configuration()]), Ok(vec![]), Ok(vec![])]);
    let missing =
        read(&mut dropped, Origin::SystemHealth, "db", "2020-01-01T06:00:00Z", "2020-01-01T07:00:00Z", 10, false)
            .await
            .err()
            .unwrap();
    assert_eq!(missing.code, culprit_model::ErrorCode::Unsupported);
    assert_eq!(dropped.calls.len(), 3);
    for change in [
        ("event_session_id", Val::Int(2)),
        ("target_id", Val::Int(2)),
        ("observed_at", Val::Text("2020-01-01T06:01:59Z".into())),
    ] {
        let mut io = FakeRead::new(vec![
            Ok(vec![configuration()]),
            Ok(vec![]),
            Ok(vec![replace(&configuration(), &[(change.0, change.1)])]),
        ]);
        let error =
            read(&mut io, Origin::SystemHealth, "db", "2020-01-01T06:00:00Z", "2020-01-01T07:00:00Z", 10, false)
                .await
                .err()
                .unwrap();
        assert_eq!(
            culprit_protocol::CollectionStop::from_error(&error),
            culprit_protocol::CollectionStop::SourceChanged
        );
        assert_eq!(io.calls.len(), 3);
    }
}
