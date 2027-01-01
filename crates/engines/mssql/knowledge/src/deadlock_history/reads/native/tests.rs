use super::*;
use crate::deadlock_history::reads::{
    system_health::{self, fixture::configuration},
    tests::server_row,
};
use crate::event_files::played::{FileServer, Happened, at};
use crate::event_files::{fixture::FILE, folder_and_name};
use crate::plan_capture::fixture::{KEY_LOOKUP_XDL, event};
use crate::row::{Val, replace};
use crate::session::{SqlServerSession, scripted::FakeRead};
use crate::sql_parameter::SqlParameter;
use chrono::{DateTime, TimeDelta, Utc};
use culprit_model::{ErrorCode, Result, time::canonical_time};
use culprit_protocol::CollectionStop;

fn decode_from(file: &str, offset: i64, at: &str, xml: &str) -> Result<Event> {
    decode(file, offset, canonical_time(at)?, xml).map_err(|failure| failure.error)
}

fn decode_at(at: &str, xml: &str) -> Result<Event> {
    decode_from(FILE, 512, at, xml)
}

fn happened(time: &str, xml: &str) -> Happened {
    Happened { name: "xml_deadlock_report", at: at(time), xml: xml.into() }
}

/// The deadlocks of the last hour, for somebody who looks at them.
async fn look(io: &mut impl SqlServerSession, now: DateTime<Utc>) -> EventRead<Vec<Event>> {
    Ok(system_health::newest(io, (now - TimeDelta::hours(1), now), 50).await?.events)
}

#[tokio::test]
async fn malformed_files_produce_a_position_without_the_graph_xml() {
    let mut server = FileServer::new("2026-10-11T12:10:00Z");
    let xml = "<deadlock>\n<marker-plan value='marker-plan'></wrong></deadlock>";
    server.write(vec![happened("2026-10-11T12:05:01Z", xml)]);
    let now = server.now;
    let error = look(&mut server, now).await.err().unwrap().error;
    assert_eq!(error.code, ErrorCode::InvalidInput);
    assert!(!format!("{error:?}").contains("marker-plan"), "{error:?}");
    assert!(!serde_json::to_string(&error).unwrap().contains("marker-plan"), "{error:?}");
    assert!(error.message.contains("mismatched XML tags at line 2, column 34"), "{error}");
}

#[test]
fn original_file_xml_revalidation_keeps_its_safe_failure() {
    // The graph reader normalizes clipboard whitespace. The native file contract also checks the original XML.
    let at = "2026-10-11T12:05:01Z";
    let valid = event(at);
    assert!(decode_at(at, &valid).is_ok());
    let prefixed = format!("\u{feff}\u{feff}{valid}");
    assert_eq!(
        culprit_mssql_portable::plan::deadlocks::parse_with_time(&prefixed, "system_health", Some(at)).unwrap().len(),
        1
    );
    let error = decode_from("/logs/private-file-marker/health.xel", 512, at, &prefixed).err().unwrap();
    assert_eq!(error.code, ErrorCode::QueryFailed);
    assert_eq!(error.hint.as_deref(), Some("invalid syntax at line 1, column 2"));
    assert!(!serde_json::to_string(&error).unwrap().contains("private-file-marker"));
}

/// Where it stands in which file is part of the proof that it's unchanged, and the ID stays.
#[test]
fn a_deadlock_keeps_its_id_in_a_copy_of_its_file_and_at_another_place() {
    let at = "2026-10-11T12:05:01.1234567Z";
    let xml = event(at);
    let first = decode_at(at, &xml).unwrap();
    let replay = decode_at(at, &xml).unwrap();
    assert_eq!(first.at, first.graphs[0].at.as_deref().unwrap());
    assert_eq!(first.at, "2026-10-11T12:05:01.123456700Z");
    assert_eq!((&first.proof, &first.graphs), (&replay.proof, &replay.graphs));
    for (file, offset) in [("/var/opt/mssql/log/system_health_1_134388425128000000.xel", 512), (FILE, 1024)] {
        let moved = decode_from(file, offset, at, &xml).unwrap();
        assert_ne!(first.proof, moved.proof);
        assert_eq!(first.graphs, moved.graphs);
    }
    let later_at = "2026-10-11T12:05:01.1234568Z";
    let later = decode_at(later_at, &event(later_at)).unwrap();
    assert_eq!(first.offset, later.offset, "multiple native events can share one file-buffer offset");
    assert_ne!(first.graphs[0].id, later.graphs[0].id);
    assert_eq!(first.graphs.len(), 1, "shared file history is not attributed by database labels");
}

#[test]
fn native_row_clock_precedes_identity_and_conflicting_or_invalid_event_clocks_are_refused() {
    let at = "2026-10-11T12:05:01.1234567Z";
    let bare = decode_at(at, KEY_LOOKUP_XDL).unwrap();
    let wrapped = decode_at(at, &event(at)).unwrap();
    assert_eq!(bare.graphs, wrapped.graphs);
    assert_ne!(bare.proof, wrapped.proof, "the proof covers the original XML");
    for event_at in ["2026-10-11T12:05:01.1234568Z", "2026-10-11T12:05:01.1234567", "bad-clock"] {
        assert!(decode_at(at, &event(event_at)).is_err());
    }
    assert!(decode_at("2026-10-11T12:05:01.1234567", &event(at)).is_err());
    for missing in [
        r#"<event name="xml_deadlock_report" timestamp="2026-10-11T12:05:01.1234567Z"><data name="xml_report"><value/></data></event>"#,
        r#"<event name="xml_deadlock_report" timestamp="bad-clock"><data name="xml_report"><value/></data></event>"#,
    ] {
        assert!(decode_at(at, missing).is_err(), "a selected report without a graph is not empty success");
    }
}

#[tokio::test]
async fn the_app_gives_a_deadlock_the_id_that_the_collector_gives_it() {
    let (first, later) = ("2020-01-01T06:00:01.123Z", "2020-01-01T06:00:01.124Z");
    let mut server = FileServer::new("2020-01-01T06:05:00Z");
    server.identity = server_row(3, "display-only-db", "2020-01-01T06:05:00Z");
    server.write([first, later].map(|at| happened(at, &event(at))).to_vec());
    let target = system_health::ConfiguredTarget::read(&mut server).await.unwrap();
    let room = system_health::room(&culprit_protocol::CollectionBudget::ordinary_read());
    let window = (server.now - TimeDelta::minutes(5), server.now);
    let collected = target.new_events(&mut server, "epoch", None, window, room).await.unwrap();
    let report = crate::deadlock_history::reads::recent(&mut server, 1.0).await.unwrap();
    assert_eq!(report.deadlocks.len(), 2);
    let mut expected =
        collected.events.iter().flat_map(|event| &event.graphs).map(|graph| graph.id.clone()).collect::<Vec<_>>();
    let mut actual = report.deadlocks.iter().map(|graph| graph.id.clone()).collect::<Vec<_>>();
    expected.sort();
    actual.sort();
    assert_eq!(actual, expected, "scan and collector share one decoder");
    assert_ne!(actual[0], actual[1]);
    assert_eq!(report.scope, Some(culprit_model::MeasurementScope::Server));
    assert!(report.recent_only && report.note.is_some());
}

#[tokio::test]
async fn system_health_uses_native_configured_paths_without_flushing_views() {
    for (path, pattern) in [
        ("/var/opt/mssql/log/system_health.xel", "/var/opt/mssql/log/system_health_*.xel"),
        (r"C:\SQL logs\health's events.xel", r"C:\SQL logs\health's events_*.xel"),
    ] {
        let configured = replace(&configuration(), &[("file_path", Val::Text(path.into()))]);
        let refused = culprit_model::Error::new(ErrorCode::QueryFailed, "refused").into();
        let mut io = FakeRead::new(vec![Ok(vec![configured]), Err(refused)]);
        assert!(look(&mut io, at("2020-01-01T07:00:00Z")).await.is_err());
        assert_eq!(io.calls.len(), 2);
        let (folder, name) = folder_and_name(pattern);
        let is = |place: usize, expected: &str| {
            assert!(matches!(&io.calls[1].parameters[place], SqlParameter::Text(it) if it == expected), "{expected}");
        };
        is(1, folder);
        is(2, name);
        assert!(!io.calls[1].sql.contains(path));
        assert!(
            io.calls
                .iter()
                .all(|call| !call.sql.contains("dm_xe_session_targets") && !call.sql.contains("target_data"))
        );
    }
}

#[tokio::test]
async fn unavailable_or_changed_native_file_configuration_never_becomes_successful_empty_history() {
    let relative = replace(&configuration(), &[("file_path", Val::Text("log/system_health.xel".into()))]);
    let mut io = FakeRead::new(vec![Ok(vec![relative])]);
    assert_eq!(look(&mut io, at("2020-01-01T07:00:00Z")).await.err().unwrap().error.code, ErrorCode::Unsupported);
    assert_eq!(io.calls.len(), 1);
    let server = |changed: Vec<crate::row::NativeRow>| {
        let mut server = FileServer::new("2020-01-01T06:02:00Z");
        server.write(vec![Happened::error(server.now, 1)]);
        server.configuration = configuration();
        server.changed_configuration = Some(changed);
        server
    };
    let now = at("2020-01-01T06:02:00Z");
    assert!(
        look(
            &mut server(vec![replace(&configuration(), &[("observed_at", Val::Text("2020-01-01T06:03:00Z".into()))])]),
            now
        )
        .await
        .unwrap()
        .is_empty()
    );
    assert_eq!(look(&mut server(vec![]), now).await.err().unwrap().error.code, ErrorCode::Unsupported);
    for change in [
        ("event_session_id", Val::Int(2)),
        ("target_id", Val::Int(2)),
        ("observed_at", Val::Text("2020-01-01T06:01:59Z".into())),
    ] {
        let later = replace(&configuration(), &[("observed_at", Val::Text("2020-01-01T06:03:00Z".into()))]);
        let error = look(&mut server(vec![replace(&later, &[change])]), now).await.err().unwrap().error;
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    }
}
