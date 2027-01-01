use super::system_health::fixture::configuration;
use super::*;
use crate::deadlock_history::reads::{database, one_report::one_report};
use crate::event_files::played::{FileServer, Happened, at};
use crate::plan_capture::fixture::{event, event_of, whole_graph};
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::FakeRead;
use chrono::TimeDelta;
use culprit_model::time::canonical_time;
use culprit_protocol::CollectionSubject;
use std::time::Duration;

const NOW: &str = "2026-10-11T12:10:00Z";

pub(super) fn server_row(edition: i64, database: &str, now: &str) -> NativeRow {
    NativeRow::of(&[
        ("edition", Val::Int(edition)),
        ("db", Val::Text(database.into())),
        ("observed_at", Val::Text(now.into())),
    ])
}

/// A server with these deadlocks in one block of its file.
fn server(deadlocks: Vec<Happened>) -> FileServer {
    let mut server = FileServer::new(NOW);
    server.identity = server_row(3, "shop", NOW);
    let other = Happened::error(at("2026-10-11T11:30:00Z"), 1);
    server.write([vec![other], deadlocks].concat());
    server
}

fn deadlock(time: &str, xml: String) -> Happened {
    Happened { name: "xml_deadlock_report", at: at(time), xml }
}

/// So many deadlocks, one in each second until a minute before now. Each has about so many characters.
fn many(times: i64, characters: usize) -> Vec<Happened> {
    let of = |ago: i64| {
        let time = (at(NOW) - TimeDelta::seconds(60 + ago)).to_rfc3339();
        // The graph has the value six times.
        deadlock(&time, event_of(&time, &whole_graph(&format!("{ago:06}{}", "x".repeat(characters / 6)))))
    };
    (0..times).rev().map(of).collect()
}

fn note(report: &DeadlockReport) -> String {
    report.note.as_ref().unwrap().to_string()
}

#[tokio::test]
async fn configured_file_history_keeps_fractional_events_and_unresolved_membership_without_database_grading() {
    let a = "2026-10-11T12:05:01.123Z";
    let b = "2026-10-11T12:05:01.124Z";
    let unnamed = event(b).replace(r#" currentdbname="shop""#, "");
    let mut io = server(vec![deadlock(a, event(a)), deadlock(b, unnamed)]);
    let report = recent(&mut io, 1.0).await.unwrap();
    assert_eq!(report.scope, Some(MeasurementScope::Server));
    assert_eq!(report.deadlocks.len(), 2);
    assert_ne!(report.deadlocks[0].id, report.deadlocks[1].id);
    assert!(report.deadlocks.iter().any(|graph| { graph.processes.iter().all(|process| process.database.is_none()) }));
    assert!(report.recent_only);
    assert_eq!(note(&report), t!("provider.mssql.deadlocks.configured_file_recent"), "everything is there");
}

/// One statement for all of them had more characters than an answer may have. Then the report was empty, and it blamed the
/// configuration of the session.
#[tokio::test]
async fn large_deadlocks_never_make_the_report_empty() {
    for characters in [100_000, 200_000, 800_000] {
        let mut io = server(many(50, characters));
        let report = recent(&mut io, 1.0).await.unwrap();
        assert_eq!(report.scope, Some(MeasurementScope::Server), "{characters}: {}", note(&report));
        assert_eq!(report.deadlocks[0].at.as_deref().map(at), Some(at("2026-10-11T12:09:00Z")), "{characters}");
        let has_all = report.deadlocks.len() == 50;
        assert_eq!(has_all, !note(&report).contains("read back to"), "{characters}: {}", note(&report));
        assert!(has_all || characters == 800_000, "{characters}: {}", report.deadlocks.len());
    }
}

/// SQL Server reads its files slowly beside a full processor. The rest is told as missing.
#[tokio::test]
async fn a_slow_server_gives_its_newest_deadlocks_and_the_answer_says_since_when() {
    let mut io = server(many(2_000, 0));
    io.returning = Duration::from_millis(25);
    let report = recent(&mut io, 1.0).await.unwrap();
    assert_eq!(report.deadlocks.len(), 50);
    assert_eq!(report.deadlocks[0].at.as_deref().map(at), Some(at("2026-10-11T12:09:00Z")));
    let oldest = canonical_time(report.deadlocks[49].at.as_deref().unwrap()).unwrap();
    assert!(note(&report).contains(&format!("read back to {oldest}")), "{oldest}: {}", note(&report));
    assert!(io.queries() <= 110, "{}", io.queries());
}

/// Such a read goes through the files several times. If one of the later times fails, what the earlier ones found stays, and
/// the answer still says since when it has all of them.
#[tokio::test]
async fn what_a_slow_read_found_stays_when_it_fails_near_its_end() {
    let happened = many(2_000, 0);
    let slow = || {
        let mut io = server(happened.clone());
        io.returning = Duration::from_millis(25);
        io
    };
    let mut io = slow();
    recent(&mut io, 1.0).await.unwrap();
    let all = io.queries();
    for late in all / 2..all - 1 {
        let mut io = slow();
        // It asks once more, without the places in the files, and that fails as well.
        io.fails = late..late + 2;
        let report = recent(&mut io, 1.0).await.unwrap();
        assert!(!report.deadlocks.is_empty(), "{late}: {}", note(&report));
        let note = note(&report);
        let since = note.split_once("read back to ").and_then(|(_, rest)| rest.split_once(". ")).unwrap().0;
        let times = report.deadlocks.iter().map(|deadlock| at(deadlock.at.as_deref().unwrap()));
        let expected = happened.iter().filter(|it| it.at >= at(since)).count();
        assert_eq!(times.filter(|time| *time >= at(since)).count(), expected, "{late}: {note}");
    }
}

/// SQL Server puts all deadlocks that one search finds into one report.
#[tokio::test]
async fn a_report_with_more_deadlocks_than_an_answer_shows_its_first_ones_and_says_how_many_it_has() {
    let (time, older) = ("2026-10-11T12:05:01.123Z", "2026-10-11T12:04:01.123Z");
    let of = |time: &str, deadlocks| deadlock(time, event_of(time, &one_report(deadlocks)));
    let mut io = server(vec![of(older, 300..301), of(time, 0..200)]);
    let report = recent(&mut io, 1.0).await.unwrap();
    assert_eq!(report.deadlocks.len(), 50);
    assert!(report.deadlocks.iter().all(|deadlock| deadlock.processes.len() == 2));
    let time = canonical_time(time).unwrap();
    let words = [
        t!("provider.mssql.deadlocks.configured_file_recent"),
        format!("The report of {time} has 200 deadlocks. Only the first 50 are here."),
        format!(
            "system_health event files was read back to {time}. Older entries were left out, so something that happens rarely can be missing."
        ),
    ];
    assert_eq!(note(&report), words.join("\n"));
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

    // Nobody knows what a session has lost, so the report says that some can be missing.
    let lost = "The event session has lost events since it started at 2020-01-01T05:00:00.1533333Z, so deadlocks can be missing.";
    for (row, loses) in [(ring(&[], 0, 1), true), (target(&[]), false)] {
        let mut io = FakeRead::new(vec![Ok(vec![server.clone()]), Ok(vec![configuration()]), Ok(vec![row])]);
        let report = recent(&mut io, 1.0).await.unwrap();
        assert_eq!(report.scope, Some(MeasurementScope::Database));
        assert!(report.recent_only && report.deadlocks.is_empty());
        assert_eq!(note(&report).contains(lost), loses, "{}", note(&report));
    }
}

#[tokio::test]
async fn unavailable_relative_or_changed_file_configuration_does_not_claim_empty_server_history() {
    for configuration in
        [vec![], vec![replace(&configuration(), &[("file_path", Val::Text("log/system_health.xel".into()))])]]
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
        assert!(report.deadlocks.is_empty());
        assert_eq!(note(&report), t!("provider.mssql.deadlocks.configured_file_unavailable"));
        assert_eq!(io.calls.len(), 2, "no ring/runtime path fallback");
    }
    let mut io = server(vec![]);
    let later =
        replace(&io.configuration, &[("event_session_id", Val::Int(2)), ("observed_at", Val::Text(NOW.into()))]);
    io.changed_configuration = Some(vec![later]);
    let changed = recent(&mut io, 1.0).await.unwrap();
    assert_eq!(changed.scope, None);
    assert!(changed.deadlocks.is_empty());
    assert!(note(&changed).starts_with("Culprit couldn't read SQL Server's system_health event files ("));
}

#[tokio::test]
async fn recent_deadlock_refusals_show_only_classified_parser_diagnostics() {
    let xml = "<RingBufferTarget>\n<private-event-sample></wrong></RingBufferTarget>";
    let azure = NativeRow::of(&[
        ("edition", Val::Int(5)),
        ("db", Val::Text("sample".into())),
        ("observed_at", Val::Text("2026-10-11T12:10:00Z".into())),
    ]);
    let target = database::fixture::target_xml(xml);
    let mut io = FakeRead::new(vec![Ok(vec![azure]), Ok(vec![database::fixture::configuration()]), Ok(vec![target])]);
    let report = recent(&mut io, 1.0).await.unwrap();
    assert_eq!(report.scope, None);
    let wire = serde_json::to_string(&report).unwrap();
    let note = report.note.unwrap();
    assert!(note.starts_with(&database_session_unreadable(&invalid_data()).render()));
    assert!(note.ends_with("mismatched XML tags at line 2, column 23"), "{note}");
    assert!(!wire.contains("private-event-sample"));

    let xml = "<deadlock>\n<private-file-event></wrong></deadlock>";
    let mut io = server(vec![deadlock("2026-10-11T12:05:01Z", xml.into())]);
    let report = recent(&mut io, 1.0).await.unwrap();
    assert_eq!(report.scope, None);
    let wire = serde_json::to_string(&report).unwrap();
    let note = report.note.unwrap();
    assert!(note.starts_with("Culprit couldn't read SQL Server's system_health event files ("), "{note}");
    assert!(note.ends_with("mismatched XML tags at line 2, column 21"), "{note}");
    assert!(!wire.contains("private-file-event"));
}

#[tokio::test]
async fn successful_empty_file_history_has_observed_server_scope_without_proving_retention() {
    let mut io = server(vec![]);
    let report = recent(&mut io, 1.0).await.unwrap();
    assert_eq!(report.scope, Some(MeasurementScope::Server));
    assert!(report.deadlocks.is_empty() && report.recent_only && report.note.is_some());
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
        let time = canonical_time(at).unwrap();
        let file = native::decode("system_health_0_1.xel", 512, time, &event("xml_deadlock_report")).unwrap();
        let target = ring::target(&[event("database_xml_deadlock_report")]);
        let mut io = FakeRead::new(vec![Ok(vec![ring::configuration()]), Ok(vec![target])]);
        let window = ("2020-01-01T06:00:00Z", "2020-01-01T07:00:00Z");
        let buffer = ring::read(&mut io, "db", window.0, window.1).await.unwrap();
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

/// A read that goes on where the last one ended takes whatever is new, however long ago the collector planned it. One without
/// such a place keeps to the time that somebody asked for.
#[tokio::test]
async fn only_a_read_that_goes_on_reaches_beyond_the_time_that_it_was_asked_for() {
    let (instance, _) = crate::instance::read(&mut FileServer::new(NOW)).await.unwrap();
    let subject = CollectionSubject::Shared { resource: instance.identity };
    let (from, until) = ("2026-10-11T11:00:00Z", "2026-10-11T11:30:00Z");
    for (after, ends) in [(None, until), (Some("{}"), "2026-10-11T12:09:50Z")] {
        let budget = CollectionBudget::ordinary_read();
        let request = capture::EventRequest::new(&subject, from, until, after, budget).unwrap();
        let host = "fixture.invalid".to_owned();
        let mut read = capture::EventRead::new(FileServer::new(NOW), request, host, 1433, None, |_| Ok(0));
        let history = read.observe().await.unwrap().history;
        assert_eq!((at(&history.from), at(&history.until)), (at(from), at(ends)), "{after:?}");
    }
}
