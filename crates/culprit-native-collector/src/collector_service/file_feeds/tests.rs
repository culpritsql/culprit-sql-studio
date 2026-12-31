use super::fixture::{CurrentRoute, Fixture, Workers, line, long_line, position, said};
use super::*;
use crate::collector::{
    capture::{CollectionAdmissionWindow, ReadAdmission},
    outbox::Outbox,
};
use culprit_model::{
    error_detail::CollectionStop,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::digest,
};
use culprit_protocol::{CollectionSubject, FileFeedPosition, SourceWorkState, own_logs::LogPage};
use std::io::Write;
use std::{fs, path::PathBuf};

#[test]
fn failure_replay_requires_the_original_file_feed_member_and_complete_record_range() {
    use culprit_core::facts::NativeFailureRead;

    let fixture = Fixture::new();
    let record = line("53200");
    let range = FileFeedRange {
        feed_id: fixture.feed.id.clone(),
        previous: None,
        end: FileFeedPosition {
            segment: 0,
            file_id: digest(b"segment-zero"),
            offset: record.len() as u64,
            anchor: digest(record.as_bytes()),
            sealed: false,
            began: None,
        },
    };
    let source = fixture
        .feed
        .description(range, &fixture.epoch, culprit_collector::clock::now(), 1, UnreadFiles::default())
        .unwrap();
    let limits = limits(&fixture.request.budget, &fixture.feed.config.files);
    let page = LogPage { bytes: record.as_bytes(), limits, last: true, epoch: &fixture.epoch, is_vouched_for: true };
    let page = fixture.feed.config.decoder.read(&page).unwrap();
    let [TelemetryRecord::Operational(point)] = page.records.as_slice() else { panic!() };
    let read = NativeFailureRead::bind(&source).expect("the complete declared file range is a native read");
    assert!(read.restore([point]).is_ok());

    let mut renamed = source.clone();
    renamed.source = digest(b"other-feed");
    let mut unqualified = source.clone();
    let SourcePartition::InstanceLocal { epoch, .. } = &mut unqualified.partition else { unreachable!() };
    *epoch = None;
    let mut wrong_member = source.clone();
    let CollectionTarget::Shared(member) = &mut wrong_member.target else { unreachable!() };
    member.native = NativeIdentity::new("other-instance");
    let mut truncated = source.clone();
    let SourceObservation::Snapshot { header: Some(SnapshotCaptureHeader::FileFeed(range)), .. } =
        &mut truncated.observation
    else {
        unreachable!()
    };
    range.end.offset = 0;
    range.end.anchor = digest(&[]);
    let mut different_read = source;
    let SourceObservation::Snapshot { header, .. } = &mut different_read.observation else { unreachable!() };
    *header = Some(SnapshotCaptureHeader::LocalResource { database_writable: true, shared_with: None });
    for invalid in [renamed, unqualified, wrong_member, truncated, different_read] {
        assert!(NativeFailureRead::bind(&invalid).is_none());
    }
}

#[test]
fn a_log_belongs_to_a_server_of_the_engine_and_of_the_kind_that_writes_it() {
    use culprit_portable_roster::engine_ids::{POSTGRES, YUGABYTE};
    let server = Fixture::new().feed.resource;
    let logs =
        [(POSTGRES, "json", SharedResourceKind::Instance), (YUGABYTE, "yugabyte-json", SharedResourceKind::Node)];
    for (engine, format, kind) in logs {
        let decoder = Decoder::named(&engine, format).unwrap();
        for asked in [POSTGRES, YUGABYTE] {
            for other in [SharedResourceKind::Instance, SharedResourceKind::Node, SharedResourceKind::Cluster] {
                let server = SharedResourceIdentity { engine: asked.clone(), kind: other, ..server.clone() };
                assert_eq!(decoder.is_written_by(&server), asked == engine && other == kind, "{decoder:?} {server:?}");
            }
        }
    }
}

/// The ID of a feed is a checksum of this form. In another form, the collector would read every log from its start again.
#[test]
fn a_decoder_keeps_its_saved_form_and_names_a_log_that_can_be_followed() {
    for format in ["json", "csv13", "csv"] {
        let saved = format!(r#"{{"engine":"postgres","format":"{format}"}}"#);
        let decoder: Decoder = serde_json::from_str(&saved).unwrap();
        assert_eq!(serde_json::to_string(&decoder).unwrap(), saved);
    }
    for refused in [
        r#"{"engine":"postgres","format":"xml"}"#,
        r#"{"engine":"mysql","format":"json"}"#,
        // SQL Server's event files can only be read whole.
        r#"{"engine":"mssql","format":"mssql-xe-xel"}"#,
        r#"{"engine":"postgres"}"#,
        r#"{"engine":"postgres","format":"json","layout":"csv"}"#,
    ] {
        assert!(serde_json::from_str::<Decoder>(refused).is_err(), "{refused}");
    }
}

/// Nobody can say which parts of such a statement are values. Here they stand where the server looked for a name.
#[tokio::test]
async fn a_statement_that_the_server_did_not_understand_never_reaches_the_archive() {
    const FAILED: [(&str, &str); 8] = [
        ("42601", "SELECT * FROM people WHERE name = 'O'Canary' AND city = 'Cork'"),
        ("42601", "INSERT INTO people (name, mail) VALUES ('O'Canary', 'canary@example.com')"),
        ("42601", "UPDATE people SET note = 'it's Canary's own number 555-1234' WHERE id = 7"),
        ("42703", "SELECT * FROM people WHERE name = \"Canary Smith\""),
        ("42703", "SELECT * FROM people WHERE name = Canary"),
        ("42704", "SELECT * FROM people WHERE name = O'Canary'"),
        ("25P02", "SELECT * FROM people WHERE name = Canary"),
        ("42P01", "SELECT * FROM people WHERE mail = canary.smith@example.com"),
    ];
    let json = |(code, statement): &(&str, &str)| {
        serde_json::json!({"timestamp": "2026-11-28 02:00:00 UTC", "user": "shop", "error_severity": "ERROR",
            "state_code": code, "message": "names a canary", "statement": statement, "application_name": "checkout"})
        .to_string()
    };
    let csv = |(code, statement): &(&str, &str)| {
        let mut fields = [""; 26];
        (fields[0], fields[1], fields[11], fields[12]) = ("2026-11-28 02:00:00 UTC", "shop", "ERROR", code);
        (fields[13], fields[19], fields[22]) = ("names a canary", statement, "checkout");
        fields.map(|field| format!("\"{}\"", field.replace('"', "\"\""))).join(",")
    };
    let logs = [("json", FAILED.each_ref().map(json)), ("csv", FAILED.each_ref().map(csv))];
    for (format, lines) in logs {
        let mut fixture = Fixture::new();
        fixture.feed.config.decoder = Decoder::named(&culprit_portable_roster::engine_ids::POSTGRES, format).unwrap();
        fs::write(fixture.path("server.log"), lines.map(|line| line + "\n").concat()).unwrap();
        fixture.inventory(&[(0, "server.log", None)]);
        let mut outbox = fixture.outbox().await;
        let manifest = fixture.capture(&mut outbox).await.unwrap();
        let saved = fixture.path("outbox/captures").join(manifest.capture.observation_id).join(&manifest.files[0].file);
        let rows = fs::read_to_string(saved).unwrap();
        assert!(!rows.to_lowercase().contains("canary"), "{format}: {rows}");
        for said in [r#""reason":"not-understood""#, r#""user":"shop""#, r#""application":"checkout""#] {
            assert_eq!(rows.matches(said).count(), FAILED.len(), "{format}, {said}: {rows}");
        }
    }
}

#[tokio::test]
async fn rotation_and_restart_resume_exactly_at_complete_records_and_never_export_a_value() {
    let fixture = Fixture::new();
    let first = line("53200");
    let last = line("40001");
    let partial = last.len() / 2;
    fs::write(fixture.path("first.json"), format!("{first}{}", &last[..partial])).unwrap();
    fixture.inventory(&[(0, "first.json", None)]);
    let mut outbox = fixture.outbox().await;
    let manifest = fixture.capture(&mut outbox).await.unwrap();
    let original = position(&manifest);
    assert_eq!(original.offset, first.len() as u64);
    assert!(!original.sealed);
    assert_eq!(manifest.files[0].rows, 1);
    let data = fs::read_to_string(
        fixture.path("outbox/captures").join(manifest.capture.observation_id).join(&manifest.files[0].file),
    )
    .unwrap();
    assert!(data.contains("53200"));
    assert!(data.contains("SELECT pay FROM staff WHERE name='?'") && !data.contains("private-canary"));
    drop(outbox);
    let mut outbox =
        Outbox::open(crate::collector::capture::test_capture_admission(), &fixture.path("outbox")).unwrap();
    outbox.recover().await.unwrap();
    assert_eq!(outbox.file_feed_position(&fixture.feed.id).await.unwrap(), Some(original.clone()));
    assert_eq!(
        CollectionStop::from_error(&fixture.capture(&mut outbox).await.unwrap_err()),
        CollectionStop::SourceNotReady
    );
    fs::OpenOptions::new()
        .append(true)
        .open(fixture.path("first.json"))
        .unwrap()
        .write_all(&last.as_bytes()[partial..])
        .unwrap();
    let sealed_len = (first.len() + last.len()) as u64;
    let next = line("53300");
    fs::write(fixture.path("second.json"), &next).unwrap();
    fixture.inventory(&[(0, "first.json", Some(sealed_len)), (1, "second.json", None)]);
    let sealed = fixture.capture(&mut outbox).await.unwrap();
    assert_eq!(sealed.files[0].rows, 1);
    assert!(position(&sealed).sealed);
    fs::remove_file(fixture.path("first.json")).unwrap();
    fixture.inventory(&[(2, "second.json", None)]);
    let gap = fixture.capture(&mut outbox).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&gap), CollectionStop::RetentionGap);
    assert_eq!(outbox.file_feed_position(&fixture.feed.id).await.unwrap(), Some(position(&sealed)));
    fixture.inventory(&[(1, "second.json", None)]);
    let second = fixture.capture(&mut outbox).await.unwrap();
    assert_eq!(second.files[0].rows, 1);
    assert_eq!(position(&second).segment, 1);
    assert_eq!(position(&second).offset, next.len() as u64);
    assert_ne!(position(&second).file_id, original.file_id);
}

#[tokio::test]
async fn a_decode_error_and_an_identity_change_leave_the_last_accepted_original_intact() {
    let fixture = Fixture::new();
    let first = line("53200");
    fs::write(fixture.path("first.json"), format!("{first}invalid\n")).unwrap();
    fixture.inventory(&[(0, "first.json", None)]);
    let mut outbox = fixture.outbox().await;
    let accepted = position(&fixture.capture(&mut outbox).await.unwrap());
    assert_eq!(accepted.offset, first.len() as u64);
    assert_eq!(
        CollectionStop::from_error(&fixture.capture(&mut outbox).await.unwrap_err()),
        CollectionStop::InvalidPage
    );
    fs::rename(fixture.path("first.json"), fixture.path("replaced")).unwrap();
    fs::write(fixture.path("first.json"), &first).unwrap();
    assert_eq!(
        CollectionStop::from_error(&fixture.capture(&mut outbox).await.unwrap_err()),
        CollectionStop::SourceChanged
    );
    assert_eq!(outbox.file_feed_position(&fixture.feed.id).await.unwrap(), Some(accepted));
}

/// A read begins where the last one stopped. So an entry that it can't get over would hide everything behind it for good.
#[tokio::test]
async fn an_entry_that_is_longer_than_a_read_is_left_out_and_what_follows_it_is_read() {
    let left_out = |unreadable| UnreadFiles { unreadable, ..UnreadFiles::default() };
    for (fixture, file) in [(Fixture::new(), "current.json"), (Fixture::in_folder("*.json"), "log/current.json")] {
        let read_at_once = limits(&fixture.request.budget, &fixture.feed.config.files).input_bytes;
        let (long, failure) = (long_line(read_at_once + 1000), line("40P01"));
        let before = format!("{}{failure}", long_line(read_at_once / 4));
        fs::write(fixture.path(file), format!("{before}{}", &long[..long.len() - 1])).unwrap();
        fixture.inventory(&[(0, "current.json", None)]);
        let mut outbox = fixture.outbox().await;
        let (rows, unread, end) = said(&fixture.capture(&mut outbox).await.unwrap());
        assert_eq!((rows, unread, end.offset), (2, left_out(0), before.len() as u64), "{file}");
        // The server hasn't written all of it.
        let error = fixture.capture(&mut outbox).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceNotReady, "{file}");
        let mut log = fs::OpenOptions::new().append(true).open(fixture.path(file)).unwrap();
        log.write_all(format!("\n{failure}").as_bytes()).unwrap();
        let (rows, unread, end) = said(&fixture.capture(&mut outbox).await.unwrap());
        assert_eq!((rows, unread, end.offset), (0, left_out(1), (before.len() + long.len()) as u64), "{file}");
        let (rows, unread, _) = said(&fixture.capture(&mut outbox).await.unwrap());
        assert_eq!((rows, unread), (1, left_out(0)), "{file}");
    }
    // The last entry of a file that nobody writes to any more needs no line break.
    let mut fixture = Fixture::new();
    let read_at_once = limits(&fixture.request.budget, &fixture.feed.config.files).input_bytes;
    let long = long_line(read_at_once + 1000);
    fs::write(fixture.path("last.json"), long.trim_end()).unwrap();
    fixture.inventory(&[(0, "last.json", Some(long.len() as u64 - 1))]);
    let mut outbox = fixture.outbox().await;
    let (rows, unread, end) = said(&fixture.capture(&mut outbox).await.unwrap());
    assert_eq!((rows, unread, end.sealed), (0, left_out(1), true));
    // Longer than all that the budget allows. Somebody vouches for this file, so its rest isn't given up.
    let mut outbox = Outbox::create(
        crate::collector::capture::test_capture_admission(),
        &fixture.path("another"),
        culprit_protocol::OutboxLimits::default(),
    )
    .unwrap();
    outbox.recover().await.unwrap();
    let budget = &mut fixture.request.budget;
    for bytes in
        [&mut budget.total_bytes, &mut budget.page_bytes, &mut budget.max_sql_bytes, &mut budget.max_plan_bytes]
    {
        *bytes = 64 * 1024;
    }
    let error = fixture.capture(&mut outbox).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::ByteLimit);
}

#[tokio::test]
async fn cancelled_or_retargeted_admission_spends_no_file_work_or_outbox_slot() {
    let fixture = Fixture::new();
    let mut outbox = fixture.outbox().await;
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    for (signal, route, expected) in [
        (cancelled, fixture.feed.route.revision.clone(), CollectionStop::Cancelled),
        (CancellationToken::new(), digest(b"replacement-route"), CollectionStop::SourceChanged),
    ] {
        let admission = FleetSourceAdmission {
            start: ReadAdmission::granted(
                CollectionAdmissionWindow::new(tokio::time::Instant::now(), &fixture.request.budget).unwrap(),
            ),
            route_revision: Some(route),
            investigation: None,
            profile: None,
            definitions: None,
            statements: None,
            when_busy: Default::default(),
        };
        let mut work = SourceWorkState::NotStarted;
        let page = Page { connection: "route", request: &fixture.request, started_at: None, admission: &admission };
        let error =
            fixture.feed.capture(&Workers, page, &mut outbox, &signal, &mut work, CurrentRoute).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), expected);
        assert_eq!(work, SourceWorkState::NotStarted);
    }
    assert_eq!(outbox.status(1, None).await.unwrap().captures, 0);
    assert!(outbox.file_feed_position(&fixture.feed.id).await.unwrap().is_none());
}

#[tokio::test]
async fn mixed_native_generations_and_unbound_inventories_cannot_advance_a_file() {
    let mut fixture = Fixture::new();
    fs::write(fixture.path("current.json"), line("53300")).unwrap();
    let mut outbox = fixture.outbox().await;
    fixture.epoch = "2026-11-29T01:00:00Z".into();
    fixture.inventory(&[(0, "current.json", None)]);
    assert_eq!(
        CollectionStop::from_error(&fixture.capture(&mut outbox).await.unwrap_err()),
        CollectionStop::SourceChanged
    );
    fixture.feed.config.stream = "a-different-stream".into();
    assert_eq!(
        CollectionStop::from_error(&fixture.capture(&mut outbox).await.unwrap_err()),
        CollectionStop::SourceChanged
    );
    assert!(outbox.file_feed_position(&fixture.feed.id).await.unwrap().is_none());
}

#[tokio::test]
#[ignore = "requires two consecutive real PostgreSQL JSON and CSV log segments"]
async fn real_postgres_rotation_preserves_each_native_sqlstate_once_per_format() {
    let root = PathBuf::from(std::env::var_os("CULPRIT_POSTGRES_ROTATED_LOGS").expect("path to the captured rotation"));
    #[derive(Deserialize)]
    struct NativeSource {
        resource: SharedResourceIdentity,
        epoch: String,
    }
    let source: NativeSource = serde_json::from_slice(&fs::read(root.join("source.json")).unwrap()).unwrap();
    for (format, in_folder) in [("json", false), ("csv", false), ("json", true), ("csv", true)] {
        let mut fixture = if in_folder { Fixture::in_folder("*.log") } else { Fixture::new() };
        fixture.epoch.clone_from(&source.epoch);
        fixture.started_at = in_folder.then(|| UtcInstant::parse(&source.epoch).unwrap());
        fixture.feed.resource.clone_from(&source.resource);
        fixture.request.subject = CollectionSubject::Shared { resource: source.resource.clone() };
        fixture.feed.config.decoder = Decoder::named(&source.resource.engine, format).unwrap();
        fixture.feed.id = fixture.feed.config.id(&source.resource).unwrap();
        let from = |name: &str| root.join(format!("{name}.{format}"));
        let mut outbox = fixture.outbox().await;
        let mut seen = Vec::new();
        if in_folder {
            // Once there is a second file, a read finds the end of the first one, and the next read goes on there.
            for (name, reads) in [("first", 1), ("second", 2)] {
                fs::copy(from(name), fixture.path("log").join(format!("{name}.log"))).unwrap();
                for _ in 0..reads {
                    let read = fixture.capture(&mut outbox).await.unwrap();
                    seen.extend(states(&fixture, &read));
                }
            }
        } else {
            let mut segments = vec![];
            for (sequence, name) in [(0, "first"), (1, "second")] {
                segments.push((sequence, name, Some(fs::copy(from(name), fixture.path(name)).unwrap())));
            }
            fixture.inventory(&segments);
            for (number, _, length) in segments {
                let read = fixture.capture(&mut outbox).await.unwrap();
                let end = position(&read);
                assert!(end.sealed);
                assert_eq!(end.segment, u64::from(number));
                assert_eq!(Some(end.offset), length);
                seen.extend(states(&fixture, &read));
            }
        }
        assert_eq!(seen, ["53200", "40001"], "{format}, in a folder: {in_folder}");
    }
}

/// The SQLSTATE of each failure of a page. Each has a time with its zone, and the statement that failed.
fn states(fixture: &Fixture, read: &CollectionManifest) -> Vec<String> {
    let original = fixture.path("outbox/captures").join(&read.capture.observation_id).join(&read.files[0].file);
    let state = |record: &str| {
        let row: ExportedRecord = serde_json::from_str(record).unwrap();
        let TelemetryRecord::Operational(point) = row.record else { panic!("native failure stream") };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
            culprit_postgres_knowledge::facts::PostgresFact::PostgresLog(event),
        )) = point.body
        else {
            panic!("native PostgreSQL event")
        };
        assert!(event.timestamp_utc.is_some());
        assert!(event.statement.is_available());
        event.sql_state.clone()
    };
    fs::read_to_string(original).unwrap().lines().map(state).collect()
}
