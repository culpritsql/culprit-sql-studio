use super::fixture::{CurrentRoute, Fixture, Workers, line, position};
use super::*;
use crate::collector::{
    capture::{CollectionAdmissionWindow, ReadAdmission},
    outbox::Outbox,
};
use culprit_model::{
    error_detail::CollectionStop,
    identity::{NativeIdentity, SharedResourceIdentity},
    plan::{DefinitionPayload, PayloadUnavailable, digest},
};
use culprit_protocol::{CollectionSubject, FileFeedPosition, SourceWorkState, own_logs::LogPage};
use std::fs;
use std::io::Write;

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
        },
    };
    let source = fixture.feed.description(range, &fixture.epoch, culprit_collector::clock::now(), 1).unwrap();
    let limits = limits(&fixture.request.budget);
    let page = LogPage { bytes: record.as_bytes(), limits, last: true, epoch: &fixture.epoch };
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

#[tokio::test]
async fn rotation_and_restart_resume_exactly_at_complete_records_and_never_export_sql() {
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
    assert!(data.contains("53200") && data.contains("not-collected"));
    assert!(!data.contains("payroll_secret") && !data.contains("private-canary"));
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
        let error = fixture
            .feed
            .capture(&Workers, "route", &fixture.request, &mut outbox, &signal, &admission, &mut work, CurrentRoute)
            .await
            .unwrap_err();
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
    for format in ["json", "csv"] {
        let mut fixture = Fixture::new();
        fixture.epoch.clone_from(&source.epoch);
        fixture.feed.resource.clone_from(&source.resource);
        fixture.request.subject = CollectionSubject::Shared { resource: source.resource.clone() };
        fixture.feed.config.decoder = Decoder::named(&source.resource.engine, format).unwrap();
        fixture.feed.id = fixture.feed.config.id(&source.resource).unwrap();
        let mut segments = vec![];
        for (sequence, name) in [(0, "first"), (1, "second")] {
            let from = root.join(format!("{name}.{format}"));
            let count = fs::copy(from, fixture.path(name)).unwrap();
            segments.push((sequence, name, Some(count)));
        }
        fixture.inventory(&segments);
        let mut outbox = fixture.outbox().await;
        let mut seen = Vec::new();
        for (number, _, length) in segments {
            let original = fixture.capture(&mut outbox).await.unwrap();
            let end = position(&original);
            assert!(end.sealed);
            assert_eq!(end.segment, u64::from(number));
            assert_eq!(Some(end.offset), length);
            let input = fs::read_to_string(
                fixture.path("outbox/captures").join(&original.capture.observation_id).join(&original.files[0].file),
            )
            .unwrap();
            for record in input.lines() {
                let row: ExportedRecord = serde_json::from_str(record).unwrap();
                let TelemetryRecord::Operational(point) = row.record else { panic!("native failure stream") };
                let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                    culprit_postgres_knowledge::facts::PostgresFact::PostgresLog(event),
                )) = point.body
                else {
                    panic!("native PostgreSQL event")
                };
                assert!(event.timestamp_utc.is_some());
                assert!(matches!(
                    event.statement,
                    DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }
                ));
                seen.push(event.sql_state.clone());
            }
        }
        assert_eq!(seen, ["53200", "40001"]);
    }
}
