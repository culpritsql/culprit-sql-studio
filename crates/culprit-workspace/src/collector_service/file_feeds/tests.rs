use super::*;
use crate::collector::{capture::CollectionAdmissionWindow, outbox::Outbox};
use culprit_model::{
    error::Result,
    error_detail::CollectionStop,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::{DefinitionPayload, PayloadUnavailable, digest},
};
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, FileFeedPosition, OutboxCaptureState, OutboxLimits,
    SourceWorkState,
};
use serde_json::json;
use std::fs;
use std::io::Write;
use tempfile::TempDir;

struct Fixture {
    dir: TempDir,
    feed: BoundFeed,
    request: CollectionRequest,
    epoch: String,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let resource = SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::POSTGRES,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("system-identifier"),
            native: NativeIdentity::new("member"),
        };
        let request = CollectionRequest {
            subject: CollectionSubject::Shared { resource: resource.clone() },
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::NativeFailures),
            budget: CollectionBudget::default(),
        };
        let config = FileFeedConfig {
            target: "primary".into(),
            stream: "server-log".into(),
            inventory: dir.path().join("rotation.json"),
            decoder: Decoder::Postgres(postgres::Format::Json),
        };
        let feed = BoundFeed {
            blocking: Default::default(),
            config,
            resource,
            route_revision: digest(b"saved-route"),
            generation: crate::collector::analytical::test_support::FIXTURE_ROUTE_GENERATION.into(),
            connection_id: "postgres".into(),
            id: digest(b"file-feed"),
        };
        Self { dir, feed, request, epoch: "2026-11-28T01:00:00Z".into() }
    }
    fn inventory(&self, segments: &[(u32, &str, Option<u64>)]) {
        let entries = segments.iter().map(|(sequence, file, length)| {
            json!({"sequence": sequence, "file": file, "epoch": self.epoch, "sealed_bytes": length})
        }).collect::<Vec<_>>();
        let value = json!({"stream": self.feed.config.stream, "resource": self.feed.resource, "decoder": self.feed.config.decoder, "segments": entries});
        fs::write(&self.feed.config.inventory, serde_json::to_vec(&value).unwrap()).unwrap();
    }
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
    async fn capture(&self, outbox: &mut Outbox) -> Result<CollectionManifest> {
        let admission = FleetSourceAdmission {
            window: CollectionAdmissionWindow::new(tokio::time::Instant::now(), &self.request.budget)?,
            route_revision: Some(self.feed.route_revision.clone()),
            investigation: None,
            profile: None,
            definitions: None,
        };
        let mut work = SourceWorkState::NotStarted;
        self.feed
            .capture("route", &self.request, outbox, &CancellationToken::new(), &admission, &mut work, None)
            .await
            .map(|result| result.manifest)
    }
    async fn outbox(&self) -> Outbox {
        let mut outbox =
            Outbox::create(crate::capture_fixture_roster(), &self.path("outbox"), OutboxLimits::default()).unwrap();
        outbox.recover().await.unwrap();
        outbox
    }
}

fn line(code: &str) -> String {
    format!(
        "{}\n",
        json!({"timestamp":"2026-11-28 02:00:00 UTC","error_severity":"ERROR","pid":77,"state_code":code,
        "message":"private-canary","statement":"SELECT payroll_secret FROM hidden_table","detail":"private-canary"})
    )
}
fn position(manifest: &CollectionManifest) -> FileFeedPosition {
    assert_eq!(manifest.status, CollectionStatus::Complete);
    manifest.description.as_ref().unwrap().observation.file_feed_range().unwrap().end.clone()
}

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
    let source = fixture.feed.description(range, &fixture.epoch, chrono::Utc::now(), 1).unwrap();
    let page = fixture
        .feed
        .config
        .decoder
        .decode(record.as_bytes(), true, limits(&fixture.request.budget), &fixture.epoch)
        .unwrap();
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
    *header = Some(SnapshotCaptureHeader::LocalResource { database_writable: true });
    for invalid in [renamed, unqualified, wrong_member, truncated, different_read] {
        assert!(NativeFailureRead::bind(&invalid).is_none());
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
    let mut outbox = Outbox::open(crate::capture_fixture_roster(), &fixture.path("outbox")).unwrap();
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
        (cancelled, fixture.feed.route_revision.clone(), CollectionStop::Cancelled),
        (CancellationToken::new(), digest(b"replacement-route"), CollectionStop::SourceChanged),
    ] {
        let admission = FleetSourceAdmission {
            window: CollectionAdmissionWindow::new(tokio::time::Instant::now(), &fixture.request.budget).unwrap(),
            route_revision: Some(route),
            investigation: None,
            profile: None,
            definitions: None,
        };
        let mut work = SourceWorkState::NotStarted;
        let error = fixture
            .feed
            .capture("route", &fixture.request, &mut outbox, &signal, &admission, &mut work, None)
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

#[cfg(all(feature = "store-adx", feature = "recovery-azure", feature = "auth-azure"))]
#[tokio::test]
async fn explicit_fleet_capture_needs_only_a_saved_route_and_reopens_the_original_after_disconnect() {
    use crate::collector::fleet::{FleetJournal, FleetRunner};
    use crate::{NewConnection, Workspace};
    use culprit_model::{AuthKind, Environment};
    let fixture = Fixture::new();
    let mut config = super::super::tests::config(fixture.dir.path());
    let workspace =
        Workspace::open_in(&config.workspace, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    workspace
        .connections()
        .add(NewConnection {
            name: "postgres".into(),
            input: "postgresql://monitor@127.0.0.1:1/postgres".into(),
            environment: Environment::Development,
            engine: Some(culprit_portable_roster::engine_ids::POSTGRES),
            database: None,
            user: None,
            password: None,
            password_env: None,
            auth: Some(AuthKind::PASSWORD),
            security: None,
            ssh: None,
        })
        .unwrap();
    let connection_id = workspace.connections().id("postgres").unwrap();
    let target = &mut config.inventory.targets[0];
    target.id = fixture.feed.config.target.clone();
    target.connection = "postgres".into();
    target.subject = fixture.request.subject.clone();
    target.schedules[0].collection = ScheduledCollection::Snapshot { dataset: SnapshotDataset::NativeFailures };
    config.file_feeds.push(fixture.feed.config.clone());
    config.source_credentials.clear();
    let enrollment = super::super::monitoring::Enrollment::resolve(&workspace, &config).unwrap();
    let backend = enrollment.backend(&workspace);
    let mut outbox = fixture.outbox().await;
    fs::write(fixture.path("current.json"), line("53300")).unwrap();
    fixture.inventory(&[(0, "current.json", None)]);
    let inventory = enrollment.inventory.as_ref().unwrap();
    let journal = FleetJournal::open(&fixture.path("fleet"), inventory, &config.shard).await.unwrap();
    let mut events = Vec::new();
    let summary = FleetRunner::new(&backend, inventory, &config.shard, &journal, &mut outbox)
        .unwrap()
        .run(&CancellationToken::new(), Some(1), |event| {
            events.push(event.clone());
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(summary.complete, 1, "{events:?}");
    let capture = events.pop().unwrap().capture.unwrap();
    fs::remove_file(fixture.path("current.json")).unwrap();
    drop(outbox);
    let outbox = Outbox::open(crate::capture_fixture_roster(), &fixture.path("outbox")).unwrap();
    let checkpoints = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap();
    assert_eq!(checkpoints.checkpoints.len(), 1);
    assert_eq!(checkpoints.checkpoints[0].input.capture, capture);
    let status = outbox.status(16, None).await.unwrap();
    let diagnosis = status.entries.iter().find(|e| e.request.collection() == TelemetryCollection::Diagnostics).unwrap();
    let budget = crate::collector::outbox::CompletedCaptureBudget::default();
    let operation = culprit_model::limits::OperationGuard::new(budget.timeout).unwrap();
    let reference = outbox
        .delivery()
        .with_completed_diagnostics(
            crate::collector::outbox::CompletedCaptureLookup {
                connection_id: &connection_id,
                observation_id: &diagnosis.capture.observation_id,
            },
            budget,
            operation.handle(),
            (),
            |original| {
                let references = original
                    .records()
                    .iter()
                    .filter_map(|row| match &row.record {
                        TelemetryRecord::Operational(culprit_core::Observation {
                            body: culprit_core::ObservationBody::DiagnosticRevision(revision),
                            ..
                        }) if matches!(
                            revision.episode.signal,
                            DiagnosticSignal::OriginalObservation {
                                condition: DiagnosticOriginalCondition::PostgresFailure,
                                ..
                            }
                        ) =>
                        {
                            Some(revision.episode.first.clone())
                        }
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                assert_eq!(references.len(), 1);
                Ok(references.into_iter().next().unwrap())
            },
        )
        .await
        .unwrap();
    assert_eq!(reference.capture, capture);
    let (_, original) = outbox.diagnostic_evidence(&reference).await.unwrap();
    let native: serde_json::Value = serde_json::to_value(original.record).unwrap();
    assert!(native.to_string().contains("53300"));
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
    for (extension, format) in [("json", postgres::Format::Json), ("csv", postgres::Format::Csv)] {
        let mut fixture = Fixture::new();
        fixture.epoch.clone_from(&source.epoch);
        fixture.feed.resource.clone_from(&source.resource);
        fixture.request.subject = CollectionSubject::Shared { resource: source.resource.clone() };
        fixture.feed.config.decoder = Decoder::Postgres(format);
        fixture.feed.id = fixture.feed.config.id(&source.resource).unwrap();
        let mut segments = vec![];
        for (sequence, name) in [(0, "first"), (1, "second")] {
            let from = root.join(format!("{name}.{extension}"));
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
                    culprit_core::facts::PostgresFact::PostgresLog(event),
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

#[tokio::test]
async fn a_revoked_route_cannot_publish_the_completed_file_page_or_move_its_position() {
    let fixture = Fixture::new();
    let event = line("53200");
    fs::write(fixture.path("first.json"), &event).unwrap();
    fixture.inventory(&[(0, "first.json", None)]);
    let workspace =
        Workspace::open_in(fixture.path("workspace"), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let name = "route";
    workspace
        .connections()
        .add(crate::NewConnection {
            name: name.into(),
            input: "postgres://reader@fixture.example.test/orders".into(),
            auth: Some(culprit_model::AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let connections = workspace.connections();
    let route = connections.saved_route(name).unwrap().for_collection();
    let mut outbox = fixture.outbox().await;
    let lease = outbox
        .reserve_saved(
            name,
            &fixture.request,
            crate::collector::outbox::CaptureRoute { id: &route.stored.id, generation: &route.stored.generation },
        )
        .await
        .unwrap();
    let authority = crate::connection::CaptureRoutePublication::new(connections.durable_routes(), route);
    let (page, rows) = segments::read(&fixture.feed, None, limits(&fixture.request.budget)).unwrap();
    assert_eq!(rows.len(), 1);
    workspace.connections().set_environment(name, culprit_model::Environment::Production).unwrap();
    let error = lease.finish_file_page_in(page, rows, authority).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert!(outbox.file_feed_position(&fixture.feed.id).await.unwrap().is_none());
    let status = outbox.status(8, None).await.unwrap();
    assert_eq!(status.ready, 0);
    assert_eq!(status.entries[0].state, OutboxCaptureState::Incomplete);
}
