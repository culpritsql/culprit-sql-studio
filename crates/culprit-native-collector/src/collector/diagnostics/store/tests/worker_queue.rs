//! Nobody polls an instance that several databases share. Its recorded reads alone have to show that tasks wait for a
//! worker, also after the collector was restarted between two of them.
use super::{shared::seal, *};
use crate::collector::{
    capture::test_capture_admission,
    diagnostics::{DiagnosticPolicies, analyze_pending},
    outbox::Outbox,
};
use culprit_core::Observation;
use culprit_model::{ErrorCode, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_mssql::{read_sources::resources::SCHEDULERS, resources::schedulers::fixture::with_waiting};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::recipes::{RecipeAdmission, RecipeSubject};
use std::path::Path;
use tokio_util::sync::CancellationToken;

fn instance() -> SharedResourceIdentity {
    SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("deployment"),
        native: NativeIdentity::new("member"),
    }
}

/// An incident stays in the checkpoint while it has a question left. So these policies know who can answer this one.
fn policies() -> DiagnosticPolicies {
    let mut recipe = crate::capture_fixtures::investigations::investigation_fixture().recipe;
    recipe.id = "fixture.worker-starvation".into();
    recipe.selector = SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation).selector();
    recipe.subjects = vec![RecipeSubject::Shared(SharedResourceKind::Instance)];
    recipe.admission = RecipeAdmission::Unqualified;
    let subject = CollectionSubject::Shared { resource: instance() };
    let policies = DiagnosticPolicies::for_activity("fixture", subject, ActivityPolicy::default());
    policies.unwrap().with_recipes("fixture", vec![recipe]).unwrap()
}

/// What a read got of the schedulers: how many tasks wait at each of them.
#[derive(Clone, Copy)]
enum Read<'a> {
    All(&'a [u64]),
    Part(&'a [u64]),
    Failed,
}

/// A collector that starts, keeps one read of the schedulers, analyzes it and stops.
async fn after(path: &Path, minute: u32, read: Read<'_>) -> DiagnosticCheckpoint {
    let (waiting, is_all) = match read {
        Read::All(waiting) => (waiting, true),
        Read::Part(waiting) => (waiting, false),
        Read::Failed => (&[][..], false),
    };
    let mut files = match path.exists() {
        true => Files::open(test_capture_admission(), path).unwrap(),
        false => Files::create(test_capture_admission(), path, OutboxLimits::default()).unwrap(),
    };
    files.recover().unwrap();
    let rows: Vec<_> = (0..)
        .zip(waiting)
        .map(|(id, tasks)| Observation::from_counters(SCHEDULERS.id, with_waiting(id, *tasks)).unwrap())
        .map(TelemetryRecord::Operational)
        .collect();
    let count = u32::try_from(rows.len()).unwrap();
    let coverage = match read {
        Read::Failed => StateSourceCoverage::unavailable(SCHEDULERS.id.into(), ErrorCode::Timeout, None),
        _ => StateSourceCoverage::observed(SCHEDULERS.id.into(), count, is_all),
    };
    let at = |second: u32| format!("2026-11-14T{:02}:{:02}:{second:02}Z", 8 + minute / 60, minute % 60);
    let request = CollectionRequest {
        subject: CollectionSubject::Shared { resource: instance() },
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: Default::default(),
    };
    let source = CollectionDescription {
        target: CollectionTarget::Shared(instance()),
        partition: culprit_protocol::SourcePartition::InstanceLocal {
            member: Some(instance()),
            epoch: Some("startup".into()),
        },
        source: "shared-operational-state".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: at(0),
            observed_until: at(1),
            records: count,
            sources: vec![coverage],
        }),
    };
    seal(&mut files, request, source, rows, None);
    drop(files);
    let mut outbox = Outbox::open(test_capture_admission(), path).unwrap();
    outbox.recover().await.unwrap();
    let done = analyze_pending(&mut outbox, &policies(), &CancellationToken::new(), 1, None).await;
    assert_eq!(done.unwrap(), 1);
    let page = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 2).await.unwrap();
    page.checkpoints.into_iter().next().unwrap()
}

#[tokio::test]
async fn two_recorded_reads_open_the_incident_of_an_instance_that_nobody_polls() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let first = after(&path, 0, Read::All(&[2, 0, 3])).await;
    assert!(first.episodes.is_empty(), "one read can't show that it goes on");
    assert!(first.watches.is_empty(), "nobody polls it");

    let second = after(&path, 5, Read::All(&[0, 1, 4])).await;
    let [incident] = &second.episodes[..] else { panic!("five tasks still wait: {:?}", second.recorded) };
    assert_eq!(incident.scope.target, CollectionTarget::Shared(instance()));

    let quiet = root.path().join("quiet");
    for (minute, waiting) in [(0, [2, 0, 2]), (5, [2, 0, 2]), (10, [5, 0, 0]), (15, [0, 0, 0]), (20, [5, 0, 0])] {
        let seen = after(&quiet, minute, Read::All(&waiting)).await;
        assert!(seen.episodes.is_empty(), "minute {minute}");
    }
}

#[tokio::test]
async fn fifteen_quiet_minutes_end_the_incident_and_the_next_shortage_opens_another_one() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let (many, nobody) = (Read::All(&[5, 0]), Read::All(&[0, 0]));
    after(&path, 0, many).await;
    let opened = after(&path, 5, many).await.episodes.remove(0);
    assert_eq!(opened.lifecycle, DiagnosticLifecycle::Active);
    // The server was quiet for ten minutes. Then nobody could see all of it any more.
    for (minute, read) in [(10, nobody), (15, nobody), (21, Read::Failed), (26, Read::Part(&[0]))] {
        let seen = after(&path, minute, read).await;
        let [incident] = &seen.episodes[..] else { panic!("minute {minute}: {:?}", seen.episodes) };
        assert_eq!((&incident.id, incident.lifecycle), (&opened.id, DiagnosticLifecycle::Uncertain), "minute {minute}");
    }
    let is_over = |incident: &DiagnosticEpisode| incident.id == opened.id && incident.lifecycle.has_ended();
    let quiet = after(&path, 31, nobody).await;
    assert!(quiet.episodes.iter().all(is_over), "26 minutes after the last time: {:?}", quiet.episodes);

    let one_read = after(&path, 40, many).await;
    assert!(one_read.episodes.iter().all(is_over), "it takes two reads again");
    let returned = after(&path, 45, many).await;
    let open: Vec<_> = returned.episodes.iter().filter(|incident| !is_over(incident)).collect();
    let [incident] = open[..] else { panic!("one new incident: {:?}", returned.episodes) };
    assert!(incident.id != opened.id && incident.first_seen_at > opened.last_seen_at);
}
