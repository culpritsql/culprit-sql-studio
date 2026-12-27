//! Incidents from before a server restart stay uncertain for good, so in the long run they fill the saved state. Open
//! ones can fill it too, and none of them ends for that.
use super::{super::room::MEMORY_BYTES, *};
use crate::collector::{
    capture::test_capture_admission,
    diagnostics::{DiagnosticPolicies, analyze_pending},
    outbox::Outbox,
};
use culprit_model::{SharedResourceIdentity, SharedResourceKind, serialization::json_size};
use culprit_protocol::{
    DiagnosisRefusal, MAX_DIAGNOSTIC_EPISODES, SourcePartition, diagnostic_revision::RevisionSignal,
};
use std::collections::BTreeSet;
use tokio_util::sync::CancellationToken;

/// From an earlier run of the server that was seen. Its samples show that nobody can follow these any more.
fn before_the_restart(seen: &DiagnosticEpisode, index: i64, epoch: &str) -> DiagnosticEpisode {
    let mut incident = older(seen, index, epoch, seen.scope.partition.clone());
    incident.lifecycle = DiagnosticLifecycle::Uncertain;
    incident
}

/// From another server of the same database. A sample of the first one says nothing about these.
fn on_another_server(seen: &DiagnosticEpisode, index: i64, epoch: &str) -> DiagnosticEpisode {
    let member = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("machine"),
        native: NativeIdentity::new("replica"),
    };
    older(seen, index, epoch, SourcePartition::InstanceLocal { member: Some(member), epoch: Some(epoch.into()) })
}

fn older(seen: &DiagnosticEpisode, index: i64, epoch: &str, partition: SourcePartition) -> DiagnosticEpisode {
    let scope = DiagnosticScope { native_epoch: Some(epoch.into()), partition, ..seen.scope.clone() };
    let mut first = seen.first.clone();
    first.source_scope_id = scope.receipt_scope_id().unwrap();
    let NativeRecordIdentity::Activity(key) = &mut first.native_key else { panic!("an activity") };
    key.session.id = index.to_string();
    let at = chrono::DateTime::parse_from_rfc3339("2026-11-13T00:00:00Z").unwrap() + chrono::TimeDelta::seconds(index);
    let at = culprit_model::UtcInstant::parse(&at.to_rfc3339()).unwrap();
    DiagnosticEpisode::start(scope, activity_signal(&first), at, first).unwrap()
}

/// With the comma behind it.
fn bytes(value: &impl serde::Serialize) -> usize {
    json_size(value, MAX_CHECKPOINT_BYTES).unwrap() + 1
}

/// Save this state in the place of the last one.
fn replace_state(path: &std::path::Path, state: &DiagnosticCheckpoint) {
    let key = state.key().unwrap();
    let mut files = Files::open(test_capture_admission(), path).unwrap();
    files.recover().unwrap();
    let replaced = files.journal.with_accounted_tx(|tx| {
        let (receipt, _) = stored::saved_checkpoint::<DiagnosticEpisode>(tx, &key)?.unwrap();
        stored::replace_checkpoint(tx, &key, state, &receipt)
    });
    replaced.unwrap();
}

async fn saved_state(outbox: &Outbox) -> DiagnosticCheckpoint {
    outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 2).await.unwrap().checkpoints.remove(0)
}

/// One incident that was just seen, and older ones until only about `free` bytes are left. `older` makes one for each
/// number and each name of its epoch. Returns the sample that saw the new one, and the older ones.
async fn full_state(
    path: &std::path::Path,
    free: usize,
    older: impl Fn(&DiagnosticEpisode, i64, &str) -> DiagnosticEpisode,
) -> (String, Vec<DiagnosticEpisode>) {
    let mut files = Files::create(test_capture_admission(), path, OutboxLimits::default()).unwrap();
    // The second one opens the incident.
    for second in [0, 1] {
        baseline(&mut files, vec![activity("42")], true, second);
    }
    let latest = baseline(&mut files, vec![activity("42")], true, 2).observation_id;
    drop(files);
    let mut outbox = Outbox::open(test_capture_admission(), path).unwrap();
    outbox.recover().await.unwrap();
    assert_eq!(analyze_pending(&mut outbox, &policies(), &CancellationToken::new(), 3, None).await.unwrap(), 3);
    let mut full = saved_state(&outbox).await;
    drop(outbox);

    let seen = full.episodes[0].clone();
    let mut room = MAX_CHECKPOINT_BYTES - MEMORY_BYTES as usize - bytes(&seen) - free;
    let mut incidents = vec![];
    for index in 0.. {
        let incident = older(&seen, index, "before-the-restart");
        let bytes = bytes(&incident);
        if bytes > room {
            break;
        }
        room -= bytes;
        incidents.push(incident);
    }
    assert!(incidents.len() < MAX_DIAGNOSTIC_EPISODES, "the size is what ends first");
    // Longer names of the old epoch use up what is left.
    'full: for dashes in 1..100 {
        let epoch = format!("before-the-restart{}", "-".repeat(dashes));
        for (index, incident) in incidents.iter_mut().enumerate() {
            let longer = older(&seen, index as i64, &epoch);
            let more = bytes(&longer) - bytes(incident);
            if more > room {
                break 'full;
            }
            room -= more;
            *incident = longer;
        }
    }
    assert!(room < 16, "{room} bytes more than {free} are free");
    full.episodes.extend(incidents.iter().cloned());
    replace_state(path, &full);
    (latest, incidents)
}

fn policies() -> DiagnosticPolicies {
    DiagnosticPolicies::for_activity("fixture", CollectionSubject::Database, ActivityPolicy::default()).unwrap()
}

/// Diagnose a poll that sees the known request, and another one that is new to it.
async fn after_another_poll(path: &std::path::Path, second: u32) -> Outbox {
    let mut files = Files::open(test_capture_admission(), path).unwrap();
    files.recover().unwrap();
    baseline(&mut files, vec![activity("42"), activity("43")], true, second);
    drop(files);
    let mut outbox = Outbox::open(test_capture_admission(), path).unwrap();
    outbox.recover().await.unwrap();
    assert_eq!(analyze_pending(&mut outbox, &policies(), &CancellationToken::new(), 1, None).await.unwrap(), 1);
    outbox
}

#[tokio::test]
async fn the_oldest_uncertain_incidents_leave_when_a_new_one_finds_no_room() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let (_, uncertain) = full_state(&path, 0, before_the_restart).await;
    let outbox = after_another_poll(&path, 3).await;
    assert!(outbox.delivery().refused_diagnoses().is_empty());
    let state = saved_state(&outbox).await;
    let (kept, seen) =
        state.episodes.iter().partition::<Vec<_>, _>(|incident| incident.lifecycle == DiagnosticLifecycle::Uncertain);
    assert_eq!(seen.len(), 2, "the known incident goes on and the new one is there");
    let gone = uncertain.len() - kept.len();
    assert!(gone >= uncertain.len() / 5 && gone <= uncertain.len() / 3, "{gone} of {}", uncertain.len());
    let ids = |incidents: &mut dyn Iterator<Item = &DiagnosticEpisode>| {
        incidents.map(|incident| incident.id.clone()).collect::<BTreeSet<_>>()
    };
    assert_eq!(ids(&mut kept.into_iter()), ids(&mut uncertain[gone..].iter()), "only the oldest are gone");
}

/// A question changes one incident, and a few bytes more are too many. Without an old incident that may leave, only
/// this change is lost.
#[tokio::test]
async fn a_question_makes_room_like_a_diagnosis_and_never_ends_the_run() {
    for lifecycle in [DiagnosticLifecycle::Uncertain, DiagnosticLifecycle::Active] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("outbox");
        let full = full_state(&path, 0, |seen, index, epoch| {
            let mut incident = before_the_restart(seen, index, epoch);
            incident.lifecycle = lifecycle;
            incident
        });
        let (latest, older) = full.await;
        let mut files = Files::open(test_capture_admission(), &path).unwrap();
        files.recover().unwrap();
        let input = files.diagnostic_input(&latest, DIAGNOSTIC_CONTROLLER_VERSION).unwrap();
        let before = input.checkpoint.clone().unwrap();
        let mut next = before.episodes[0].clone();
        next.analysis = DiagnosticAnalysisStatus::Unresolved;
        next.issue = Some(DiagnosticAnalysisIssue::SourceUnavailable {
            code: Some(culprit_model::ErrorCode::PermissionDenied),
            stopped: Some(culprit_model::error_detail::CollectionStop::SourceUnavailable),
        });
        let at = culprit_collector::clock::now().to_rfc3339();
        let revision = DiagnosticRevision::between(Some(&before.episodes[0]), next, &at).unwrap().unwrap();
        let mut checkpoint = DiagnosticCheckpoint { input: input.parent.clone(), ..before.clone() };
        checkpoint.episodes[0] = revision.episode.clone();
        let change = DiagnosticUpdate {
            historical_episodes: vec![],
            step_id: digest(b"one question"),
            analyzed_at: revision.analyzed_at.clone(),
            revisions: vec![revision.clone()],
            checkpoint,
        };
        let changed = files.commit_change(&input, change);
        let after = files.diagnostic_input(&latest, DIAGNOSTIC_CONTROLLER_VERSION).unwrap().checkpoint.unwrap();
        if lifecycle == DiagnosticLifecycle::Uncertain {
            changed.unwrap();
            assert_eq!(after.episodes[0], revision.episode);
            let gone = older.len() + 1 - after.episodes.len();
            assert!(gone >= older.len() / 5 && gone <= older.len() / 3, "{gone} of {}", older.len());
        } else {
            assert!(matches!(changed, Err(Unsaved::NoRoom)), "{changed:?}");
            assert_eq!(after, before);
        }
    }
}

/// The server is being asked about every older incident. The limit holds all the same, so the oldest have to go. They
/// go one by one until there is room, and the operator hears of each.
#[tokio::test]
async fn an_incident_that_the_server_is_being_asked_about_leaves_last_and_never_in_silence() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let full = full_state(&path, 0, |seen, index, epoch| {
        let mut incident = before_the_restart(seen, index, epoch);
        incident.analysis = DiagnosticAnalysisStatus::Collecting;
        incident
    });
    let (_, asked) = full.await;
    let mut outbox = after_another_poll(&path, 3).await;
    let state = saved_state(&outbox).await;
    let kept = state.episodes.iter().map(|incident| incident.id.as_str()).collect::<BTreeSet<_>>();
    let gone = asked.iter().take_while(|incident| !kept.contains(incident.id.as_str())).count();
    assert!((1..10).contains(&gone), "only as many as the new one needs: {gone}");
    assert!(asked[gone..].iter().all(|incident| kept.contains(incident.id.as_str())), "only the oldest are gone");

    // The next turn says it.
    assert_eq!(analyze_pending(&mut outbox, &policies(), &CancellationToken::new(), 1, None).await.unwrap(), 0);
    let refusals = outbox.delivery().newest_refusals().into_iter().collect::<Vec<_>>();
    let [((connection, refusal @ DiagnosisRefusal::Forgotten { incident, .. }), count)] = &refusals[..] else {
        panic!("{refusals:?}")
    };
    assert_eq!((connection.as_str(), *count), ("fixture", gone as u64));
    assert_eq!(refusal.opened_by(), Some(asked[0].signal.opened_by()));
    assert!(asked[..gone].iter().any(|forgotten| forgotten.id == *incident));
}

/// Open incidents of another server of this database leave no room. None of them ends for the new one, which is named
/// and opens with the next sample after some are over.
#[tokio::test]
async fn a_new_incident_without_room_waits_and_ends_no_open_one() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    // Enough for what the known incident grows by, and not for another one.
    let (_, open) = full_state(&path, 256, on_another_server).await;
    let outbox = after_another_poll(&path, 3).await;
    let mut state = saved_state(&outbox).await;
    let refused = outbox.delivery().newest_refusals().into_iter().collect::<Vec<_>>();
    let [((_, DiagnosisRefusal::NoRoom { incident: waits, opened_by }), 1)] = &refused[..] else {
        panic!("{refused:?}")
    };
    assert_eq!(opened_by, open[0].signal.opened_by());
    assert_eq!(state.episodes.len(), open.len() + 1);
    assert!(open.iter().all(|incident| state.episodes.contains(incident)), "each stays as it was");
    let known = state.episodes.iter().find(|incident| !open.contains(incident)).unwrap().clone();
    assert!(known.id != *waits && known.last_seen_at.as_str().contains("08:00:03"), "the known one goes on");
    drop(outbox);

    let (over, still_open) = open.split_at(2);
    for incident in &mut state.episodes {
        if over.iter().any(|over| over.id == incident.id) {
            incident.lifecycle = DiagnosticLifecycle::Uncertain;
        }
    }
    replace_state(&path, &state);
    let state = saved_state(&after_another_poll(&path, 4).await).await;
    assert!(still_open.iter().all(|incident| state.episodes.contains(incident)));
    let beside = |incident: &&DiagnosticEpisode| !open.iter().any(|other| other.id == incident.id);
    let [one, other] = &state.episodes.iter().filter(beside).collect::<Vec<_>>()[..] else {
        panic!("the known and the new one")
    };
    assert!([one, other].iter().any(|incident| incident.id == known.id));
    assert!([one, other].iter().all(|incident| incident.lifecycle == DiagnosticLifecycle::Active));
}
