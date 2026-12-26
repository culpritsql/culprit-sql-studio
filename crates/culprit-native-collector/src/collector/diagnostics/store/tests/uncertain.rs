//! Incidents from before a server restart stay uncertain for good, so in the long run they fill the saved state.
use super::*;
use crate::collector::{
    capture::test_capture_admission,
    diagnostics::{DiagnosticPolicies, analyze_pending},
    outbox::Outbox,
};
use culprit_model::serialization::json_size;
use culprit_protocol::{DiagnosisRefusal, MAX_DIAGNOSTIC_EPISODES, diagnostic_revision::RevisionSignal};
use std::collections::BTreeSet;
use tokio_util::sync::CancellationToken;

pub(super) fn before_the_restart(seen: &DiagnosticEpisode, index: i64) -> DiagnosticEpisode {
    in_epoch(seen, index, "before-the-restart")
}

fn in_epoch(seen: &DiagnosticEpisode, index: i64, epoch: &str) -> DiagnosticEpisode {
    let mut scope = seen.scope.clone();
    scope.native_epoch = Some(epoch.into());
    if let culprit_protocol::SourcePartition::InstanceLocal { epoch, .. } = &mut scope.partition {
        epoch.clone_from(&scope.native_epoch);
    }
    let mut first = seen.first.clone();
    first.source_scope_id = scope.receipt_scope_id().unwrap();
    let NativeRecordIdentity::Activity(key) = &mut first.native_key else { panic!("an activity") };
    key.session.id = index.to_string();
    let at = chrono::DateTime::parse_from_rfc3339("2026-11-13T00:00:00Z").unwrap() + chrono::TimeDelta::seconds(index);
    let at = culprit_model::UtcInstant::parse(&at.to_rfc3339()).unwrap();
    let mut incident = DiagnosticEpisode::start(scope, activity_signal(&first), at, first).unwrap();
    incident.lifecycle = DiagnosticLifecycle::Uncertain;
    incident
}

fn bytes(value: &impl serde::Serialize) -> usize {
    json_size(value, MAX_CHECKPOINT_BYTES).unwrap()
}

/// One incident that was just seen, and older ones until hardly a byte is free. Returns the sample that saw it, and the
/// older ones.
async fn full_state(path: &std::path::Path, lifecycle: DiagnosticLifecycle) -> (String, Vec<DiagnosticEpisode>) {
    full_state_of(path, |incident| incident.lifecycle = lifecycle).await
}

/// The same, with older ones as `change` leaves them.
async fn full_state_of(
    path: &std::path::Path,
    change: impl Fn(&mut DiagnosticEpisode),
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
    let mut full =
        outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 2).await.unwrap().checkpoints.remove(0);
    drop(outbox);

    let seen = full.episodes[0].clone();
    let older = |index: usize, epoch: &str| {
        let mut incident = in_epoch(&seen, index as i64, epoch);
        change(&mut incident);
        incident
    };
    let mut room = MAX_CHECKPOINT_BYTES - bytes(&full);
    let mut incidents = vec![];
    for index in 0.. {
        let incident = older(index, "before-the-restart");
        let bytes = bytes(&incident) + 1;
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
            let longer = older(index, &epoch);
            let more = bytes(&longer) - bytes(incident);
            if more > room {
                break 'full;
            }
            room -= more;
            *incident = longer;
        }
    }
    assert!(room < 16, "{room} bytes are free");
    full.episodes.extend(incidents.iter().cloned());
    let key = full.key().unwrap();
    let mut files = Files::open(test_capture_admission(), path).unwrap();
    files.recover().unwrap();
    let filled = files.journal.with_accounted_tx(|tx| {
        let (receipt, _) = stored::saved_checkpoint::<DiagnosticEpisode>(tx, &key)?.unwrap();
        stored::replace_checkpoint(tx, &key, &full, &receipt)
    });
    filled.unwrap();
    drop(files);
    (latest, incidents)
}

fn policies() -> DiagnosticPolicies {
    DiagnosticPolicies::for_activity("fixture", CollectionSubject::Database, ActivityPolicy::default()).unwrap()
}

#[tokio::test]
async fn the_oldest_uncertain_incidents_leave_when_a_new_one_finds_no_room() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let (_, uncertain) = full_state(&path, DiagnosticLifecycle::Uncertain).await;
    let mut files = Files::open(test_capture_admission(), &path).unwrap();
    files.recover().unwrap();
    baseline(&mut files, vec![activity("42"), activity("43")], true, 3);
    drop(files);

    let mut outbox = Outbox::open(test_capture_admission(), &path).unwrap();
    outbox.recover().await.unwrap();
    assert_eq!(analyze_pending(&mut outbox, &policies(), &CancellationToken::new(), 1, None).await.unwrap(), 1);
    assert!(outbox.delivery().refused_diagnoses().is_empty());
    let page = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 2).await.unwrap();
    let (kept, seen) = page.checkpoints[0]
        .episodes
        .iter()
        .partition::<Vec<_>, _>(|incident| incident.lifecycle == DiagnosticLifecycle::Uncertain);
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
        let (latest, older) = full_state(&path, lifecycle).await;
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
            let Err(Rejected::Rule(refused)) = changed else { panic!("{changed:?}") };
            assert_eq!(refused.diagnostic().unwrap().locator_in_test(), Some("diagnostic.commit.size"));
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
    let (_, asked) = full_state_of(&path, |incident| incident.analysis = DiagnosticAnalysisStatus::Collecting).await;
    let mut files = Files::open(test_capture_admission(), &path).unwrap();
    files.recover().unwrap();
    baseline(&mut files, vec![activity("42"), activity("43")], true, 3);
    drop(files);

    let mut outbox = Outbox::open(test_capture_admission(), &path).unwrap();
    outbox.recover().await.unwrap();
    assert_eq!(analyze_pending(&mut outbox, &policies(), &CancellationToken::new(), 1, None).await.unwrap(), 1);
    let page = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 2).await.unwrap();
    let kept = page.checkpoints[0].episodes.iter().map(|incident| incident.id.as_str()).collect::<BTreeSet<_>>();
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
