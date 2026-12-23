//! Incidents from before a server restart stay uncertain for good, so in the long run they fill the saved state.
use super::*;
use crate::collector::{
    capture::test_capture_admission,
    diagnostics::{DiagnosticPolicies, analyze_pending},
    outbox::Outbox,
};
use culprit_model::serialization::json_size;
use culprit_protocol::MAX_DIAGNOSTIC_EPISODES;
use std::collections::BTreeSet;
use tokio_util::sync::CancellationToken;

pub(super) fn before_the_restart(seen: &DiagnosticEpisode, index: i64) -> DiagnosticEpisode {
    let mut scope = seen.scope.clone();
    scope.native_epoch = Some("before-the-restart".into());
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

#[tokio::test]
async fn the_oldest_uncertain_incidents_leave_when_a_new_one_finds_no_room() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let mut files = Files::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    baseline(&mut files, vec![activity("42")], true, 0);
    baseline(&mut files, vec![activity("42")], true, 1);
    drop(files);
    let policies = DiagnosticPolicies::for_activity("fixture", CollectionSubject::Database, ActivityPolicy::default());
    let policies = policies.unwrap();
    let mut outbox = Outbox::open(test_capture_admission(), &path).unwrap();
    outbox.recover().await.unwrap();
    assert_eq!(analyze_pending(&mut outbox, &policies, &CancellationToken::new(), 2, None).await.unwrap(), 2);
    let mut full =
        outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 2).await.unwrap().checkpoints.remove(0);
    drop(outbox);

    let mut room = MAX_CHECKPOINT_BYTES - json_size(&full, MAX_CHECKPOINT_BYTES).unwrap();
    let mut uncertain = vec![];
    for index in 0.. {
        let incident = before_the_restart(&full.episodes[0], index);
        let bytes = json_size(&incident, MAX_CHECKPOINT_BYTES).unwrap() + 1;
        if bytes > room {
            break;
        }
        room -= bytes;
        uncertain.push(incident);
    }
    assert!(uncertain.len() < MAX_DIAGNOSTIC_EPISODES, "the size is what ends first");
    full.episodes.extend(uncertain.iter().cloned());
    let key = full.key().unwrap();
    let mut files = Files::open(test_capture_admission(), &path).unwrap();
    files.recover().unwrap();
    let filled = files.journal.with_accounted_tx(|tx| {
        let (receipt, _) = stored::saved_checkpoint::<DiagnosticEpisode>(tx, &key)?.unwrap();
        stored::replace_checkpoint(tx, &key, &full, &receipt)
    });
    filled.unwrap();
    baseline(&mut files, vec![activity("42"), activity("43")], true, 2);
    drop(files);

    let mut outbox = Outbox::open(test_capture_admission(), &path).unwrap();
    outbox.recover().await.unwrap();
    assert_eq!(analyze_pending(&mut outbox, &policies, &CancellationToken::new(), 1, None).await.unwrap(), 1);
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
