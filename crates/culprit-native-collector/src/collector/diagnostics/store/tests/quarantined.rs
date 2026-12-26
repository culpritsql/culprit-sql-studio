//! A capture that is damaged costs its own diagnosis. Whatever builds on it goes on without it.
use super::{
    beside::{poll, reopened},
    failing::waiting,
    *,
};
use crate::collector::{
    capture::test_capture_admission,
    diagnostics::{DiagnosticPolicies, NativeQueue, analyze_pending},
    outbox::Outbox,
};
use culprit_collector::diagnostics::{DiagnosticQueue, DiagnosticTurn};
use culprit_core::telemetry::fixture::{cases::GroupReplicationCase, recorded::group_replication_evidence};
use culprit_protocol::{DiagnosisRefusal, OutboxCaptureState, QuarantinedCapture};
use std::{collections::BTreeMap, path::Path};
use tokio_util::sync::CancellationToken;

fn policies() -> DiagnosticPolicies {
    DiagnosticPolicies::for_activity("fixture", CollectionSubject::Database, ActivityPolicy::default()).unwrap()
}

/// One of its files isn't what the collector wrote any more.
fn damage(root: &Path, capture: &str) {
    let entries = std::fs::read_dir(root.join("captures").join(capture)).unwrap();
    let rows = entries.map(|entry| entry.unwrap().path()).find(|path| path.extension().is_some_and(|e| e == "ndjson"));
    let rows = rows.unwrap();
    let mut bytes = std::fs::read(&rows).unwrap();
    bytes.push(b'\n');
    std::fs::write(rows, bytes).unwrap();
}

#[tokio::test]
async fn a_damaged_capture_loses_only_its_own_diagnosis_and_is_named_once() {
    for is_known in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("outbox");
        let mut files = Files::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap();
        let samples =
            [0, 2, 4, 6].map(|second| baseline(&mut files, vec![activity("42")], true, second).observation_id);
        drop(files);
        let mut outbox = Outbox::open(test_capture_admission(), &path).unwrap();
        outbox.recover().await.unwrap();
        let (policies, cancellation) = (policies(), CancellationToken::new());
        // The second poll that sees the request at work opens the incident.
        assert_eq!(analyze_pending(&mut outbox, &policies, &cancellation, 2, None).await.unwrap(), 2);
        let incidents = async |outbox: &Outbox| {
            let page = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 2).await.unwrap();
            page.checkpoints.into_iter().next().unwrap().episodes
        };
        let open = incidents(&outbox).await;
        assert!(!open.is_empty());

        damage(&path, &samples[2]);
        if is_known {
            outbox.verify(&samples[2]).await.unwrap_err();
        }
        assert_eq!(analyze_pending(&mut outbox, &policies, &cancellation, 9, None).await.unwrap(), 1, "{is_known}");
        let later = incidents(&outbox).await;
        assert_eq!(later.len(), open.len());
        assert!(later.iter().zip(&open).all(|(later, open)| later.id == open.id));
        assert!(later.iter().all(|incident| incident.latest.capture.observation_id == samples[3]));

        let id = samples[2].clone();
        let rule = outbox.files.run(|| move |files| Ok(files.journal.capture(&id)?.quarantine_rule)).await.unwrap();
        let refusal = DiagnosisRefusal::Quarantined { rule: Some(rule.as_ref().unwrap().to_string()) };
        let delivery = outbox.delivery();
        assert_eq!(delivery.newest_refusals(), BTreeMap::from([(("fixture".to_owned(), refusal), 1)]));
        let named = QuarantinedCapture { observation_id: samples[2].clone(), connection: "fixture".into(), rule };
        assert_eq!(delivery.take_quarantined(), [named], "whoever finds it names it, and nobody else does");
    }
}

/// Every start would find the same file first. It must not end the analysis of every database, run after run.
#[tokio::test]
async fn one_damaged_file_leaves_the_other_databases_their_diagnoses_also_after_a_restart() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let mut files = Files::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    let first = baseline(&mut files, vec![activity("42")], true, 0).observation_id;
    let template = files.diagnostic_input(&first, DIAGNOSTIC_CONTROLLER_VERSION).unwrap().source;
    let broken = poll(&mut files, &template, "broken");
    poll(&mut files, &template, "other");
    drop(files);
    damage(&path, &broken);
    for run in 0..2 {
        let mut outbox = reopened(&path).await;
        assert_eq!(waiting(&outbox).await.is_empty(), run == 1, "the second run finds nothing left to do");
        let analyzed = analyze_pending(&mut outbox, &policies(), &CancellationToken::new(), 9, None).await.unwrap();
        assert_eq!(analyzed, if run == 0 { 2 } else { 0 });
        assert!(waiting(&outbox).await.is_empty());
        let refused = outbox.delivery().newest_refusals();
        assert_eq!(refused.values().sum::<u64>(), u64::from(run == 0), "it is counted once: {refused:?}");
        let page = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 9).await.unwrap();
        assert_eq!(page.checkpoints.len(), 2, "nothing says that the damaged sample was analyzed");
        let kept = outbox.status(9, None).await.unwrap().entries;
        let is_set_aside = |id: &str| {
            kept.iter().any(|kept| kept.capture.observation_id == id && kept.state == OutboxCaptureState::Quarantined)
        };
        assert!(is_set_aside(&broken) && !is_set_aside(&first));
    }
}

#[tokio::test]
async fn a_capture_that_is_put_aside_during_its_diagnosis_is_counted_with_the_next_look() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let mut files = Files::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    let sample = baseline(&mut files, vec![activity("42")], true, 0).observation_id;
    drop(files);
    let mut outbox = Outbox::open(test_capture_admission(), &path).unwrap();
    outbox.recover().await.unwrap();
    let (policies, cancellation, delivery) = (policies(), CancellationToken::new(), outbox.delivery());
    let mut queue = NativeQueue::new(&mut outbox, &policies, None, &cancellation);
    let input = queue.next().await.unwrap().unwrap();
    delivery.quarantine_archive(&sample, None).await.unwrap();
    assert!(matches!(queue.process(input).await.unwrap(), DiagnosticTurn::Stale(_)));
    assert!(delivery.newest_refusals().is_empty());
    assert!(queue.next().await.unwrap().is_none());
    let refusal = DiagnosisRefusal::Quarantined { rule: None };
    assert_eq!(delivery.newest_refusals(), BTreeMap::from([(("fixture".to_owned(), refusal), 1)]));
}

#[test]
fn a_diagnosis_goes_on_without_an_earlier_sample_that_is_damaged() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let mut files = Files::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    let (source, rows) = group_replication_evidence(GroupReplicationCase::Queued);
    let subject = match &source.target {
        CollectionTarget::Shared(resource) => CollectionSubject::Shared { resource: resource.clone() },
        _ => CollectionSubject::Database,
    };
    let request = CollectionRequest {
        subject,
        selection: CollectionSelection::plain_snapshot(source.observation.snapshot().unwrap().dataset),
        budget: Default::default(),
    };
    let [earlier, later] =
        [(); 2].map(|()| shared::seal(&mut files, request.clone(), source.clone(), rows.clone(), None).observation_id);
    let owner = format!("{}{later}", stored::INPUT_OWNER);
    files.journal.with_tx(|tx| capture_journal::pin(tx, &owner, &earlier)).unwrap();
    for held in [1, 0] {
        let input = files.diagnostic_input(&later, DIAGNOSTIC_CONTROLLER_VERSION).unwrap();
        assert_eq!(input.replication_predecessors.len(), held);
        damage(&path, &earlier);
    }
}
