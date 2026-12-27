//! Which analyses an original gets over restarts and with other rules.
use super::{
    failures::NewRules,
    out_of_time::{MINUTE, Slow, hurried, hurried_by_new_rules, is_about, slow_one, waits},
    *,
};
use tokio::time::advance;

/// Every analysis that is due, with the original it is about.
async fn analyses_due(outbox: &mut Outbox, automatic: &AutomaticSynthesis) -> Vec<(DiagnosticCaptureRef, String)> {
    let mut analyzed = Vec::new();
    loop {
        match turn(outbox, automatic).await {
            SynthesisTurn::Committed { primary, output, queue_retired: true, lost: None, .. } => {
                let manifest = outbox.verify(&output.capture.observation_id).await.unwrap();
                let CollectionSelection::DerivedDiagnosis { analysis_id } = manifest.request.selection else {
                    panic!("an analysis")
                };
                analyzed.push((primary, analysis_id));
            }
            SynthesisTurn::Idle => return analyzed,
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test]
async fn an_original_is_analyzed_once_by_each_version_of_the_rules_however_often_the_collector_restarts() {
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let reopened = || Outbox::open(crate::collector::capture::test_capture_admission(), &root).unwrap();
    let analysis = || QueueAnalysis { seen: Arc::default(), cancel: None };
    let old = AutomaticSynthesis::new(Arc::new(analysis()), CompletedCaptureBudget::default()).unwrap();
    let new = AutomaticSynthesis::new(Arc::new(NewRules(analysis())), CompletedCaptureBudget::default()).unwrap();
    install(&mut outbox, &old).await;
    let mut originals = vec![complete(&mut outbox).await, complete(&mut outbox).await];
    let mut before = analyses_due(&mut outbox, &old).await;
    for _ in 0..2 {
        drop(outbox);
        outbox = reopened();
        install(&mut outbox, &old).await;
        assert_eq!(analyses_due(&mut outbox, &old).await, [], "a restart alone makes no second analysis");
    }
    originals.push(complete(&mut outbox).await);
    before.extend(analyses_due(&mut outbox, &old).await);
    let originals = originals.iter().map(|manifest| original(&root, manifest)).collect::<Vec<_>>();
    let about = |analyses: &[(DiagnosticCaptureRef, String)]| {
        analyses.iter().map(|(primary, _)| primary.clone()).collect::<Vec<_>>()
    };
    assert_eq!(about(&before), originals, "each original once, and the one after the restarts too");

    drop(outbox);
    outbox = reopened();
    install(&mut outbox, &new).await;
    let after = analyses_due(&mut outbox, &new).await;
    assert_eq!(about(&after), originals);
    let ids = before.iter().chain(&after).map(|(_, id)| id).collect::<std::collections::BTreeSet<_>>();
    assert_eq!(ids.len(), 6, "the analysis of another rules version is another analysis");
    drop(outbox);
    outbox = reopened();
    install(&mut outbox, &new).await;
    assert_eq!(analyses_due(&mut outbox, &new).await, []);
}

/// Newer rules that find every sample too large.
struct Refusing;
impl Synthesizer for Refusing {
    fn analyzer(&self) -> ComponentVersion {
        ComponentVersion::package("queue-controlled-analysis", "1", None)
    }
    fn rules_version(&self) -> &str {
        "queue-controlled-2"
    }
    fn synthesize(&self, _: &SynthesisInput) -> Result<Synthesis> {
        Err(culprit_model::error_detail::CollectionStop::RowLimit.error())
    }
}

/// An analysis that is there by the old rules says nothing about the one by the new rules, which failed.
#[tokio::test]
async fn an_analysis_that_fails_by_new_rules_is_given_up_although_the_old_rules_made_one() {
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let old = automatic(Arc::default(), None);
    install(&mut outbox, &old).await;
    let mut originals = vec![complete(&mut outbox).await];
    assert_eq!(analyses_due(&mut outbox, &old).await.len(), 1);
    drop(outbox);

    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &root).unwrap();
    let new = AutomaticSynthesis::new(Arc::new(Refusing), CompletedCaptureBudget::default()).unwrap();
    install(&mut outbox, &new).await;
    originals.push(complete(&mut outbox).await);
    for manifest in &originals {
        let ended = turn(&outbox, &new).await;
        let SynthesisTurn::Failed { primary, .. } = ended else { panic!("it's given up: {ended:?}") };
        assert_eq!(primary, original(&root, manifest));
    }
    assert!(matches!(turn(&outbox, &new).await, SynthesisTurn::Idle));
    let state = backlog(&outbox).await;
    assert_eq!((state.pending, state.failed, state.failure_watermark.total), (0, 2, 2));
}

fn ordinary() -> (AutomaticSynthesis, AutomaticSynthesis) {
    let new = NewRules(QueueAnalysis { seen: Arc::default(), cancel: None });
    let new = AutomaticSynthesis::new(Arc::new(new), CompletedCaptureBudget::default()).unwrap();
    (automatic(Arc::default(), None), new)
}

/// A new version starts at any time, and then something always waits.
#[tokio::test]
async fn new_rules_take_over_what_waits_with_and_without_a_plan_and_make_each_analysis_once() {
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let guard = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
    let handle = guard.handle();
    let old = automatic(Arc::default(), Some(Arc::new(Mutex::new(Some(guard)))));
    install(&mut outbox, &old).await;
    let planned = complete(&mut outbox).await;
    let plain = complete(&mut outbox).await;
    assert!(outbox.delivery().synthesize_pending(&old, handle, ()).await.is_err(), "it ends after its plan");
    drop(outbox);

    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &root).unwrap();
    let (_, new) = ordinary();
    install(&mut outbox, &new).await;
    assert_eq!(counts(&outbox).await, (2, 0, 0, 2));
    let made = analyses_due(&mut outbox, &new).await;
    let originals = [&planned, &plain].map(|manifest| original(&root, manifest));
    assert_eq!(made.iter().map(|(primary, _)| primary.clone()).collect::<Vec<_>>(), originals);
    assert_eq!(counts(&outbox).await, (0, 2, 2, 0));
}

/// Whoever goes back to the version before loses no analysis and gets none twice.
#[tokio::test]
async fn the_older_version_that_comes_back_makes_only_what_it_hasnt_made() {
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let (old, new) = ordinary();
    install(&mut outbox, &old).await;
    let first = complete(&mut outbox).await;
    assert_eq!(analyses_due(&mut outbox, &old).await.len(), 1);
    let second = complete(&mut outbox).await;
    let [first, second] = [first, second].map(|manifest| original(&root, &manifest));
    let mut ids = std::collections::BTreeSet::new();
    let due: [(&AutomaticSynthesis, &[&DiagnosticCaptureRef]); 3] =
        [(&new, &[]), (&old, &[&second]), (&new, &[&first, &second])];
    for (rules, expected) in due {
        drop(outbox);
        outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &root).unwrap();
        install(&mut outbox, rules).await;
        if expected.is_empty() {
            continue; // It ends before it has made one.
        }
        let made = analyses_due(&mut outbox, rules).await;
        assert_eq!(made.iter().map(|(primary, _)| primary).collect::<Vec<_>>(), expected);
        ids.extend(made.into_iter().map(|(_, id)| id));
    }
    assert_eq!(ids.len(), 3);
}

/// The collector can end after an analysis is written and before its queue knows it. Another version may start next.
#[tokio::test]
async fn an_analysis_whose_queue_never_knew_it_isnt_made_twice_by_the_version_that_comes_back() {
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let (old, new) = ordinary();
    install(&mut outbox, &old).await;
    complete(&mut outbox).await;
    journal_fault(
        &outbox,
        "CREATE TRIGGER fail_synthesis_ack BEFORE DELETE ON synthesis_jobs BEGIN SELECT RAISE(ABORT,'controlled'); END",
    )
    .await;
    assert!(matches!(turn(&outbox, &old).await, SynthesisTurn::Committed { queue_retired: false, .. }));
    journal_fault(&outbox, "DROP TRIGGER fail_synthesis_ack").await;
    for (rules, due) in [(&new, 1), (&old, 0), (&new, 0)] {
        drop(outbox);
        outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &root).unwrap();
        install(&mut outbox, rules).await;
        assert_eq!(analyses_due(&mut outbox, rules).await.len(), due);
    }
    assert_eq!(counts(&outbox).await, (0, 2, 2, 0), "one analysis by each version");
}

/// The new version may be faster, so it doesn't inherit how often the old one had no time.
#[tokio::test(start_paused = true)]
async fn an_analysis_that_rests_gets_all_its_tries_again_from_new_rules() {
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let (slow, old) = hurried();
    install(&mut outbox, &old).await;
    let late = slow_one(&mut outbox, "one", &slow).await;
    assert!(waits(&turn(&outbox, &old).await));
    advance(MINUTE).await;
    assert!(waits(&turn(&outbox, &old).await));
    assert!(matches!(turn(&outbox, &old).await, SynthesisTurn::Idle), "it rests for two minutes");
    drop(outbox);

    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &root).unwrap();
    let (slow, new): (Slow, _) = hurried_by_new_rules();
    slow.lock().unwrap().insert(late.clone());
    install(&mut outbox, &new).await;
    for minutes in [1, 2, 4, 8, 8] {
        assert!(waits(&turn(&outbox, &new).await), "it goes at once, and then after the usual pauses");
        advance(MINUTE * minutes).await;
    }
    slow.lock().unwrap().clear();
    assert!(is_about(&turn(&outbox, &new).await, &late), "the sixth try is still to come");
}
