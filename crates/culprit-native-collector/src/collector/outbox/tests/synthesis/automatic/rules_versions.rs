//! Which analyses an original gets over restarts and with other rules.
use super::{failures::NewRules, *};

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
