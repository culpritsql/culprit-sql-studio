use super::*;
use culprit_model::{
    ComponentVersion, derived_diagnosis::DerivedOutputCoverage, error_detail::CollectionStop, limits::OperationGuard,
};
use culprit_protocol::derived_diagnosis::DerivedFindingEvaluations;

struct ScopedAssessment {
    observer: QueueAnalysis,
    full: bool,
}

impl Synthesizer for ScopedAssessment {
    fn analyzer(&self) -> ComponentVersion {
        self.observer.analyzer()
    }

    fn rules_version(&self) -> &str {
        self.observer.rules_version()
    }

    fn synthesize(&self, input: &SynthesisInput) -> Result<Synthesis> {
        use culprit_model::{check_evidence::CheckStatus, derived_diagnosis::DerivedCheckEvaluation};
        use culprit_protocol::derived_diagnosis::{DerivedFindingAssessment, DerivedFindingScope};
        let mut output = self.observer.synthesize(input)?.diagnosis;
        output.description.output_coverage.findings = DerivedOutputCoverage::Evaluated;
        output.description.finding_evaluations = DerivedFindingEvaluations {
            checks: vec![DerivedCheckEvaluation {
                check: "orders-check".into(),
                status: if self.full { CheckStatus::Assessed } else { CheckStatus::Unavailable },
                reason: (!self.full).then(|| "Requirements unavailable".into()),
                missing: vec![],
                assessed_queries: 0,
                unlisted: 0,
            }],
            assessments: vec![DerivedFindingAssessment {
                input: 0,
                scope: DerivedFindingScope::Operational,
                checks: vec![0],
                limitations: vec![],
                catalog_inputs: vec![],
            }],
            assessment_count: 1,
            omitted_assessments: 0,
        };
        input.validate_diagnosis(&output, &self.analyzer())?;
        Ok(output.into())
    }
}

#[tokio::test]
async fn a_roster_only_change_keeps_committed_analysis_and_does_not_run_new_assessments() {
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let owner = source().target.engine();
    let seen = Arc::new(Mutex::new(vec![]));
    let worker = |roster, full| {
        AutomaticSynthesis::new_in(
            Arc::new(ScopedAssessment { observer: QueueAnalysis { seen: seen.clone(), cancel: None }, full }),
            CompletedCaptureBudget::default(),
            Arc::new(roster),
        )
        .unwrap()
    };
    let full = worker(culprit_portable_roster::builtin_roster(), true);
    let narrow = worker(culprit_portable_roster::builtin_subset(std::slice::from_ref(&owner)).unwrap(), false);
    assert_ne!(full.registration().key().unwrap(), narrow.registration().key().unwrap());
    install(&mut outbox, &full).await;
    complete(&mut outbox).await;
    let SynthesisTurn::Committed { output, queue_retired: true, .. } = turn(&outbox, &full).await else { panic!() };
    let before = outbox.verify(&output.capture.observation_id).await.unwrap();
    assert_eq!(seen.lock().unwrap().len(), 1);
    drop(outbox);

    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &root).unwrap();
    install(&mut outbox, &narrow).await;
    assert!(matches!(turn(&outbox, &narrow).await, SynthesisTurn::Idle));
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert_eq!(counts(&outbox).await, (0, 1, 1, 0));
    let after = outbox.verify(&output.capture.observation_id).await.unwrap();
    assert_eq!(serde_json::to_vec(&before).unwrap(), serde_json::to_vec(&after).unwrap());
}
use crate::collector::synthesis::{SynthesisFailureWatermark, Synthesizer};
use std::sync::atomic::{AtomicBool, Ordering};

struct FailureOnce {
    ordinary: QueueAnalysis,
    first: AtomicBool,
    reason: CollectionStop,
}
impl Synthesizer for FailureOnce {
    fn analyzer(&self) -> ComponentVersion {
        self.ordinary.analyzer()
    }
    fn rules_version(&self) -> &str {
        self.ordinary.rules_version()
    }
    fn synthesize(&self, input: &SynthesisInput) -> Result<Synthesis> {
        if self.first.swap(false, Ordering::AcqRel) {
            return Err(self.reason.error());
        }
        self.ordinary.synthesize(input)
    }
}
fn failing(reason: CollectionStop) -> (Arc<FailureOnce>, AutomaticSynthesis) {
    let analyzer = Arc::new(FailureOnce {
        ordinary: QueueAnalysis { seen: Arc::new(Mutex::new(vec![])), cancel: None },
        first: AtomicBool::new(true),
        reason,
    });
    let automatic = AutomaticSynthesis::new(analyzer.clone(), CompletedCaptureBudget::default()).unwrap();
    (analyzer, automatic)
}
fn empty_watermark(watermark: &SynthesisFailureWatermark) {
    assert_eq!(watermark.total, 0);
    assert!(watermark.latest.is_none());
}

#[tokio::test]
async fn a_sample_that_is_too_large_is_given_up_at_once_and_the_next_one_is_still_analyzed() {
    for reason in [CollectionStop::ByteLimit, CollectionStop::RowLimit] {
        let temp = tempfile::tempdir().unwrap();
        let (root, mut outbox) = box_at(&temp);
        let (_, automatic) = failing(reason);
        install(&mut outbox, &automatic).await;
        let first = complete(&mut outbox).await;
        let second = complete(&mut outbox).await;
        let first = original(&root, &first);
        let second = original(&root, &second);
        let SynthesisTurn::Failed { primary, code, rule } = turn(&outbox, &automatic).await else { panic!() };
        assert_eq!(primary, first);
        assert_eq!(code, reason.error().code);
        assert_eq!(rule, "synthesis.step.analysis", "the analyzer's error names no rule of its own");
        let state = backlog(&outbox).await;
        assert_eq!((state.pending, state.failed, state.failure_watermark.total), (1, 1, 1));
        let latest = state.failure_watermark.latest.unwrap();
        assert_eq!(latest.primary, first);
        assert_eq!(latest.code, code);
        assert!(matches!(turn(&outbox,&automatic).await,SynthesisTurn::Committed{primary,..} if primary==second));
        assert_eq!(backlog(&outbox).await.failure_watermark.total, 1);
        assert_eq!(outbox.status(10, None).await.unwrap().source_debts, 0);
    }
}

struct HeldOnce {
    ordinary: QueueAnalysis,
    entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    release: Arc<(Mutex<bool>, std::sync::Condvar)>,
}
impl Synthesizer for HeldOnce {
    fn analyzer(&self) -> ComponentVersion {
        self.ordinary.analyzer()
    }
    fn rules_version(&self) -> &str {
        self.ordinary.rules_version()
    }
    fn synthesize(&self, input: &SynthesisInput) -> Result<Synthesis> {
        if let Some(entered) = self.entered.lock().unwrap().take() {
            entered.send(()).unwrap();
            let (mutex, ready) = self.release.as_ref();
            let mut released = mutex.lock().unwrap();
            while !*released {
                released = ready.wait(released).unwrap();
            }
        }
        self.ordinary.synthesize(input)
    }
}
#[tokio::test(start_paused = true)]
async fn an_actual_local_deadline_lets_the_analysis_wait_without_expiring_the_outer_owner_or_losing_later_work() {
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let (entered, started) = tokio::sync::oneshot::channel();
    let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let local_timeout = std::time::Duration::from_secs(1);
    let automatic = AutomaticSynthesis::new(
        Arc::new(HeldOnce {
            ordinary: QueueAnalysis { seen: Arc::new(Mutex::new(vec![])), cancel: None },
            entered: Mutex::new(Some(entered)),
            release: release.clone(),
        }),
        CompletedCaptureBudget { timeout: local_timeout, ..Default::default() },
    )
    .unwrap();
    let owner = OperationGuard::new(std::time::Duration::from_secs(300)).unwrap();
    outbox.register_automatic_synthesis(&automatic, owner.handle(), ()).await.unwrap();
    let first = complete(&mut outbox).await;
    let second = complete(&mut outbox).await;
    let delivery = outbox.delivery();
    let synthesis = delivery.synthesize_pending(&automatic, owner.handle(), ());
    tokio::pin!(synthesis);
    tokio::select! {
        entered = started => entered.unwrap(),
        early = &mut synthesis => panic!("synthesis returned before entering analysis: {early:?}"),
    }
    // The held blocking worker keeps Tokio's clock from advancing until the test advances it.
    tokio::time::advance(local_timeout).await;
    {
        let (mutex, ready) = release.as_ref();
        *mutex.lock().unwrap() = true;
        ready.notify_one();
    }
    let late = synthesis.await.unwrap();
    assert!(matches!(late, SynthesisTurn::Deferred { reason: SynthesisDeferral::LocalBudget }), "{late:?}");
    assert!(!owner.handle().is_cancelled());
    assert!(!owner.handle().remaining().is_zero());
    assert_eq!(delivery.synthesis_backlog(owner.handle(), ()).await.unwrap().failure_watermark.total, 0);
    let next = delivery.synthesize_pending(&automatic, owner.handle(), ()).await.unwrap();
    assert!(matches!(next, SynthesisTurn::Committed { primary, .. } if primary == original(&root, &second)));
    tokio::time::advance(std::time::Duration::from_secs(60)).await;
    let again = delivery.synthesize_pending(&automatic, owner.handle(), ()).await.unwrap();
    assert!(matches!(again, SynthesisTurn::Committed { primary, .. } if primary == original(&root, &first)));
    assert_eq!(counts(&outbox).await, (0, 2, 2, 0));
}

#[tokio::test]
async fn caller_cancellation_retains_the_job_and_pins_without_recording_an_analysis_loss() {
    let temp = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temp);
    let owner = Arc::new(Mutex::new(Some(OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap())));
    let automatic = automatic(Arc::new(Mutex::new(vec![])), Some(owner.clone()));
    install(&mut outbox, &automatic).await;
    complete(&mut outbox).await;
    let handle = owner.lock().unwrap().as_ref().unwrap().handle();
    assert!(outbox.delivery().synthesize_pending(&automatic, handle, ()).await.is_err());
    assert_eq!(counts(&outbox).await, (1, 0, 0, 1));
    empty_watermark(&backlog(&outbox).await.failure_watermark);
    assert!(matches!(turn(&outbox, &automatic).await, SynthesisTurn::Committed { .. }));
    empty_watermark(&backlog(&outbox).await.failure_watermark);
}

/// The same analysis by a newer version of its rules.
pub(super) struct NewRules<A = QueueAnalysis>(pub A);
impl<A: Synthesizer> Synthesizer for NewRules<A> {
    fn analyzer(&self) -> ComponentVersion {
        self.0.analyzer()
    }
    fn rules_version(&self) -> &str {
        "queue-controlled-2"
    }
    fn synthesize(&self, input: &SynthesisInput) -> Result<Synthesis> {
        let mut diagnosis = self.0.synthesize(input)?.diagnosis;
        diagnosis.description.rules_version = self.rules_version().into();
        diagnosis.description.analysis_id = diagnosis.description.expected_analysis_id()?;
        Ok(diagnosis.into())
    }
}

#[tokio::test]
async fn failed_original_archival_and_restart_retire_capture_markers_without_erasing_the_failure_watermark() {
    use crate::collector::delivery::recovery::stage_and_commit;
    let temp = tempfile::tempdir().unwrap();
    let (store, owner, contract, mut outbox) = super::super::super::eviction::remote_box(temp.path()).await;
    let root = temp.path().join("outbox");
    let (_, automatic) = failing(CollectionStop::ByteLimit);
    install(&mut outbox, &automatic).await;
    let manifest = complete(&mut outbox).await;
    let original = original(&root, &manifest);
    assert!(matches!(turn(&outbox, &automatic).await, SynthesisTurn::Failed { .. }));
    let recorded = backlog(&outbox).await.failure_watermark;
    let prepared = outbox.delivery().prepare(&manifest.capture.observation_id, contract, vec![]).await.unwrap();
    let committed = stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
    // The newest history stays for captures that name statements without their texts. The next one takes its place.
    assert!(!outbox.delivery().evict(&committed).await.unwrap());
    complete(&mut outbox).await;
    assert!(matches!(turn(&outbox, &automatic).await, SynthesisTurn::Committed { .. }));
    assert!(outbox.delivery().evict(&committed).await.unwrap());
    assert_eq!(counts(&outbox).await, (0, 1, 1, 0), "only the next history is left");
    let state = backlog(&outbox).await;
    assert_eq!((state.pending, state.failed), (0, 0));
    assert_eq!(state.failure_watermark, recorded);
    assert_eq!(state.failure_watermark.latest.as_ref().unwrap().primary, original);
    assert!(matches!(turn(&outbox, &automatic).await, SynthesisTurn::Idle));
    drop(outbox);
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &root).unwrap();
    let changed = AutomaticSynthesis::new(
        Arc::new(NewRules(QueueAnalysis { seen: Arc::new(Mutex::new(vec![])), cancel: None })),
        CompletedCaptureBudget::default(),
    )
    .unwrap();
    install(&mut outbox, &changed).await;
    assert_ne!(changed.registration(), automatic.registration());
    assert_eq!(backlog(&outbox).await.failure_watermark, recorded);
    assert!(store.load(&committed.manifest().range_id).await.is_ok());
}

#[tokio::test]
async fn the_failed_job_pin_marker_and_watermark_commit_atomically_and_malformed_watermarks_refuse_health() {
    let temp = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temp);
    let (analysis, automatic) = failing(CollectionStop::RowLimit);
    install(&mut outbox, &automatic).await;
    complete(&mut outbox).await;
    journal_fault(&outbox,"CREATE TRIGGER fail_watermark BEFORE INSERT ON synthesis_failure_watermark BEGIN SELECT RAISE(ABORT,'controlled'); END").await;
    let owner = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
    assert!(outbox.delivery().synthesize_pending(&automatic, owner.handle(), ()).await.is_err());
    assert_eq!(counts(&outbox).await, (1, 0, 0, 1));
    empty_watermark(&backlog(&outbox).await.failure_watermark);
    journal_fault(&outbox, "DROP TRIGGER fail_watermark").await;
    analysis.first.store(true, Ordering::Release);
    assert!(matches!(turn(&outbox, &automatic).await, SynthesisTurn::Failed { .. }));
    assert_eq!(backlog(&outbox).await.failure_watermark.total, 1);
    journal_fault(&outbox, "UPDATE synthesis_failure_watermark SET latest_json='{}'").await;
    let owner = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
    assert!(outbox.delivery().synthesis_backlog(owner.handle(), ()).await.is_err());
}
