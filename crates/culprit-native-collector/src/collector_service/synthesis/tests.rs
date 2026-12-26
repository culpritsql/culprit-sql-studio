use super::*;
use crate::collector::{
    outbox::tests::{box_at, complete},
    synthesis::{Synthesis, SynthesisInput, Synthesizer},
};
use culprit_collector::service::{ServiceReporter, SourceNotice};
use culprit_model::{
    ComponentVersion,
    error_detail::{CollectionStop, DeliveryProblem, OutboxProblem},
    limits::OperationGuard,
};
use culprit_protocol::{DeliveryEntry, FleetCollectionEvent};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::Notify;

#[tokio::test]
async fn cancellation_before_local_admission_never_polls_the_worker() {
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    let polled = AtomicBool::new(false);
    let work = async {
        polled.store(true, Ordering::Release);
        Ok(())
    };
    let error = settle(&cancellation, OperationGuard::until_dropped(), work).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
    assert!(!polled.load(Ordering::Acquire));
}

#[tokio::test]
async fn cancellation_awaits_owned_local_work_and_preserves_its_known_commit() {
    let cancellation = CancellationToken::new();
    let guard = OperationGuard::until_dropped();
    let operation = guard.handle();
    let entered = Notify::new();
    let settled = AtomicBool::new(false);
    let work = async {
        entered.notify_one();
        cancellation.cancelled().await;
        tokio::task::yield_now().await;
        assert!(operation.is_cancelled());
        settled.store(true, Ordering::Release);
        Ok("already committed")
    };
    let stop = async {
        entered.notified().await;
        cancellation.cancel();
    };
    let (result, ()) = tokio::join!(settle(&cancellation, guard, work), stop);
    assert_eq!(result.unwrap(), "already committed");
    assert!(settled.load(Ordering::Acquire));
}

#[tokio::test]
async fn cancelled_reads_finish_retiring_before_the_analysis_lifetime_returns() {
    let cancellation = CancellationToken::new();
    let guard = OperationGuard::until_dropped();
    let operation = guard.handle();
    let entered = Notify::new();
    let retired = AtomicBool::new(false);
    let work = async {
        entered.notify_one();
        cancellation.cancelled().await;
        tokio::task::yield_now().await;
        assert!(operation.is_cancelled());
        retired.store(true, Ordering::Release);
        Err::<(), _>(CollectionStop::Cancelled.error())
    };
    let stop = async {
        entered.notified().await;
        cancellation.cancel();
    };
    let (result, ()) = tokio::join!(settle(&cancellation, guard, work), stop);
    assert!(cancelled(&result.unwrap_err(), &cancellation));
    assert!(retired.load(Ordering::Acquire));
}

#[tokio::test]
async fn bounded_local_failure_defers_analysis_without_cancelling_the_running_service_owner() {
    let cancellation = CancellationToken::new();
    let deferred = Notify::new();
    let source = async {
        deferred.notified().await;
        assert!(!cancellation.is_cancelled());
        cancellation.cancel();
        Ok::<_, Ended>(17)
    };
    let analysis = async {
        let guard = OperationGuard::until_dropped();
        let error =
            settle(&cancellation, guard, async { Err::<(), _>(CollectionStop::ByteLimit.error()) }).await.unwrap_err();
        assert!(matches!(
            deferral(error).unwrap(),
            SynthesisTurn::Deferred { reason: crate::collector::synthesis::SynthesisDeferral::LocalBudget }
        ));
        deferred.notify_one();
        cancellation.cancelled().await;
        Ok(())
    };
    assert_eq!(with_background(&cancellation, source, analysis).await.unwrap(), 17);
}

#[test]
fn local_budget_deferral_does_not_hide_storage_fencing_or_cancellation() {
    for reason in [CollectionStop::TimedOut, CollectionStop::ByteLimit, CollectionStop::RowLimit] {
        assert!(matches!(deferral(reason.error()).unwrap(), SynthesisTurn::Deferred { .. }));
    }
    for full in [OutboxProblem::CapturesFull, OutboxProblem::BytesFull] {
        assert!(matches!(
            deferral(full.error()).unwrap(),
            SynthesisTurn::Deferred { reason: crate::collector::synthesis::SynthesisDeferral::QueueBackpressure }
        ));
    }
    for error in [DeliveryProblem::Fenced.error(), DeliveryProblem::Storage.error(), CollectionStop::Cancelled.error()]
    {
        let retained = deferral(error.clone()).unwrap_err();
        assert_eq!(retained.code, error.code);
        assert_eq!(retained.detail, error.detail);
        assert_eq!(retained.message, error.message);
        assert_eq!(retained.hint, error.hint);
    }
}

struct NoTime;
impl Synthesizer for NoTime {
    fn analyzer(&self) -> ComponentVersion {
        ComponentVersion::package("no-time", "1", None)
    }
    fn rules_version(&self) -> &str {
        "no-time-1"
    }
    fn synthesize(&self, _: &SynthesisInput) -> Result<Synthesis> {
        Err(CollectionStop::TimedOut.error())
    }
}

struct Quiet;
impl ServiceReporter for Quiet {
    fn collection(&self, _: &FleetCollectionEvent) -> Result<()> {
        Ok(())
    }
    fn delivery(&self, _: Option<&DeliveryEntry>, _: Result<DeliveryEntry>) -> Result<()> {
        Ok(())
    }
    fn source_notice(&self, _: &SourceNotice) -> Result<()> {
        Ok(())
    }
}

/// Nobody would know otherwise whether the analyses wait for a better time or whether their worker is gone.
#[tokio::test(start_paused = true)]
async fn while_every_analysis_rests_the_collector_still_says_what_waits() {
    let temp = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temp);
    let cancellation = CancellationToken::new();
    let automatic = AutomaticSynthesis::new(Arc::new(NoTime), ANALYSIS_BUDGET).unwrap();
    install(&mut outbox, &automatic, &cancellation).await.unwrap();
    for _ in 0..3 {
        complete(&mut outbox).await;
    }
    let health = CollectorHealth::for_assignments(&super::super::startup_tests::inventory(), "alpha").unwrap();
    health.synthesis_registered().unwrap();
    let records = outbox.records().clone();
    let look = async {
        for _ in 0..180 {
            tokio::time::sleep(Duration::from_secs(10)).await;
            let (_, reasons) = health.readiness().unwrap();
            assert!(!reasons.iter().any(|reason| reason.starts_with("analysis-silent")), "{reasons:?}");
        }
        let now = culprit_collector::clock::now().timestamp_millis();
        let broken = records.failing().broken(Stage::Synthesis, now).map(str::to_owned);
        cancellation.cancel();
        broken
    };
    let (ended, broken) = tokio::join!(run(outbox.delivery(), &automatic, &cancellation, &health, &Quiet), look);
    ended.unwrap();
    assert!(broken.is_some(), "no analysis had time");
    let guard = OperationGuard::until_dropped();
    let backlog = outbox.delivery().synthesis_backlog(guard.handle(), ()).await.unwrap();
    assert_eq!((backlog.pending, backlog.failure_watermark.total), (3, 0), "none is given up");
}
