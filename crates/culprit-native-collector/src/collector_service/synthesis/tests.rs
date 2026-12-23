use super::*;
use culprit_model::{
    error_detail::{CollectionStop, DeliveryProblem, OutboxProblem},
    limits::OperationGuard,
};
use std::sync::atomic::{AtomicBool, Ordering};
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
    let error = settle(&cancellation, OperationGuard::new(ANALYSIS_BUDGET.timeout).unwrap(), work).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
    assert!(!polled.load(Ordering::Acquire));
}

#[tokio::test]
async fn cancellation_awaits_owned_local_work_and_preserves_its_known_commit() {
    let cancellation = CancellationToken::new();
    let guard = OperationGuard::new(ANALYSIS_BUDGET.timeout).unwrap();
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
    let guard = OperationGuard::new(ANALYSIS_BUDGET.timeout).unwrap();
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
        Ok(17)
    };
    let analysis = async {
        let guard = OperationGuard::new(ANALYSIS_BUDGET.timeout).unwrap();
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
    for full in [OutboxProblem::CapturesFull, OutboxProblem::BytesFull, OutboxProblem::AnalysisFull] {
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
