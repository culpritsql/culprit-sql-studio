//! Reporting durable and live collection outcomes without opening a native source.
use crate::delivery::{journal::DeliveryJournal, worker::DeliveryWorker};
use culprit_model::error_detail::{CollectionStop, OutboxProblem};
use culprit_model::{Error, Result};
use culprit_protocol::{
    DeliveryBacklog, DeliveryEntry, DiscardedQuarantine, FleetCollectionEvent, FleetScheduleRetry, HeldCaptures,
    MonitoringEnrollmentSummary, QuarantineCounts, RangeDomain, RecoveredQuarantine,
};
use std::future::Future;
use tokio_util::sync::CancellationToken;

/// The two independent delivery journals whose quarantines remain visible at startup.
#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryJournalRole {
    Archive,
    Delivery,
}

pub trait ServiceReporter: Sync {
    /// A persisted retry can postpone the first attempt after restart.
    fn restored_retry(&self, _retry: FleetScheduleRetry<'_>) -> Result<()> {
        Ok(())
    }
    /// Source-free startup enrollment. Unsupported/withheld work is separate from failed capture attempts.
    fn enrollment(&self, _summary: &MonitoringEnrollmentSummary) -> Result<()> {
        Ok(())
    }
    /// Retained-evidence analysis has its own outcome; successful capture or delivery does not imply a diagnosis.
    fn synthesis(&self, _turn: &crate::synthesis_health::SynthesisTurn) -> Result<()> {
        Ok(())
    }
    /// New work waits until delivery frees room. The error names the limit that was reached. The `_held` captures
    /// don't leave with it.
    fn outbox_full(&self, _error: &Error, _held: HeldCaptures) -> Result<()> {
        Ok(())
    }
    /// So many captures stay until an operator confirms that their database work has stopped.
    fn outbox_unconfirmed(&self, _captures: u32) -> Result<()> {
        Ok(())
    }
    /// An operator gave these up while no collector was running. Each is reported once.
    fn discarded_quarantines(&self, _discarded: &[DiscardedQuarantine]) -> Result<()> {
        Ok(())
    }
    fn saved_outbox_quarantines(
        &self,
        _entries: &[RecoveredQuarantine],
        _rules: &QuarantineCounts,
        _omitted: u32,
    ) -> Result<()> {
        Ok(())
    }
    fn saved_quarantines(
        &self,
        _role: DeliveryJournalRole,
        _entries: &[DeliveryEntry],
        _backlog: &DeliveryBacklog,
    ) -> Result<()> {
        Ok(())
    }
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()>;
    fn delivery(&self, previous: Option<&DeliveryEntry>, result: Result<DeliveryEntry>) -> Result<()>;
    fn source_paused(&self, error: &culprit_model::Error) -> Result<()>;
}

/// Report durable state without calling the reporter that counts live operations.
pub async fn report_saved_quarantines(
    journal: &DeliveryJournal,
    role: DeliveryJournalRole,
    reporter: &dyn ServiceReporter,
) -> Result<()> {
    let backlog = journal.health_reader().backlog().await?;
    if backlog.quarantined == 0 {
        return Ok(());
    }
    let mut entries = Vec::new();
    let mut after = 0;
    while entries.len() < crate::quarantine::MAX_REPORTED_ENTRIES {
        let page = journal.quarantine_page(after).await?;
        if page.is_empty() {
            break;
        }
        for (ordinal, entry) in page.into_iter().take(crate::quarantine::MAX_REPORTED_ENTRIES - entries.len()) {
            entries.push(entry);
            after = ordinal;
        }
    }
    reporter.saved_quarantines(role, &entries, &backlog)
}

pub async fn run_delivery<D: RangeDomain + PartialEq>(
    worker: &mut DeliveryWorker<'_, D>,
    cancellation: &CancellationToken,
    reporter: &dyn ServiceReporter,
) -> Result<()> {
    worker.run(cancellation, &|id, result| reporter.delivery(id, result)).await
}

pub async fn source_lifetime<T>(
    cancellation: &CancellationToken,
    reporter: &dyn ServiceReporter,
    work_limit: Option<u32>,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    let result = work.await.map_err(Error::without_native_detail);
    if let Err(error) = &result
        && matches!(
            error.detail,
            Some(
                culprit_model::ErrorDetail::CollectionStopped(CollectionStop::CancellationUnconfirmed)
                    | culprit_model::ErrorDetail::Outbox(OutboxProblem::SourceUnconfirmed)
            )
        )
    {
        // Source ownership is fenced permanently for this process. Keep archive delivery and probes alive;
        // acknowledging native quiescence requires an operator and a new source owner, never an automatic retry.
        reporter.source_paused(error).map_err(Error::without_native_detail)?;
        if work_limit.is_none() {
            cancellation.cancelled().await;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::{ServiceReporter, source_lifetime};
    use crate::lifecycle::with_background;
    use culprit_model::Result;
    use culprit_model::error_detail::{CollectionStop, DeliveryProblem};
    use culprit_protocol::{DeliveryEntry, FleetCollectionEvent};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio_util::sync::CancellationToken;

    struct Paused(tokio::sync::Notify);
    impl ServiceReporter for Paused {
        fn collection(&self, _: &FleetCollectionEvent) -> Result<()> {
            unreachable!()
        }
        fn delivery(&self, _: Option<&DeliveryEntry>, _: Result<DeliveryEntry>) -> Result<()> {
            unreachable!()
        }
        fn source_paused(&self, _: &culprit_model::Error) -> Result<()> {
            self.0.notify_one();
            Ok(())
        }
    }
    #[tokio::test]
    async fn a_fenced_source_stops_native_admission_but_does_not_stop_existing_delivery_or_lose_its_error_on_shutdown()
    {
        let cancellation = CancellationToken::new();
        let paused = Paused(tokio::sync::Notify::new());
        let delivered = AtomicBool::new(false);
        let source = source_lifetime(&cancellation, &paused, None, async {
            Err::<(), _>(CollectionStop::CancellationUnconfirmed.error())
        });
        let delivery = async {
            paused.0.notified().await;
            assert!(!cancellation.is_cancelled());
            delivered.store(true, Ordering::Release);
            cancellation.cancel();
            Ok(())
        };
        let result = with_background(&cancellation, source, delivery).await;
        assert!(delivered.load(Ordering::Acquire));
        assert_eq!(
            result.unwrap_err().detail,
            Some(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::CancellationUnconfirmed))
        );
        let result = source_lifetime(&CancellationToken::new(), &paused, Some(1), async {
            Err::<(), _>(CollectionStop::CancellationUnconfirmed.error())
        })
        .await;
        assert!(result.is_err(), "explicit finite work must return its fence rather than becoming a daemon");
    }

    #[tokio::test]
    async fn fatal_delivery_waits_for_native_shutdown_and_preserves_unconfirmed_source_ownership() {
        let cancellation = CancellationToken::new();
        let stopped = AtomicBool::new(false);
        let source = async {
            cancellation.cancelled().await;
            tokio::task::yield_now().await;
            stopped.store(true, Ordering::Release);
            Err::<(), _>(CollectionStop::CancellationUnconfirmed.error())
        };
        let result = with_background(&cancellation, source, async { Err(DeliveryProblem::Fenced.error()) }).await;
        assert!(stopped.load(Ordering::Acquire));
        assert_eq!(
            result.unwrap_err().detail,
            Some(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::CancellationUnconfirmed))
        );
    }

    #[tokio::test]
    async fn completed_source_work_awaits_the_admitted_delivery_transition() {
        let cancellation = CancellationToken::new();
        let saved = AtomicBool::new(false);
        let delivery = async {
            cancellation.cancelled().await;
            tokio::task::yield_now().await;
            saved.store(true, Ordering::Release);
            Ok(())
        };
        assert_eq!(with_background(&cancellation, async { Ok(7) }, delivery).await.unwrap(), 7);
        assert!(saved.load(Ordering::Acquire));
    }
}
