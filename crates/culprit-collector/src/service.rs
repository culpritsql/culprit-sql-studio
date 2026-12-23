//! Reporting durable and live collection outcomes without opening a native source.
use crate::delivery::{journal::DeliveryJournal, worker::DeliveryWorker};
use culprit_model::t;
use culprit_model::{Error, Result};
use culprit_protocol::lost_read::{EndUnknown, ReadEnd};
use culprit_protocol::{
    DeliveryBacklog, DeliveryEntry, DiscardedQuarantine, FleetCollectionEvent, FleetScheduleRetry, HeldCaptures,
    MonitoringEnrollmentSummary, QuarantineCounts, RangeDomain, RecoveredQuarantine,
};
use std::{path::PathBuf, time::Duration};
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
    /// So many captures stay until it is confirmed that their database work has stopped.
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
    fn source_notice(&self, notice: &SourceNotice) -> Result<()>;
}

/// Why something isn't read, for somebody who can change it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceNotice {
    Hold(SourceHold),
    Unreadable(UnreadableRecord),
}

/// The workspace's record of a connection can't be read, so only this connection is refused. Nothing says that a read
/// was lost, and the other databases of its group go on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnreadableRecord {
    /// Unknown if no saved connection belongs to the file.
    pub connection: Option<String>,
    pub file: PathBuf,
}

/// An earlier read of `connection` may still run, so no database of its group starts another one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceHold {
    /// The admission group of the fleet's configuration: one server or one pool.
    pub group: String,
    pub connection: String,
    pub observation_id: String,
    pub held_for: Duration,
    pub state: HoldState,
    /// The record of this read can't be read or written. No command ends the hold before somebody deletes this file.
    pub unreadable: Option<PathBuf>,
}
impl SourceHold {
    /// The label under which health shows this group. Health is open to the network, so it shows no names.
    pub fn group_id(&self) -> String {
        culprit_model::plan::digest(self.group.as_bytes())
    }

    /// Why the group waits. It names no login, host or session.
    pub fn reason(&self) -> String {
        let HoldState::Held { answer, .. } = self.state else { return t!("collector.source.reason.ended") };
        match answer {
            None => t!("collector.source.reason.waiting"),
            Some(ReadEnd::Ended) => t!("collector.source.reason.ended"),
            Some(ReadEnd::Running) => t!("collector.source.reason.running"),
            Some(ReadEnd::Unknown(EndUnknown::Unsupported)) => t!("collector.source.reason.unsupported"),
            Some(ReadEnd::Unknown(EndUnknown::Unnamed)) => t!("collector.source.reason.unnamed"),
            Some(ReadEnd::Unknown(EndUnknown::Hidden)) => t!("collector.source.reason.hidden"),
            Some(ReadEnd::Unknown(EndUnknown::OtherProcess)) => t!("collector.source.reason.other_process"),
            Some(ReadEnd::Unknown(EndUnknown::NoAnswer)) => t!("collector.source.reason.no_answer"),
            Some(ReadEnd::Unknown(EndUnknown::Unrecorded)) => t!("collector.source.reason.unrecorded"),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HoldState {
    /// `answer` is what the server said about the read, once somebody asked.
    Held {
        next_check: Duration,
        answer: Option<ReadEnd>,
    },
    Released,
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

#[cfg(test)]
mod tests {
    use crate::lifecycle::with_background;
    use culprit_model::error_detail::{CollectionStop, DeliveryProblem};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio_util::sync::CancellationToken;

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
