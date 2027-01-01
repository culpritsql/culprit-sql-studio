//! Nothing else shows a test that an analysis failed: its sample is archived, and only its findings and incidents are
//! missing.

use super::{CancellationToken, CollectionStop, shard::Accepted};
use culprit_collector::{
    service::{ArchiveOutage, DeliveryJournalRole, FailedWork, ServiceReporter, SourceNotice, UnusableEvidence},
    synthesis_health::SynthesisTurn,
};
use culprit_model::{Error, Result};
use culprit_protocol::{
    CollectionStatus, DeliveryBacklog, DeliveryEntry, DiagnosisRefusal, DiscardedQuarantine, FleetCollectionEvent,
    FleetScheduleRetry, HeldCaptures, MonitoringEnrollmentSummary, MonitoringGap, QuarantineCounts, QuarantinedCapture,
};
use std::{collections::BTreeMap, sync::Mutex, time::Duration};

/// Checks the analyses during one run. Only the script can request shutdown.
pub(super) struct EveryAnalysis<'a> {
    pub(super) log: &'a dyn ServiceReporter,
    pub(super) shutdown: &'a CancellationToken,
}

/// A script may end in the middle of a poll. A cancellation while the script
/// is running and every other unfinished read still reach the test.
fn interrupted_by_shutdown(shutdown: &CancellationToken, status: &CollectionStatus) -> bool {
    shutdown.is_cancelled() && *status == CollectionStatus::Incomplete(CollectionStop::Cancelled)
}

#[test]
fn only_the_poll_cancelled_by_stopping_the_run_is_outside_the_sample() {
    let shutdown = CancellationToken::new();
    let cancelled = CollectionStatus::Incomplete(CollectionStop::Cancelled);
    assert!(!interrupted_by_shutdown(&shutdown, &cancelled));
    shutdown.cancel();
    assert!(interrupted_by_shutdown(&shutdown, &cancelled));
    assert!(!interrupted_by_shutdown(&shutdown, &CollectionStatus::Complete));
    assert!(!interrupted_by_shutdown(&shutdown, &CollectionStatus::Incomplete(CollectionStop::TimedOut)));
}

/// Passes everything on as well, and writes it down with all that the service's log could say of it.
pub(super) struct WrittenDown<'a, Log> {
    pub(super) log: &'a Log,
    pub(super) text: &'a Mutex<String>,
}

impl<Log> WrittenDown<'_, Log> {
    fn add(&self, event: String) {
        self.text.lock().unwrap().extend([event.as_str(), "\n"]);
    }
}

impl<Log: Accepted> Accepted for WrittenDown<'_, Log> {
    fn accepted(&self, database: &str) -> usize {
        self.log.accepted(database)
    }
    fn incomplete(&self) -> Vec<String> {
        self.log.incomplete()
    }
}

/// Every event but the analysis of a sample, a read and a delivery.
macro_rules! other_events {
    ($do:ident) => {
        $do! {
            work_failed(work: &FailedWork);
            restored_retry(retry: FleetScheduleRetry<'_>);
            resting(rest: Duration);
            enrollment(summary: &MonitoringEnrollmentSummary);
            monitoring_gap(gap: &MonitoringGap);
            outbox_full(error: &Error, held: HeldCaptures);
            diagnosis_refused(connection: &str, refusal: &DiagnosisRefusal, samples: u64);
            evidence_unusable(evidence: &UnusableEvidence);
            capture_quarantined(capture: &QuarantinedCapture);
            archive(outage: Option<ArchiveOutage>);
            outbox_unconfirmed(captures: u32);
            captures_held(connection: &str, held: HeldCaptures);
            outbox_context_dropped(kinds: &BTreeMap<String, u32>);
            discarded_quarantines(discarded: &[DiscardedQuarantine]);
            saved_outbox_quarantines(entries: &[QuarantinedCapture], rules: &QuarantineCounts, omitted: u32);
            saved_quarantines(role: DeliveryJournalRole, entries: &[DeliveryEntry], backlog: &DeliveryBacklog);
            source_notice(notice: &SourceNotice);
        }
    };
}
macro_rules! passed_on {
    ($($name:ident($($given:ident: $kind:ty),+);)+) => {
        $(fn $name(&self, $($given: $kind),+) -> Result<()> {
            self.log.$name($($given),+)
        })+
    };
}
macro_rules! written_down {
    ($($name:ident($($given:ident: $kind:ty),+);)+) => {
        $(fn $name(&self, $($given: $kind),+) -> Result<()> {
            self.add(format!("{:?}", (stringify!($name), $(&$given),+)));
            self.log.$name($($given),+)
        })+
    };
}

impl ServiceReporter for EveryAnalysis<'_> {
    fn synthesis(&self, turn: &SynthesisTurn) -> Result<()> {
        match turn {
            SynthesisTurn::Failed { rule, code, .. } => panic!("the analysis of a sample failed at {rule}: {code:?}"),
            SynthesisTurn::Committed { refused, refused_captures, .. } => {
                assert!(refused.is_empty(), "incidents go without their evidence: {refused:?}");
                assert!(refused_captures.is_empty(), "captures can't be used: {refused_captures:?}");
            }
            SynthesisTurn::NothingNew { .. } | SynthesisTurn::Deferred { .. } | SynthesisTurn::Idle => {}
        }
        self.log.synthesis(turn)
    }

    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        if interrupted_by_shutdown(self.shutdown, &event.status) {
            return Ok(());
        }
        self.log.collection(event)
    }

    other_events!(passed_on);
    passed_on! {
        delivery(previous: Option<&DeliveryEntry>, result: Result<DeliveryEntry>);
    }
}

impl<Log: Accepted> ServiceReporter for WrittenDown<'_, Log> {
    fn synthesis(&self, turn: &SynthesisTurn) -> Result<()> {
        self.add(format!("{turn:?}"));
        self.log.synthesis(turn)
    }
    // The log has these two whole, as JSON, also what a type leaves out of its `Debug`.
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        self.add(serde_json::to_string(event).unwrap());
        self.log.collection(event)
    }
    fn delivery(&self, previous: Option<&DeliveryEntry>, result: Result<DeliveryEntry>) -> Result<()> {
        self.add(serde_json::to_string(&(previous, &result)).unwrap());
        self.log.delivery(previous, result)
    }

    other_events!(written_down);
}
