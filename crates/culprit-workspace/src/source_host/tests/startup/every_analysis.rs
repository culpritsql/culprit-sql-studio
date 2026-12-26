//! Nothing else shows a test that an analysis failed: its sample is archived, and only its findings and incidents are
//! missing.

use culprit_collector::{
    service::{ArchiveOutage, DeliveryJournalRole, FailedWork, ServiceReporter, SourceNotice, UnusableEvidence},
    synthesis_health::SynthesisTurn,
};
use culprit_model::{Error, Result, error::NamedRule};
use culprit_protocol::{
    DeliveryBacklog, DeliveryEntry, DiagnosisRefusal, DiscardedQuarantine, FleetCollectionEvent, FleetScheduleRetry,
    HeldCaptures, MonitoringEnrollmentSummary, MonitoringGap, QuarantineCounts, RecoveredQuarantine,
};
use std::{collections::BTreeMap, time::Duration};

/// Passes everything on to what the test listens to, and ends the test if an analysis failed or if an incident had to go
/// without its evidence.
pub(super) struct EveryAnalysis<'a>(pub(super) &'a dyn ServiceReporter);

macro_rules! passed_on {
    ($($name:ident($($given:ident: $kind:ty),+);)+) => {
        $(fn $name(&self, $($given: $kind),+) -> Result<()> {
            self.0.$name($($given),+)
        })+
    };
}

impl ServiceReporter for EveryAnalysis<'_> {
    fn synthesis(&self, turn: &SynthesisTurn) -> Result<()> {
        match turn {
            SynthesisTurn::Failed { rule, .. } => panic!("the analysis of a sample failed at {rule}"),
            SynthesisTurn::Committed { refused, .. } => {
                assert!(refused.is_empty(), "incidents go without their evidence: {refused:?}");
            }
            SynthesisTurn::Deferred { .. } | SynthesisTurn::Idle => {}
        }
        self.0.synthesis(turn)
    }

    passed_on! {
        work_failed(work: &FailedWork);
        restored_retry(retry: FleetScheduleRetry<'_>);
        resting(rest: Duration);
        enrollment(summary: &MonitoringEnrollmentSummary);
        monitoring_gap(gap: &MonitoringGap);
        outbox_full(error: &Error, held: HeldCaptures);
        diagnosis_refused(connection: &str, refusal: &DiagnosisRefusal, samples: u64);
        evidence_unusable(evidence: &UnusableEvidence);
        capture_quarantined(observation: &str, rule: Option<&NamedRule>);
        archive(outage: Option<ArchiveOutage>);
        outbox_unconfirmed(captures: u32);
        captures_held(connection: &str, held: HeldCaptures);
        outbox_context_dropped(kinds: &BTreeMap<String, u32>);
        discarded_quarantines(discarded: &[DiscardedQuarantine]);
        saved_outbox_quarantines(entries: &[RecoveredQuarantine], rules: &QuarantineCounts, omitted: u32);
        saved_quarantines(role: DeliveryJournalRole, entries: &[DeliveryEntry], backlog: &DeliveryBacklog);
        collection(event: &FleetCollectionEvent);
        delivery(previous: Option<&DeliveryEntry>, result: Result<DeliveryEntry>);
        source_notice(notice: &SourceNotice);
    }
}
