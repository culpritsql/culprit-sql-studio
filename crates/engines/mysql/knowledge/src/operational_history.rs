//! Operational changes are derived from the same status and InnoDB originals on write and replay.
use crate::{
    admission_history::{AdmissionSamples, MysqlAdmissionFrame, MysqlConnectionRefusalInterval},
    connection_clients,
    diagnostic_incident::MysqlDiagnosticIncident,
    innodb_history::InnodbHistory,
    innodb_purge::InnodbPurgeBacklog,
    innodb_transactions::read_views,
    innodb_waits::InnodbWaitInterval,
    operations::{GLOBAL_STATUS, INNODB_METRICS, complete_counter_source},
};
use culprit_model::{Result, native_counters::NativeCounterSet};
use culprit_protocol::{
    DiagnosticEvidenceRef, StateSnapshotDescription, counter_history::CounterEvidence, diagnostic_revision::Moment,
    own_histories::FollowUp,
};

/// Only changes obtained from the operational snapshot can be replayed against it.
#[derive(Clone, Copy)]
pub enum OperationalChange<'a> {
    Wait(&'a InnodbWaitInterval),
    PurgeBacklog(&'a InnodbPurgeBacklog),
    ConnectionRefusals(&'a MysqlConnectionRefusalInterval),
}

impl MysqlDiagnosticIncident {
    pub fn operational_change(&self) -> Option<OperationalChange<'_>> {
        match self {
            Self::InnodbWaits { interval } => Some(OperationalChange::Wait(interval)),
            Self::InnodbPurgeBacklog { crossing } => Some(OperationalChange::PurgeBacklog(crossing)),
            Self::ConnectionRefusals { interval } => Some(OperationalChange::ConnectionRefusals(interval)),
            _ => None,
        }
    }
}

impl<'a> OperationalChange<'a> {
    pub fn evidence(self) -> CounterEvidence<'a> {
        match self {
            Self::Wait(wait) => CounterEvidence::pair(&wait.before.reference, &wait.after.reference),
            Self::PurgeBacklog(change) => CounterEvidence::pair(&change.before.reference, &change.after.reference),
            Self::ConnectionRefusals(change) => CounterEvidence::with_reset_clock(
                &change.before.reference,
                &change.after.reference,
                &change.seconds_since_flush.reference,
            ),
        }
    }

    /// `None` for what lasts.
    pub fn happened(self) -> Result<Option<Moment>> {
        match self {
            Self::Wait(wait) => Moment::between(&wait.before.observed_at, &wait.after.observed_at).map(Some),
            Self::ConnectionRefusals(change) => {
                Moment::between(&change.observed_from, &change.observed_until).map(Some)
            }
            Self::PurgeBacklog(_) => Ok(None),
        }
    }

    pub fn confirms_after<D>(self, header: &StateSnapshotDescription<D>, source: &str, set: &NativeCounterSet) -> bool {
        match self {
            Self::Wait(wait) => source == INNODB_METRICS && wait.confirms_after(header, set),
            Self::PurgeBacklog(change) => source == INNODB_METRICS && change.confirms_after(header, set),
            Self::ConnectionRefusals(change) => source == GLOBAL_STATUS && change.confirms_after(header, set),
        }
    }
}

/// A missing or incomplete status read must not discard an independently qualified InnoDB metric.
#[derive(Clone, Debug)]
pub struct OperationalReadings {
    innodb: InnodbHistory,
    admission: Option<Box<MysqlAdmissionFrame>>,
}

impl OperationalReadings {
    pub const HISTORY_NAMESPACE: &'static str = "native-counter-history-v1";
    /// An operational change compares the latest reading to its immediate predecessor.
    pub const HISTORY_DEPTH: u32 = 1;

    pub fn from_capture<'a, D>(
        snapshot: &StateSnapshotDescription<D>,
        rows: impl IntoIterator<Item = (&'a str, &'a NativeCounterSet, &'a DiagnosticEvidenceRef)>,
    ) -> Result<Self> {
        let mut innodb = InnodbHistory::of(snapshot);
        let mut status = AdmissionSamples::default();
        let status_complete = complete_counter_source(&snapshot.sources, GLOBAL_STATUS);
        for (source, set, reference) in rows {
            match source {
                INNODB_METRICS => innodb.record(snapshot, set, reference)?,
                GLOBAL_STATUS if status_complete => status.record(set, reference)?,
                connection_clients::SOURCE => status.record_client(&snapshot.observed_until, set, reference)?,
                read_views::SOURCE => innodb.record_view(&snapshot.observed_until, set)?,
                _ => (),
            }
        }
        Ok(Self { innodb, admission: status.finish(snapshot).map(Box::new) })
    }

    fn refusal_change(&self, before: &Self) -> Option<MysqlConnectionRefusalInterval> {
        self.admission.as_ref()?.change(before.admission.as_ref()?)
    }

    pub fn changes_since(&self, before: &Self) -> Vec<MysqlDiagnosticIncident> {
        let mut incidents: Vec<_> = self
            .innodb
            .waits()
            .changes_since(before.innodb.waits())
            .into_iter()
            .map(|interval| MysqlDiagnosticIncident::InnodbWaits { interval: Box::new(interval) })
            .collect();
        if let Some(interval) = self.refusal_change(before) {
            incidents.push(MysqlDiagnosticIncident::ConnectionRefusals { interval: Box::new(interval) });
        }
        if let Some(crossing) = self.innodb.purge_change(&before.innodb) {
            incidents.push(MysqlDiagnosticIncident::InnodbPurgeBacklog { crossing: Box::new(crossing) });
        }
        incidents
    }

    pub fn matches_endpoints(&self, before: &Self, change: OperationalChange<'_>) -> bool {
        match change {
            OperationalChange::Wait(wait) => self.innodb.waits().authenticates(before.innodb.waits(), wait),
            OperationalChange::PurgeBacklog(crossing) => {
                self.innodb.purge_change(&before.innodb).as_ref() == Some(crossing)
            }
            OperationalChange::ConnectionRefusals(interval) => self.refusal_change(before).as_ref() == Some(interval),
        }
    }

    /// What this read and the one before it say about something that lasts.
    pub fn follow_up<'a>(&'a self, before: &'a Self, change: OperationalChange<'_>) -> Option<FollowUp<'a>> {
        let OperationalChange::PurgeBacklog(crossing) = change else { return None };
        let (before, now) = (before.innodb.purge()?, self.innodb.purge()?);
        let is_over = crossing.is_over(before, now)?;
        Some(FollowUp { evidence: CounterEvidence::pair(&before.reference, &now.reference), is_over })
    }

    pub fn contains_after(&self, change: OperationalChange<'_>) -> bool {
        match change {
            OperationalChange::Wait(wait) => self.innodb.waits().contains_after(wait),
            OperationalChange::PurgeBacklog(crossing) => self.innodb.contains_purge(crossing),
            OperationalChange::ConnectionRefusals(interval) => {
                self.admission.as_ref().is_some_and(|frame| frame.contains_after(interval))
            }
        }
    }
}
