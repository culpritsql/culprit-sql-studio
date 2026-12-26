//! What a signal was made from, and what the incident's history has to say about it.
use super::{DiagnosticEpisode, DiagnosticOriginalCondition, DiagnosticSignal, EngineSignal};
use crate::telemetry::{CounterIncidentInterval, ReplicationPressureTrigger};
use culprit_check_kit::own_signals::OwnSignal;
use culprit_model::i18n::Message;
use culprit_mssql::diagnostic_signal::TaskPoint;
use culprit_protocol::{
    DiagnosticEvidenceRef, NativeRecordIdentity, diagnostic_revision::RevisionEpisode, own_focus::SeenByRead,
};

impl DiagnosticSignal {
    /// What SQL Server's reports still ask about it.
    pub fn task_point(&self) -> Option<TaskPoint<'_>> {
        match self {
            Self::Engine(EngineSignal::Mssql(signal)) => signal.task_point(),
            _ => None,
        }
    }

    /// What it is about, if no poll shows that.
    pub fn seen_by_read(&self) -> Option<SeenByRead<'_>> {
        self.of_its_engine()?.seen_by_read()
    }

    /// Original prerequisites remain immutable revision inputs before any investigation result exists.
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.seen_by_read()
            .into_iter()
            .flat_map(|seen| [seen.request, seen.row])
            .chain(self.counter_interval().into_iter().flat_map(|interval| interval.evidence().prerequisites()))
            .chain(
                self.replication_pressure()
                    .into_iter()
                    .flat_map(|trigger| trigger.points().map(|point| &point.reference)),
            )
    }

    pub fn counter_interval(&self) -> Option<CounterIncidentInterval<'_>> {
        match self {
            Self::OriginalObservation { condition, .. } => condition.counter_interval(),
            _ => None,
        }
    }
    pub fn recorded_details(&self) -> Vec<Message> {
        match self {
            Self::OriginalObservation { condition: DiagnosticOriginalCondition::Provider { incident }, .. } => {
                incident.native().recorded_details()
            }
            Self::OriginalObservation { condition: DiagnosticOriginalCondition::HeavyStatement { opened }, .. } => {
                culprit_checks::work_share::incident::details(opened)
            }
            _ => Vec::new(),
        }
    }

    pub fn replication_pressure(&self) -> Option<&ReplicationPressureTrigger> {
        match self {
            Self::OriginalObservation { condition, .. } => condition.replication_pressure(),
            _ => None,
        }
    }
}

impl DiagnosticEpisode {
    pub(super) fn observations_are_consistent(&self) -> bool {
        let history = self.history();
        let activity = matches!(self.scope.population, super::DiagnosticPopulation::Activity { .. });
        if activity != self.signal.activity_key().is_some() {
            return false;
        }
        // Others can carry the case on, but its signal names the one that opened it.
        let opened_by = match &self.signal {
            DiagnosticSignal::LockWait { key, head: Some(_) } => Some(key),
            signal if signal.is_only_slow() => signal.activity_key(),
            _ => None,
        };
        if opened_by
            .is_some_and(|key| !matches!(&self.first.native_key, NativeRecordIdentity::Activity(first) if first == key))
        {
            return false;
        }
        if let DiagnosticSignal::OriginalObservation { condition, .. } = &self.signal
            && !condition.fits_original_scope(&self.scope)
        {
            return false;
        }
        if self.signal.of_its_engine().is_some_and(|own| !own.fits_scope(&self.scope)) {
            return false;
        }
        let origin = match self.signal.seen_by_read() {
            Some(seen) if !history.is_single_point(seen.row, seen.observed_at) => return false,
            Some(seen) => seen.request,
            None => &self.first,
        };
        history.validates_observations(origin, |reference| self.matches_reference(reference))
    }
}
