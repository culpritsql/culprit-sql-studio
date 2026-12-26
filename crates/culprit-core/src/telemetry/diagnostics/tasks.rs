//! A parallel task address is a point locator, never a generation or a lifecycle/absence proof.
use super::{DiagnosticEpisode, DiagnosticOriginalCondition, DiagnosticSignal, EngineSignal, PageTaskHolderFocus};
use crate::telemetry::{CounterIncidentInterval, ReplicationPressureTrigger};
use culprit_model::i18n::Message;
use culprit_mssql::diagnostic_signal::TaskPoint;
use culprit_protocol::{DiagnosticEvidenceRef, NativeRecordIdentity, diagnostic_revision::RevisionEpisode};

impl DiagnosticSignal {
    /// A parallel task has two independent prerequisites, even before a holder lookup.
    pub fn task_point(&self) -> Option<TaskPoint<'_>> {
        match self {
            Self::Engine(EngineSignal::Mssql(signal)) => signal.task_point(),
            _ => None,
        }
    }

    pub(crate) fn is_task_point(&self) -> bool {
        self.task_point().is_some()
    }

    /// Original prerequisites remain immutable revision inputs before any investigation result exists.
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.task_point()
            .into_iter()
            .flat_map(|point| [point.parent, point.page])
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
        let origin = if let Some(point) = self.signal.task_point() {
            if !point.belongs_to(&self.scope) || !history.is_single_point(point.page, point.observed_at()) {
                return false;
            }
            point.parent
        } else {
            &self.first
        };
        history.validates_observations(origin, |reference| self.matches_reference(reference))
    }

    /// Each reopened prerequisite can independently contradict the saved task,
    /// even if the other original or a subsequent holder report is absent.
    pub(crate) fn matches_task_input(
        &self,
        reference: &DiagnosticEvidenceRef,
        source: &super::CollectionDescription,
        row: &crate::telemetry::TelemetryRecord,
    ) -> Option<bool> {
        let point = self.signal.task_point()?;
        if reference == point.parent {
            return Some(
                row.activity_observation().is_some_and(|request| point.matches_parent(&self.scope, source, request)),
            );
        }
        if reference == point.page {
            return Some(
                row.operational()
                    .and_then(|row| row.body.page_wait())
                    .is_some_and(|page| point.matches_page(&self.scope, source, page)),
            );
        }
        None
    }

    /// The task keeps its own original receipt and resource even if its coordinator waited on something else.
    pub fn matches_page_task_holder_focus(&self, focus: &PageTaskHolderFocus) -> bool {
        self.is_valid()
            && matches!(&self.signal, DiagnosticSignal::Engine(EngineSignal::Mssql(signal))
            if signal.matches_task(&self.scope, focus))
    }
}
