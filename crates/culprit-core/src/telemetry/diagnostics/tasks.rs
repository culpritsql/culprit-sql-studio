//! A parallel task address is a point locator, never a generation or a lifecycle/absence proof.
use super::{
    DiagnosticEpisode, DiagnosticOriginalCondition, DiagnosticSignal, NativeRecordIdentity, PageTaskHolderFocus,
    TelemetryStream,
};
use crate::telemetry::{CounterIncidentInterval, ReplicationPressureTrigger};
use culprit_model::i18n::Message;
use culprit_protocol::{DiagnosticEvidenceRef, DiagnosticLifecycle};

impl DiagnosticSignal {
    pub(crate) fn is_task_point(&self) -> bool {
        matches!(self, Self::PageTaskWait { .. })
    }

    pub(super) fn is_valid_task_wait(&self) -> bool {
        let Self::PageTaskWait { key, statement_identity, parent, page, task, .. } = self else { return false };
        key.request.is_some()
            && statement_identity.is_valid()
            && parent.is_valid()
            && page.is_valid()
            && matches!(&parent.native_key, NativeRecordIdentity::Activity(original) if original == key)
            && page.stream == TelemetryStream::OperationalSamples
            && matches!(&page.native_key, NativeRecordIdentity::Operational { .. })
            && task.is_valid()
            && task.resource.kind == culprit_model::wait_resources::WaitResourceKind::MemoryPage
            && task.matches_activity_key(key)
    }

    /// Original prerequisites remain immutable revision inputs before any investigation result exists.
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        let (parent, page) = match self {
            Self::PageTaskWait { parent, page, .. } => (Some(parent.as_ref()), Some(page.as_ref())),
            _ => (None, None),
        };
        parent
            .into_iter()
            .chain(page)
            .chain(self.counter_interval().into_iter().flat_map(|interval| interval.prerequisite_evidence()))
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
                incident.recorded_details()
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
    pub(super) fn task_point_is_consistent(&self) -> bool {
        let DiagnosticSignal::PageTaskWait { page, task, .. } = &self.signal else { return true };
        self.scope.native_epoch.is_some()
            && self.scope.source == crate::source_id::SESSIONS
            && culprit_mssql::page_wait_blocking::owns_task_population(
                &self.scope.target,
                &self.scope.partition,
                self.scope.measurement_scope,
            )
            && self.first == **page
            && self.latest == **page
            && self.peak.is_none()
            && self.first_seen_at == task.observed_at
            && self.last_seen_at == task.observed_at
            && self.lifecycle == DiagnosticLifecycle::Uncertain
            && self.recovery.is_none()
    }

    /// The task keeps its own original receipt and resource even if its coordinator waited on something else.
    pub fn matches_page_task_holder_focus(&self, focus: &PageTaskHolderFocus) -> bool {
        let DiagnosticSignal::PageTaskWait { key, statement_identity, parent, page, task, database_writable } =
            &self.signal
        else {
            return false;
        };
        let original = &focus.participant;
        self.is_valid()
            && focus.is_valid()
            && key == &original.original.key
            && statement_identity == &original.statement_identity
            && parent.as_ref() == &original.parent
            && page.as_ref() == &focus.page
            && task.as_ref() == &focus.task
            && Some(*database_writable) == original.database_writable
            && self.scope.source == original.source
            && self.scope.native_epoch.as_deref() == Some(original.epoch.as_str())
            && self.scope.partition == original.partition
            && self.scope.target == original.target
    }
}
