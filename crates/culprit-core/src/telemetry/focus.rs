//! A focused native lookup names one authenticated original participant, never a new broad population.

use super::{ActivityObservation, CollectionDescription, Deserialize, PageWaitObservation, Result, Serialize, TS};
use culprit_model::{ActivityScopeBasis, NativeIdentity, ObservationBounds, error_detail::CollectionStop};
use culprit_mssql::request_work::page_waits::RequestPageEvidence;
use culprit_mssql::request_work::page_waits::{PageWaitRelation, PageWaitRequestState};
use culprit_protocol::activity::{ActivityFocusSource, OriginalActivity};
use culprit_protocol::{CollectionTarget, DiagnosticEvidenceRef, SourcePartition, TelemetryStream};

mod blocking;
mod current_request_work;
mod mssql;
mod plan;
mod policy;
pub use policy::RequestFocusPolicy;
mod recorded;
pub use recorded::{RecordedExecutionFocus, RecordedExecutionLookup};
mod question;
mod request_memory;
pub use mssql::{ActivityCompilationAdmissionFocusResult, CompilationAdmissionMembership, MssqlDiagnosticFocus};
pub use plan::{
    DiagnosticFocusPlan, PageWaitFocusPlan, plan_page_task_holder_focus, plan_page_wait_writer_focus,
    supports_page_wait_writers,
};
pub use question::DiagnosticFocus;
pub use request_memory::{ActivityRequestMemoryFocusResult, RequestMemoryMembership};

pub type ActivityRequestFocus = culprit_protocol::activity::ActivityRequestFocus<ActivityObservation>;
pub type ActivityWaitFocus = culprit_protocol::activity::ActivityWaitFocus<ActivityObservation>;

impl ActivityFocusSource for CollectionDescription {
    fn target_partition(&self) -> (&CollectionTarget, &SourcePartition) {
        (&self.target, &self.partition)
    }

    fn partition_is_consistent(&self) -> bool {
        self.partition_is_consistent()
    }

    fn original_activity(&self) -> Option<OriginalActivity<'_>> {
        Some(OriginalActivity {
            source: &self.source,
            snapshot: self.observation.activity()?,
            scope_id: self.captured_range().ok()?.scope_id,
        })
    }
}

#[cfg(test)]
mod tests;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum FocusSourceState {
    Matched,
    Changed,
    Unverified,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct ActivityWaitFocusResult {
    pub focus: ActivityWaitFocus,
    pub observed_from: String,
    pub observed_until: String,
    pub source: FocusSourceState,
    pub request: PageWaitRequestState,
    pub wait: PageWaitRelation,
}

impl ActivityWaitFocusResult {
    pub(super) fn confirms_disappearance(&self, parent: &DiagnosticEvidenceRef, last_positive_at: &str) -> bool {
        &self.focus.participant().parent == parent
            && self.request.confirms_disappearance(
                self.wait,
                last_positive_at,
                (self.source == FocusSourceState::Matched).then_some(self.observed_until.as_str()),
            )
    }

    /// A later frame keeps its own counters and SQL availability. Only exact native binding links it to the parent.
    pub fn accepts_observation(&self, page: &PageWaitObservation) -> bool {
        let Some(bounds) = ObservationBounds::new(&self.observed_from, &self.observed_until) else {
            return false;
        };
        self.is_valid()
            && page.is_valid()
            // This focus names an original coordinator observation, not any parallel task sharing its request.
            && page.task_wait.is_none()
            && self.source == FocusSourceState::Matched
            && bounds.contains(&page.observed_from)
            && bounds.contains(&page.observed_until)
            && page.request.key == self.focus.participant().original.key
            && page.request.statement_identity.as_ref() == Some(&self.focus.participant().statement_identity)
            && page.request.wait.as_ref().and_then(|wait| wait.native_type.as_ref())
                == self.focus.participant().original.wait.as_ref().and_then(|wait| wait.native_type.as_ref())
            && page.resource == self.focus.resource
    }

    pub fn is_valid(&self) -> bool {
        self.focus.is_valid()
            && ObservationBounds::new(&self.observed_from, &self.observed_until).is_some()
            && (self.source != FocusSourceState::Matched
                || ObservationBounds::new(&self.focus.participant().original_observed_at, &self.observed_from)
                    .is_some())
            && (self.source == FocusSourceState::Matched
                || self.request == PageWaitRequestState::Unverified && self.wait == PageWaitRelation::Unqualified)
            && self.request.admits_wait_relation(self.wait)
    }

    /// Eligibility for bounded header work at this observation, not proof of continuous waiting or a latch owner.
    pub fn permits_page_lookup(&self) -> bool {
        self.is_valid() && self.source == FocusSourceState::Matched && self.request.permits_page_lookup(self.wait)
    }
}
