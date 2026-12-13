//! A focused native lookup names one authenticated original participant, never a new broad population.

use super::{ActivityObservation, CollectionDescription, Deserialize, PageWaitObservation, Result, Serialize, TS};
use crate::telemetry::CapturedActivity;
use crate::telemetry::valid_key;
use culprit_model::wait_resources::{ObservedWaitResource, WaitResourceKind};
use culprit_model::{
    ActivityScopeBasis,
    error_detail::CollectionStop,
    identity::NativeIdentity,
    plan::digest,
    time::{ObservationBounds, canonical_time},
};
use culprit_mssql::request_work::page_waits::RequestPageEvidence;
use culprit_mssql::request_work::page_waits::{PageWaitRelation, PageWaitRequestState};
use culprit_protocol::{
    CollectionSubject, CollectionTarget, DiagnosticEvidenceRef, NativeRecordIdentity, SourcePartition, TelemetryStream,
};

mod blocking;
mod current_request_work;
mod mssql;
mod plan;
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub struct ActivityRequestFocus {
    pub parent: DiagnosticEvidenceRef,
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    /// Observed database updateability at the parent point, not routing intent, permission or member identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub database_writable: Option<bool>,
    pub source: String,
    pub epoch: String,
    /// The original native observation clock, distinct from a later lookup's bounds.
    pub original_observed_at: String,
    /// Original SQL availability, counters and client context remain owned by this exact parent row.
    pub original: ActivityObservation,
    /// Required source-owned native statement token; a query hash or display SQL is insufficient.
    pub statement_identity: NativeIdentity,
}

impl ActivityRequestFocus {
    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        Some(self.target.engine())
    }

    pub fn request_origin(&self) -> culprit_protocol::request_work::RequestOrigin<'_> {
        culprit_protocol::request_work::RequestOrigin {
            target: &self.target,
            partition: &self.partition,
            database_writable: self.database_writable,
            observed_at: &self.original_observed_at,
            actor: &self.original.key,
            statement_identity: &self.statement_identity,
        }
    }

    /// A shared follow-up needs the original native member; a database route cannot confer shared authority.
    pub fn is_valid_for(&self, subject: &CollectionSubject) -> bool {
        self.is_valid()
            && match subject {
                CollectionSubject::Database => true,
                CollectionSubject::ConfiguredConnection { .. } => false,
                CollectionSubject::Shared { resource } => matches!(
                    &self.partition,
                    SourcePartition::InstanceLocal { member: Some(member), .. } if member == resource
                ),
            }
    }

    /// Scope consistency only. The native reader still rechecks the original participant and both resource owners;
    /// the caller separately authenticates the original parent. Database and instance epochs have distinct meaning.
    pub fn matches_capture_scope(&self, source: &CollectionDescription) -> bool {
        source.partition_is_consistent() && self.matches_target_partition(source)
    }

    /// The partition validator compares the original owner without re-entering source validation.
    pub(crate) fn matches_target_partition(&self, source: &CollectionDescription) -> bool {
        if !self.is_valid() {
            return false;
        }
        match &source.target {
            CollectionTarget::Database(_) => self.target == source.target && self.partition == source.partition,
            CollectionTarget::ConfiguredConnection(_) => false,
            CollectionTarget::Shared(resource) => {
                self.is_valid_for(&CollectionSubject::Shared { resource: resource.clone() })
                    && source.is_partition_qualified()
                    && matches!(
                        &source.partition,
                        SourcePartition::InstanceLocal { member: Some(member), .. } if member == resource
                    )
            }
        }
    }

    /// The caller resolves the exact receipt through the outbox/recovery owner before invoking this comparison.
    pub fn matches_parent(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> bool {
        self.is_valid()
            && *reference == self.parent
            && *original == self.original
            && self.target.telemetry_id().ok() == source.target.telemetry_id().ok()
            && self.partition == source.partition
            && self.source == source.source
            && source.captured_range().is_ok_and(|range| range.scope_id == self.parent.source_scope_id)
            && source.observation.activity().is_some_and(|snapshot| {
                snapshot.is_valid()
                    && snapshot.epoch.as_deref() == Some(self.epoch.as_str())
                    && snapshot.database_writable == self.database_writable
                    && snapshot.at == self.original_observed_at
            })
    }

    pub fn is_valid(&self) -> bool {
        self.parent.is_valid()
            && self.parent.stream == TelemetryStream::ActivityObservations
            && matches!(&self.parent.native_key, NativeRecordIdentity::Activity(key) if *key == self.original.key)
            && self.partition.is_valid_for(&self.target)
            && self.partition.is_qualified()
            && match &self.partition {
                SourcePartition::Target => true,
                SourcePartition::InstanceLocal { epoch, .. } => epoch.as_deref() == Some(self.epoch.as_str()),
            }
            && self.target.database().is_some()
            && valid_key(&self.source)
            && valid_key(&self.epoch)
            && self.original_observed_at.len() <= 64
            && canonical_time(&self.original_observed_at).is_ok()
            && self.original.is_valid()
            && self.original.has_session_generation_authority_for_engine(&self.target.engine())
            && self.original.key.request.is_some()
            && matches!(self.original.scope, ActivityScopeBasis::RequestDatabase | ActivityScopeBasis::SessionDatabase)
            && self
                .target
                .database()
                .is_some_and(|database| self.original.database_context_is_consistent(&database.database))
            && self.statement_identity.is_valid()
            && self.original.statement_identity.as_ref() == Some(&self.statement_identity)
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        serde_json::to_vec(self)
            .map(|bytes| digest(&bytes))
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct ActivityWaitFocus {
    pub participant: ActivityRequestFocus,
    pub resource: ObservedWaitResource,
}

impl ActivityWaitFocus {
    pub fn participant(&self) -> &ActivityRequestFocus {
        &self.participant
    }
    pub fn participant_mut(&mut self) -> &mut ActivityRequestFocus {
        &mut self.participant
    }
    pub fn is_valid(&self) -> bool {
        self.participant.is_valid()
            && self.participant.original.scope == ActivityScopeBasis::RequestDatabase
            && self.resource.is_valid()
            && matches!(self.resource.kind, WaitResourceKind::MemoryPage | WaitResourceKind::PageIo)
            && self
                .participant
                .original
                .wait
                .as_ref()
                .is_some_and(|wait| wait.native_type.is_some() && wait.identified_resources.contains(&self.resource))
    }
    pub fn is_valid_for(&self, subject: &CollectionSubject) -> bool {
        self.is_valid() && self.participant.is_valid_for(subject)
    }
    pub fn matches_capture_scope(&self, source: &CollectionDescription) -> bool {
        self.is_valid() && self.participant.matches_capture_scope(source)
    }
    pub fn matches_parent(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> bool {
        self.is_valid() && self.participant.matches_parent(source, original, reference)
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        serde_json::to_vec(self)
            .map(|bytes| digest(&bytes))
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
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
