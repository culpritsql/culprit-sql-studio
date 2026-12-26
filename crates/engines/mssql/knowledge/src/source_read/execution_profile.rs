//! The saved execution profile is valid only for the original request, current-work receipt and observed point.
use super::current_work::valid_work_receipt;
use super::prerequisite::CurrentExecutionPrerequisite;
use crate::plan_cache::runtime::CachedStatementContext;
use crate::request_work::execution_profile::{
    CURRENT_EXECUTION_PROFILE_SOURCE, CurrentExecutionProfileEvidence, ExecutionFocus, ExecutionProfileAvailability,
    MssqlCurrentExecutionProfilePoint, NativeExecutionFocus, NativeExecutionPoint, ParallelOperatorContext,
    profile_point_key, report::ExecutionProfileExplanation,
};
use culprit_model::{
    ObservationBounds, Result,
    derived_diagnosis::{DerivedClaimKind, DerivedParticipantRole as Role},
    i18n::{Message, ReportText},
    identity::{FocusedRequestBinding, FocusedRequestMembership},
    locate_error,
};
use culprit_protocol::activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession};
use culprit_protocol::derived_diagnosis::{explanation::IncidentExplanation, participants::DerivedParticipant};
use culprit_protocol::source_read::{SeenWork, SnapshotReceipts};
use culprit_protocol::{
    CollectionStop, DiagnosticCaptureRef, DiagnosticEvidenceRef, LocalResourceReadScope, NativeReadContext,
    NativeRecordIdentity, TelemetryStream,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

impl<N: RequestSession, L: ActivityLock> CurrentExecutionPrerequisite<RequestPoint<N, L>> {
    /// An execution profile continues the selected statement on the exact
    /// owner that produced the current-work receipt.
    pub fn native_focus(&self, scope: &LocalResourceReadScope) -> Result<NativeExecutionFocus> {
        if self.request.target.database() != Some(&scope.target)
            || !self.request.request_origin().matches_execution(scope)
        {
            return Err(CollectionStop::InvalidPage.error());
        }
        NativeExecutionFocus::from_original(&self.request)
    }
}

impl<Row: Clone> CurrentExecutionPrerequisite<Row>
where
    ActivityRequestFocus<Row>: ExecutionFocus,
{
    pub fn bind_profile(
        &self,
        point: NativeExecutionPoint,
    ) -> Result<Box<MssqlCurrentExecutionProfilePoint<ActivityRequestFocus<Row>>>> {
        if point.context.target != self.request.target
            || ObservationBounds::new(&self.observed_until, &point.context.observed_from).is_none()
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        point.bind_original(&self.request)
    }
}

/// Shared source-free report used by the persisted answer, developer fields and ordinary local consumers.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
pub struct CurrentExecutionProfileReport {
    pub context: NativeReadContext,
    pub source_state: culprit_model::coverage::SourceState,
    pub evidence: CurrentExecutionProfileEvidence,
    /// Exact operator work and independently checked task state; never an exclusive active-operator verdict.
    pub parallel_context: ParallelOperatorContext,
    pub summary: String,
    pub mechanisms: Vec<String>,
    pub investigation: ReportText,
    pub verify: ReportText,
    pub limitations: Vec<ReportText>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CurrentExecutionProfileAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub current_work: DiagnosticEvidenceRef,
    pub prerequisite_observed_until: String,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub observation: DiagnosticEvidenceRef,
    pub observed_at: String,
    pub checked_until: String,
    pub binding: FocusedRequestBinding,
    pub membership: FocusedRequestMembership,
    pub source_state: culprit_model::coverage::SourceState,
    pub evidence: CurrentExecutionProfileEvidence,
    pub profiles: ExecutionProfileAvailability,
}
impl SeenWork for CurrentExecutionProfileAnswer {
    /// The asked request had ended if the server showed none of its operators. Another one may still run then.
    fn saw_work_at(&self) -> Option<&str> {
        (self.profiles == ExecutionProfileAvailability::Observed).then_some(self.observed_at.as_str())
    }
}

impl CurrentExecutionProfileAnswer {
    pub fn from_point<Row>(
        read: SnapshotReceipts,
        prerequisite: &CurrentExecutionPrerequisite<Row>,
        reference: &DiagnosticEvidenceRef,
        point: &MssqlCurrentExecutionProfilePoint<ActivityRequestFocus<Row>>,
    ) -> Result<Self>
    where
        ActivityRequestFocus<Row>: ExecutionFocus + PartialEq,
    {
        if point.context != read.result_context || point.focus != prerequisite.request {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let answer = Self {
            basis: read.basis,
            basis_context: read.basis_context,
            current_work: prerequisite.observation.as_ref().clone(),
            prerequisite_observed_until: prerequisite.observed_until.clone(),
            result: read.result,
            result_context: read.result_context,
            observation: reference.clone(),
            observed_at: point.observed_at.clone(),
            checked_until: point.checked_until.clone(),
            binding: point.binding,
            membership: point.membership,
            source_state: read.source_state,
            evidence: CurrentExecutionProfileEvidence::from_point(point)?,
            profiles: point.profiles.availability(),
        };
        answer.is_valid().then_some(answer).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn matches_prerequisite<Row>(&self, prerequisite: &CurrentExecutionPrerequisite<Row>) -> bool
    where
        ActivityRequestFocus<Row>: ExecutionFocus,
    {
        prerequisite.observation.as_ref() == &self.current_work
            && prerequisite.observed_until == self.prerequisite_observed_until
            && self.matches_request(prerequisite.request.as_ref())
    }

    pub fn is_valid(&self) -> bool {
        self.result.follows_local_read(crate::ID, &self.basis, &self.basis_context, &self.result_context)
            && self.basis.stream == TelemetryStream::ActivityObservations
            && valid_work_receipt(&self.current_work)
            && self.current_work.capture != self.basis.capture
            && self.result.is_source_result_for(&self.current_work)
            && self.result.admits_operational_singleton(
                CURRENT_EXECUTION_PROFILE_SOURCE,
                self.source_state,
                Some(&self.observation),
            )
            && ObservationBounds::new(&self.basis_context.observed_until, &self.prerequisite_observed_until).is_some()
            && ObservationBounds::new(&self.prerequisite_observed_until, &self.result_context.observed_from).is_some()
            && ObservationBounds::new(&self.observed_at, &self.checked_until).is_some()
            && ObservationBounds::new(&self.result_context.observed_from, &self.result_context.observed_until)
                .is_some_and(|bounds| bounds.contains(&self.observed_at) && bounds.contains(&self.checked_until))
            && self.evidence.is_valid()
            && match self.profiles {
                ExecutionProfileAvailability::Observed => self.evidence.profile_rows > 0,
                _ => self.evidence.profile_rows == 0,
            }
            && (self.evidence.profile_rows == 0
                || self.membership == FocusedRequestMembership::Observed
                    && self.binding == FocusedRequestBinding::Matched)
    }
    /// Recompute the native point from the selected request. Equal execution times and row counts
    /// alone cannot identify its session, statement and activity capture.
    pub fn matches_request(&self, focus: &impl ExecutionFocus) -> bool {
        focus.parent() == &self.basis
            && focus.fits_original_source(&self.result_context)
            && matches!(&self.observation.native_key, NativeRecordIdentity::Operational { source, key }
                if source == CURRENT_EXECUTION_PROFILE_SOURCE
                    && profile_point_key(&self.result_context, focus, &self.observed_at).is_ok_and(|expected| key == &expected))
    }

    /// A valid sibling can supply only the identical cache context from this request and work point.
    pub fn relational_input_reference(
        &self,
        basis: &DiagnosticEvidenceRef,
        work: &DiagnosticEvidenceRef,
        cache: &CachedStatementContext,
    ) -> Option<&DiagnosticEvidenceRef> {
        let inputs = self.evidence.relational_inputs.as_deref()?;
        (basis == &self.basis && work == &self.current_work && inputs.is_valid_for(cache)).then_some(&self.observation)
    }

    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        [&self.basis, &self.current_work, &self.observation].into_iter()
    }

    pub fn incident_history_words(&self) -> impl Iterator<Item = Message> {
        self.evidence.incident_history_words(self.profiles, self.source_state)
    }

    /// Reopen only the exact point selected by this answer.
    pub fn explain<Focus: ExecutionFocus>(
        &self,
        point: &MssqlCurrentExecutionProfilePoint<Focus>,
    ) -> Result<CurrentExecutionProfileReport> {
        let explanation = self.observed_explanation(point)?;
        Ok(CurrentExecutionProfileReport {
            context: point.context.clone(),
            source_state: self.source_state,
            evidence: self.evidence.clone(),
            parallel_context: explanation.parallel_context,
            summary: explanation.summary.render(),
            mechanisms: explanation.mechanisms.iter().map(Message::render).collect(),
            investigation: explanation.investigation,
            verify: explanation.verify,
            limitations: explanation.limitations.into_iter().map(ReportText::from).collect(),
        })
    }

    /// The original request supplies the caller at its own clock. A later
    /// matched profile supplies work context but cannot establish a culprit.
    pub fn retained_explanation<N: RequestSession, L: ActivityLock>(
        &self,
        point: &MssqlCurrentExecutionProfilePoint<ActivityRequestFocus<RequestPoint<N, L>>>,
    ) -> Result<IncidentExplanation> {
        let detail = self.observed_explanation(point)?;
        let mut incident = IncidentExplanation::from_messages(
            DerivedClaimKind::Observed,
            Message::paragraph(std::iter::once(detail.summary).chain(detail.mechanisms).collect()),
            detail.investigation.into_message(),
            detail.verify.into_message(),
        );
        incident.limitations = detail.limitations;
        if point.binding == FocusedRequestBinding::Matched && point.membership == FocusedRequestMembership::Observed {
            let focus = point.focus.as_ref();
            let at = &focus.original_observed_at;
            let affected = [Role::Affected];
            let mut request =
                DerivedParticipant::from_activity(&focus.original, affected, at, None, self.basis.clone());
            // The profile can have the text that the first look was missing. It's the same statement of the same request.
            for text in request.texts_mut().filter(|text| !text.is_available()).take(1) {
                *text = point.statement.clone();
            }
            request.evidence.push(self.observation.clone());
            incident.participants.add(request)?;
        }
        Ok(incident)
    }

    fn observed_explanation<Focus: ExecutionFocus>(
        &self,
        point: &MssqlCurrentExecutionProfilePoint<Focus>,
    ) -> Result<ExecutionProfileExplanation> {
        if !self.is_valid()
            || !self.matches_request(point.focus.as_ref())
            || point.context != self.result_context
            || point.observed_at != self.observed_at
            || point.checked_until != self.checked_until
            || point.binding != self.binding
            || point.membership != self.membership
            || self.profiles != point.profiles.availability()
        {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        self.evidence.explain(point, self.source_state)
    }
}

#[cfg(test)]
mod tests;
