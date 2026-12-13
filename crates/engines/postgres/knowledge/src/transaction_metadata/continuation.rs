//! A later native wait can supply evidence for one more observation of the same request.
//! The collector supplies the cooldown. Eligibility uses the native clocks of the two observations.
use super::{
    PostgresTransactionMetadata, TransactionMetadataAnswer, TransactionMetadataWait, answer::metadata_observation,
};
use culprit_model::{ObservationBounds, SourceState, identity::BlockingRequestState};
use culprit_protocol::{
    ActivityWaitClass, DiagnosticEvidenceRef, LocalResourceReadScope, NativeReadContext, request_work::RequestOrigin,
};
use std::time::Duration;

/// A host-authenticated later activity row bound to the exact earlier observation.
pub struct Continuation<'a> {
    previous: &'a DiagnosticEvidenceRef,
    request: RequestOrigin<'a>,
    mechanism: TransactionMetadataWait,
}

impl<'a> Continuation<'a> {
    pub fn from_wait(
        previous: &'a DiagnosticEvidenceRef,
        parent: &DiagnosticEvidenceRef,
        request: RequestOrigin<'a>,
        observed_wait: Option<ActivityWaitClass>,
        mechanism: TransactionMetadataWait,
    ) -> Option<Self> {
        (metadata_observation(previous)
            && request.target.engine() == crate::ID
            && request.database_writable.is_some()
            && previous.capture != parent.capture
            && observed_wait == Some(mechanism.class()))
        .then_some(Self { previous, request, mechanism })
    }

    pub fn follows(&self, first: &TransactionMetadataAnswer) -> bool {
        self.elapsed_after(first).is_some()
    }

    pub fn due(&self, first: &TransactionMetadataAnswer, cooldown_seconds: u32) -> bool {
        self.elapsed_after(first).is_some_and(|elapsed| elapsed >= Duration::from_secs(cooldown_seconds.into()))
    }

    pub fn matches_original<Actor>(
        &self,
        reference: &DiagnosticEvidenceRef,
        context: &NativeReadContext,
        point: &PostgresTransactionMetadata<Actor>,
    ) -> bool {
        reference == self.previous
            && point.focus == *self.request.actor
            && self.elapsed_since(context, point.request_end).is_some()
    }

    fn elapsed_after(&self, first: &TransactionMetadataAnswer) -> Option<Duration> {
        if !first.is_valid()
            || first.observation.as_ref() != Some(self.previous)
            || first.mechanism != self.mechanism
            || !matches!(first.source_state, SourceState::Collected | SourceState::Partial)
        {
            return None;
        }
        self.elapsed_since(&first.result_context, first.request_end?)
    }

    /// The same native database, member, epoch and role must hold until a strictly later adverse point.
    fn elapsed_since(&self, context: &NativeReadContext, end: BlockingRequestState) -> Option<Duration> {
        let scope = LocalResourceReadScope::from_context(context).ok()?;
        if end != BlockingRequestState::SameStatement
            || self.request.target.database() != Some(&scope.target)
            || self.request.partition != &scope.partition
            || self.request.database_writable != Some(scope.database_writable)
        {
            return None;
        }
        ObservationBounds::new(&context.observed_until, self.request.observed_at)?
            .duration()
            .filter(|elapsed| !elapsed.is_zero())
    }
}
