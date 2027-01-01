//! A later native wait can supply evidence for one more observation of the same request.
//! The collector supplies the cooldown. Eligibility uses the native clocks of the two observations.
use super::{
    POSTGRES_TRANSACTION_METADATA_SOURCE, PostgresTransactionMetadata, TransactionMetadataAnswer,
    TransactionMetadataWait,
};
use crate::source_question::PostgresPrerequisite;
use culprit_model::{ObservationBounds, SourceState, identity::BlockingRequestState};
use culprit_protocol::{
    DiagnosticEvidenceRef, LocalResourceReadScope, NativeReadContext,
    activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct TransactionMetadataContinuation<Row> {
    /// Exact first selected native point. Its body is authenticated separately before a new native admission.
    pub previous: DiagnosticEvidenceRef,
    pub request: Box<ActivityRequestFocus<Row>>,
    pub mechanism: TransactionMetadataWait,
}

impl<N: RequestSession, L: ActivityLock> TransactionMetadataContinuation<RequestPoint<N, L>> {
    pub fn after(
        original: &PostgresPrerequisite<RequestPoint<N, L>>,
        first: &TransactionMetadataAnswer,
        request: ActivityRequestFocus<RequestPoint<N, L>>,
    ) -> Option<Self> {
        let continuation =
            Self { previous: first.observation.clone()?, request: Box::new(request), mechanism: first.mechanism };
        continuation.follows(original, first).then_some(continuation)
    }

    pub fn is_valid(&self) -> bool {
        self.request.is_valid()
            && self.previous.singleton_operational_key(POSTGRES_TRANSACTION_METADATA_SOURCE).is_some()
            && self.request.target.engine() == crate::ID
            && self.request.database_writable.is_some()
            && self.previous.capture != self.request.parent.capture
            && crate::diagnostic_signal::PostgresDiagnosticSignal::observed_wait(&self.request.original)
                == Some(self.mechanism)
    }

    pub fn follows(
        &self,
        original: &PostgresPrerequisite<RequestPoint<N, L>>,
        first: &TransactionMetadataAnswer,
    ) -> bool {
        self.elapsed_after(original, first).is_some()
    }

    pub fn due(
        &self,
        original: &PostgresPrerequisite<RequestPoint<N, L>>,
        first: &TransactionMetadataAnswer,
        cooldown_seconds: u32,
    ) -> bool {
        self.elapsed_after(original, first)
            .is_some_and(|elapsed| elapsed >= Duration::from_secs(cooldown_seconds.into()))
    }

    /// The original must both describe this wait and match the canonical row that was published.
    pub(crate) fn nominated_by<Actor>(
        &self,
        reference: &DiagnosticEvidenceRef,
        context: &NativeReadContext,
        point: &PostgresTransactionMetadata<Actor>,
        validate_record: impl FnOnce(&DiagnosticEvidenceRef) -> culprit_model::Result<()>,
    ) -> bool {
        self.matches_original(reference, context, point) && validate_record(reference).is_ok()
    }

    pub fn matches_original<Actor>(
        &self,
        reference: &DiagnosticEvidenceRef,
        context: &NativeReadContext,
        point: &PostgresTransactionMetadata<Actor>,
    ) -> bool {
        self.is_valid()
            && reference == &self.previous
            && point.focus == self.request.original.key
            && self.elapsed_since(context, point.request_end).is_some()
    }

    fn elapsed_after(
        &self,
        original: &PostgresPrerequisite<RequestPoint<N, L>>,
        first: &TransactionMetadataAnswer,
    ) -> Option<Duration> {
        if !self.is_valid()
            || !first.is_valid()
            || original.continuation().is_some()
            || original.participant()
                != Some((&self.request.original.key, self.request.statement_identity.as_ref(), self.mechanism))
            || !original.accepts_basis(&first.basis, &first.basis_context.target)
            || first.observation.as_ref() != Some(&self.previous)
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
            || self.request.partition != scope.partition
            || self.request.database_writable != scope.database_writable
        {
            return None;
        }
        ObservationBounds::new(&context.observed_until, &self.request.original_observed_at)?
            .duration()
            .filter(|elapsed| !elapsed.is_zero())
    }
}

#[cfg(test)]
mod tests;
