//! A transaction metadata question and its one permitted continuation retain the same
//! native request, statement and wait mechanism. A new receipt does not change those facts.
use super::PostgresQuestion;
use crate::{
    diagnostic_signal::PostgresDiagnosticSignal,
    subscription_writers::StoppedSubscription,
    transaction_metadata::{
        TransactionMetadataAnswer, TransactionMetadataWait, continuation::TransactionMetadataContinuation,
    },
};
use culprit_model::{ActivityKey, NativeIdentity, i18n::Message};
use culprit_protocol::{
    CollectionTarget, DiagnosticEvidenceRef, NativeRecordIdentity, TelemetryStream,
    activity::{ActivityFocusSource, ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
    own_followups::{FollowupHost, RecordedProof, StartsFrom},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum PostgresPrerequisite<Row> {
    ObservedTransactionMetadataWait {
        key: ActivityKey,
        statement_identity: NativeIdentity,
        mechanism: TransactionMetadataWait,
    },
    /// The next request that waited for the same, because the one before had ended before anybody could ask about it.
    ObservedNextTransactionMetadataWait {
        key: ActivityKey,
        statement_identity: NativeIdentity,
        mechanism: TransactionMetadataWait,
    },
    ObservedTransactionMetadataContinuation {
        continuation: Box<TransactionMetadataContinuation<Row>>,
    },
    /// The worker of a subscription couldn't write a row, because its key was there already.
    ObservedStoppedSubscription {
        subscription: Box<StoppedSubscription>,
    },
}

impl<N: RequestSession, L: ActivityLock> PostgresPrerequisite<RequestPoint<N, L>> {
    pub fn from_signal(signal: &PostgresDiagnosticSignal) -> Option<Self> {
        let (key, statement, mechanism) = signal.metadata_participant()?;
        Some(Self::ObservedTransactionMetadataWait {
            key: key.clone(),
            statement_identity: statement.clone(),
            mechanism,
        })
    }

    /// This request waits for the same as the one that the incident began with.
    pub(super) fn next_after(signal: &PostgresDiagnosticSignal, request: &RequestPoint<N, L>) -> Option<Self> {
        let next = PostgresDiagnosticSignal::request(request)?;
        let (key, statement, mechanism) = next.metadata_participant()?;
        (mechanism == signal.mechanism()).then(|| Self::ObservedNextTransactionMetadataWait {
            key: key.clone(),
            statement_identity: statement.clone(),
            mechanism,
        })
    }

    /// The request that waits, its statement and what it waits for. `None` if the proof isn't about a wait.
    pub fn participant(&self) -> Option<(&ActivityKey, Option<&NativeIdentity>, TransactionMetadataWait)> {
        Some(match self {
            Self::ObservedTransactionMetadataWait { key, statement_identity, mechanism }
            | Self::ObservedNextTransactionMetadataWait { key, statement_identity, mechanism } => {
                (key, Some(statement_identity), *mechanism)
            }
            Self::ObservedTransactionMetadataContinuation { continuation } => {
                let request = &continuation.request;
                (&request.original.key, request.statement_identity.as_ref(), continuation.mechanism)
            }
            Self::ObservedStoppedSubscription { .. } => return None,
        })
    }

    pub fn matches_signal(&self, signal: &PostgresDiagnosticSignal) -> bool {
        if let Self::ObservedNextTransactionMetadataWait { mechanism, .. } = self {
            return *mechanism == signal.mechanism();
        }
        signal
            .metadata_participant()
            .is_some_and(|(key, statement, mechanism)| self.participant() == Some((key, Some(statement), mechanism)))
    }

    pub fn follows_initial(&self, initial: Option<(&Self, &TransactionMetadataAnswer)>) -> bool {
        self.continuation()
            .is_none_or(|continuation| initial.is_some_and(|(original, answer)| continuation.follows(original, answer)))
    }

    pub fn due_after(&self, initial: Option<(&Self, &TransactionMetadataAnswer)>, cooldown_seconds: u32) -> bool {
        self.continuation().is_none_or(|continuation| {
            initial.is_some_and(|(original, answer)| continuation.due(original, answer, cooldown_seconds))
        })
    }

    /// Only an unanswered wait about this participant can justify the question on this episode.
    pub(super) fn fits_incident(
        &self,
        basis: &DiagnosticEvidenceRef,
        episode_first: &DiagnosticEvidenceRef,
        unanswered: Option<&PostgresDiagnosticSignal>,
        matches_origin: impl FnOnce(&ActivityRequestFocus<RequestPoint<N, L>>) -> bool,
    ) -> bool {
        self.matches_episode_basis(basis, episode_first, matches_origin)
            && unanswered.is_some_and(|signal| self.matches_signal(signal))
    }

    pub fn matches_episode_basis(
        &self,
        basis: &DiagnosticEvidenceRef,
        episode_first: &DiagnosticEvidenceRef,
        matches_origin: impl FnOnce(&ActivityRequestFocus<RequestPoint<N, L>>) -> bool,
    ) -> bool {
        match self {
            Self::ObservedTransactionMetadataWait { .. } | Self::ObservedStoppedSubscription { .. } => {
                basis == episode_first
            }
            Self::ObservedNextTransactionMetadataWait { .. } => basis != episode_first,
            Self::ObservedTransactionMetadataContinuation { continuation } => {
                basis == &continuation.request.parent && matches_origin(&continuation.request)
            }
        }
    }

    pub fn question(&self) -> PostgresQuestion {
        match self {
            Self::ObservedTransactionMetadataWait { .. }
            | Self::ObservedNextTransactionMetadataWait { .. }
            | Self::ObservedTransactionMetadataContinuation { .. } => PostgresQuestion::TransactionMetadata,
            Self::ObservedStoppedSubscription { .. } => PostgresQuestion::SubscriptionWriters,
        }
    }

    fn justifies_basis(&self, basis: &DiagnosticEvidenceRef, target: &CollectionTarget) -> bool {
        self.is_complete() && self.accepts_basis(basis, target)
    }

    fn is_complete(&self) -> bool {
        match self {
            Self::ObservedTransactionMetadataContinuation { continuation } => continuation.is_valid(),
            Self::ObservedTransactionMetadataWait { key, statement_identity, .. }
            | Self::ObservedNextTransactionMetadataWait { key, statement_identity, .. } => {
                key.is_valid() && key.request.is_some() && statement_identity.is_valid()
            }
            Self::ObservedStoppedSubscription { subscription } => subscription.is_valid(),
        }
    }

    pub fn accepts_basis(&self, basis: &DiagnosticEvidenceRef, target: &CollectionTarget) -> bool {
        let Some((waiting, ..)) = self.participant() else {
            return target.engine() == crate::ID
                && target.database().is_some()
                && basis.is_for_stream(TelemetryStream::OperationalSamples);
        };
        target.engine() == crate::ID
            && basis.is_for_stream(TelemetryStream::ActivityObservations)
            && matches!(&basis.native_key, NativeRecordIdentity::Activity(key) if key == waiting)
            && self.continuation().is_none_or(|c| c.request.parent == *basis && c.request.target == *target)
    }

    pub fn matches_activity(
        &self,
        source: &impl ActivityFocusSource,
        original: &RequestPoint<N, L>,
        basis: &DiagnosticEvidenceRef,
    ) -> bool
    where
        RequestPoint<N, L>: Clone + PartialEq,
    {
        if let Some(continuation) = self.continuation() {
            return continuation.request.matches_parent(source, original, basis);
        }
        let (target, _) = source.target_partition();
        let Some((key, statement, mechanism)) = self.participant() else { return false };
        self.accepts_basis(basis, target)
            && key == &original.key
            && original.statement_identity.as_ref() == statement
            && PostgresDiagnosticSignal::observed_wait(original) == Some(mechanism)
            && N::profile_for_engine(&crate::ID)
                .is_some_and(|profile| original.has_session_generation_authority_for_profile(profile))
    }
}

impl<Row> PostgresPrerequisite<Row> {
    pub fn stopped_subscription(&self) -> Option<&StoppedSubscription> {
        if let Self::ObservedStoppedSubscription { subscription } = self { Some(subscription) } else { None }
    }

    /// The stored proof determines which observation the reader and incident history start from.
    pub(crate) fn starting_point(&self) -> StartsFrom {
        match self {
            Self::ObservedTransactionMetadataWait { .. } | Self::ObservedStoppedSubscription { .. } => {
                StartsFrom::First
            }
            Self::ObservedNextTransactionMetadataWait { .. } => StartsFrom::Latest,
            Self::ObservedTransactionMetadataContinuation { .. } => StartsFrom::Continuation,
        }
    }

    pub fn continuation(&self) -> Option<&TransactionMetadataContinuation<Row>> {
        match self {
            Self::ObservedTransactionMetadataContinuation { continuation } => Some(continuation),
            Self::ObservedTransactionMetadataWait { .. }
            | Self::ObservedNextTransactionMetadataWait { .. }
            | Self::ObservedStoppedSubscription { .. } => None,
        }
    }
}

impl<Host, N: RequestSession, L: ActivityLock> RecordedProof<Host> for PostgresPrerequisite<RequestPoint<N, L>>
where
    Host: FollowupHost<Activity = RequestPoint<N, L>>,
{
    fn justifies(&self, basis: &DiagnosticEvidenceRef, target: &CollectionTarget) -> bool {
        self.justifies_basis(basis, target)
    }

    fn starts_from(&self) -> StartsFrom {
        self.starting_point()
    }

    fn request(&self) -> Option<&ActivityRequestFocus<RequestPoint<N, L>>> {
        self.continuation().map(|next| next.request.as_ref())
    }

    fn output_wait(&self) -> Option<&ActivityRequestFocus<RequestPoint<N, L>>> {
        None
    }

    fn references(&self) -> Vec<&DiagnosticEvidenceRef> {
        self.continuation().map_or_else(Vec::new, |next| vec![&next.previous, &next.request.parent])
    }

    fn observation(&self) -> Option<&DiagnosticEvidenceRef> {
        self.continuation().map(|next| &next.previous)
    }

    fn selects_rows(&self) -> bool {
        false
    }

    fn history(&self) -> Vec<Message> {
        match self {
            Self::ObservedTransactionMetadataWait { .. } | Self::ObservedStoppedSubscription { .. } => vec![],
            Self::ObservedNextTransactionMetadataWait { .. } => {
                vec![crate::incident_history::transaction_metadata_of_the_next()]
            }
            Self::ObservedTransactionMetadataContinuation { .. } => {
                crate::incident_history::transaction_metadata_prerequisite().into()
            }
        }
    }
}

#[cfg(test)]
mod tests;
