//! A finite source answer carries exact receipts and the observed cache-overflow candidates.
use super::{PostgresTransactionMetadata, TransactionActor};
use culprit_model::{ActivityKey, Result, locate_error};
use culprit_protocol::CollectionStop;
use culprit_protocol::source_read::{ReadAuthority, SnapshotReceipts};
use std::collections::BTreeSet;

use culprit_model::{NativeActivityIdentity, SourceState, identity::BlockingRequestState};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, TelemetryStream};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{MAX_TRANSACTION_METADATA_BACKENDS, POSTGRES_TRANSACTION_METADATA_SOURCE, TransactionMetadataWait};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct TransactionMetadataAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub mechanism: TransactionMetadataWait,
    pub source_state: SourceState,
    /// None preserves an empty/unavailable native result, never recovery or a healthy SLRU verdict.
    #[serde(deserialize_with = "Option::deserialize")]
    pub observation: Option<DiagnosticEvidenceRef>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub request_end: Option<BlockingRequestState>,
    /// Exact observed native overflow states; these are candidates, not statements that caused the wait.
    pub overflowed_backends: Vec<NativeActivityIdentity>,
}

culprit_protocol::about_one_request!(TransactionMetadataAnswer);
impl TransactionMetadataAnswer {
    /// An admitted empty result preserves the original wait and leaves all cache findings unknown.
    pub fn from_observation<Actor: TransactionActor>(
        read: SnapshotReceipts,
        key: &ActivityKey,
        mechanism: TransactionMetadataWait,
        sample: Option<(&DiagnosticEvidenceRef, &PostgresTransactionMetadata<Actor>)>,
    ) -> Result<Self> {
        let (observation, request_end, overflowed_backends) = match sample {
            Some((receipt, point))
                if point.focus == *key && point.matches_result(&read.result_context, read.source_state) =>
            {
                (Some(receipt.clone()), Some(point.request_end), point.overflowed_backends())
            }
            None => (None, None, Vec::new()),
            _ => return Err(locate_error!(CollectionStop::InvalidPage.error())),
        };
        let answer = Self {
            basis: read.basis,
            basis_context: read.basis_context,
            result: read.result,
            result_context: read.result_context,
            source_state: read.source_state,
            mechanism,
            observation,
            request_end,
            overflowed_backends,
        };
        answer.is_valid().then_some(answer).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn is_valid(&self) -> bool {
        let mut sessions = BTreeSet::new();
        let authority = ReadAuthority::Local;
        self.result.follows_local_read(crate::ID, authority, &self.basis, &self.basis_context, &self.result_context)
            && self.basis.stream == TelemetryStream::ActivityObservations
            && self.result.admits_operational_singleton(
                POSTGRES_TRANSACTION_METADATA_SOURCE,
                self.source_state,
                self.observation.as_ref(),
            )
            && self.observation.is_some() == self.request_end.is_some()
            && self.request_end.is_none_or(|end| {
                matches!(
                    end,
                    BlockingRequestState::SameStatement | BlockingRequestState::Changed | BlockingRequestState::Missing
                )
            })
            && self.overflowed_backends.len() <= MAX_TRANSACTION_METADATA_BACKENDS
            && (self.observation.is_some() || self.overflowed_backends.is_empty())
            && self.overflowed_backends.iter().all(|actor| actor.is_valid() && sessions.insert(actor))
    }
    /// A missing singleton must have been observed. An empty read replays as an actual answer with no point.
    pub(crate) fn verify_reopened(&self, replayed: Option<Self>) -> Result<()> {
        let matches = match replayed {
            None => self.observation.is_some(),
            Some(answer) => answer == *self,
        };
        matches.then_some(()).ok_or_else(|| locate_error!(super::invalid()))
    }

    /// The server shows the caches only while the request runs. If it had ended, the answer is empty. An answer that
    /// nobody was allowed to read isn't late: another read would bring the same.
    pub(crate) fn came_too_late(&self) -> bool {
        self.source_state == SourceState::Empty && self.observation.is_none()
    }

    /// Only a valid observation distinguishes zero overflows from lost visibility.
    pub(crate) fn observed_overflow_count(&self) -> Option<u32> {
        (self.is_valid() && self.observation.is_some()).then_some(self.overflowed_backends.len() as u32)
    }

    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.basis).chain(self.observation.iter())
    }
}

#[cfg(test)]
mod tests;
