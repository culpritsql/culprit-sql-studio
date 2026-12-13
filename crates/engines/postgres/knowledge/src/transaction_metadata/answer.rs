//! A finite source answer carries exact receipts and the observed cache-overflow candidates.
use std::collections::BTreeSet;

use culprit_model::{NativeActivityIdentity, SourceState, identity::BlockingRequestState};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity, TelemetryStream,
};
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
impl TransactionMetadataAnswer {
    pub fn is_valid(&self) -> bool {
        let mut sessions = BTreeSet::new();
        self.result.follows_local_read(crate::ID, &self.basis, &self.basis_context, &self.result_context)
            && self.basis.stream == TelemetryStream::ActivityObservations
            && self
                .observation
                .as_ref()
                .is_none_or(|reference| metadata_observation(reference) && reference.belongs_to(&self.result))
            && self.observation.is_some() == self.request_end.is_some()
            && self.request_end.is_none_or(|end| {
                matches!(
                    end,
                    BlockingRequestState::SameStatement | BlockingRequestState::Changed | BlockingRequestState::Missing
                )
            })
            && match self.source_state {
                SourceState::Collected => self.observation.is_some(),
                SourceState::Empty | SourceState::Unavailable | SourceState::NotApplicable => {
                    self.observation.is_none()
                }
                SourceState::Partial => true,
            }
            && self.overflowed_backends.len() <= MAX_TRANSACTION_METADATA_BACKENDS
            && (self.observation.is_some() || self.overflowed_backends.is_empty())
            && self.overflowed_backends.iter().all(|actor| actor.is_valid() && sessions.insert(actor))
    }
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.basis).chain(self.observation.iter())
    }
}

/// One result capture carries at most one operational metadata point.
pub(super) fn metadata_observation(reference: &DiagnosticEvidenceRef) -> bool {
    reference.is_valid()
        && reference.stream == TelemetryStream::OperationalSamples
        && reference.row_ordinal == 0
        && matches!(&reference.native_key, NativeRecordIdentity::Operational { source, .. }
            if source == POSTGRES_TRANSACTION_METADATA_SOURCE)
}
