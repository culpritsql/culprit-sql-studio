//! A retained grant is a later observation of the original request's reservation, with its own wait duration.
use crate::request_work::memory::MAX_REQUEST_MEMORY_OBSERVATIONS;
use culprit_model::{ObservationBounds, waits::WaitMechanism};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, LocalResourceReadScope, NativeReadContext, TelemetryStream,
    activity::ActivityWait,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct OutputGrantRetentionAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: culprit_model::coverage::SourceState,
    /// Exact matched native reservation, not a claim that an output wait was still present or caused a peer's wait.
    #[serde(deserialize_with = "Option::deserialize")]
    pub subject: Option<DiagnosticEvidenceRef>,
    pub peers: Vec<DiagnosticEvidenceRef>,
    /// Native current-wait duration at the original and later point. No start time or continuity is inferred.
    #[serde(deserialize_with = "Option::deserialize")]
    pub original_wait_ms: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub observed_output_wait_ms: Option<String>,
}
impl OutputGrantRetentionAnswer {
    pub fn is_valid(&self) -> bool {
        let Ok(scope) = LocalResourceReadScope::from_context(&self.result_context) else { return false };
        let records = self.peers.len() + usize::from(self.subject.is_some());
        let mut ordinals = BTreeSet::new();
        let mut record_ids = BTreeSet::new();
        self.basis.is_valid()
            && self.basis.stream == TelemetryStream::ActivityObservations
            && self.result.is_valid()
            && self.result.capture != self.basis.capture
            && self.result.source_scope_id != self.basis.source_scope_id
            && self.result_context.target.engine() == crate::ID
            && scope.matches_original_context(&self.basis_context)
            && ObservationBounds::new(&self.basis_context.observed_until, &self.result_context.observed_from).is_some()
            && self.peers.len() < MAX_REQUEST_MEMORY_OBSERVATIONS
            && (self.subject.is_some() || self.peers.is_empty() && self.observed_output_wait_ms.is_none())
            && self.subject.iter().chain(&self.peers).all(|reference| {
                reference.is_valid()
                    && reference.stream == TelemetryStream::OperationalSamples
                    && reference.capture_ref() == self.result
                    && (reference.row_ordinal as usize) < records
                    && ordinals.insert(reference.row_ordinal)
                    && record_ids.insert(&reference.record_id)
            })
            && [&self.original_wait_ms, &self.observed_output_wait_ms]
                .into_iter()
                .flatten()
                .all(|value| value.parse::<u64>().is_ok_and(|count| count.to_string() == *value))
            && match self.source_state {
                culprit_model::coverage::SourceState::Collected => self.subject.is_some(),
                culprit_model::coverage::SourceState::Partial => true,
                culprit_model::coverage::SourceState::Empty
                | culprit_model::coverage::SourceState::Unavailable
                | culprit_model::coverage::SourceState::NotApplicable => self.subject.is_none(),
            }
    }
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.basis).chain(self.subject.iter()).chain(&self.peers)
    }

    pub fn matches_subject_wait<Native>(&self, wait: Option<&ActivityWait<Native>>) -> bool {
        self.observed_output_wait_ms.as_deref() == output_wait_ms(wait)
    }
}

pub fn output_wait_ms<Native>(wait: Option<&ActivityWait<Native>>) -> Option<&str> {
    wait.filter(|wait| {
        wait.native_type.as_deref().and_then(crate::activity::waits::mechanism)
            == Some(WaitMechanism::ClientResultOutput)
    })?
    .elapsed_ms
    .as_deref()
}
