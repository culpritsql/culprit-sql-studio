//! A retained grant is a later observation of the original request's reservation, with its own wait duration.
use super::operational::{distinct_rows, native_key};
use crate::request_work::{
    memory::{ExecutionGrantObservation, MAX_REQUEST_MEMORY_OBSERVATIONS, focus::GrantPoint},
    participant::RequestObservation,
};
use culprit_model::{ObservationBounds, Result, SourceState, waits::WaitMechanism};
use culprit_protocol::{
    CollectionStop, DiagnosticCaptureRef, DiagnosticEvidenceRef, LocalResourceReadScope, NativeReadContext,
    TelemetryStream, activity::ActivityWait, request_work::RequestOrigin,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Coordinates supplied by the authenticated activity observation. Original and
/// observed waits have independent clocks and may both lack a duration.
pub struct OutputRequest<'a> {
    pub receipt: &'a DiagnosticEvidenceRef,
    pub origin: RequestOrigin<'a>,
    pub elapsed_ms: Option<&'a str>,
}

impl OutputRequest<'_> {
    fn fits_context(&self, context: &NativeReadContext) -> bool {
        self.origin.target == &context.target
            && self.origin.partition == &context.partition
            && self.origin.database_writable == context.database_writable
            && ObservationBounds::new(&context.observed_from, &context.observed_until)
                .is_some_and(|bounds| bounds.contains(self.origin.observed_at))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct OutputGrantRetentionAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: SourceState,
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
    /// The host authenticates the result envelope and supplies every original row.
    /// GrantPoint assigns roles using the native request generation and point clock.
    pub fn from_grants<Request: RequestObservation, Native>(
        request: OutputRequest<'_>,
        basis_context: NativeReadContext,
        result: &DiagnosticCaptureRef,
        result_context: &NativeReadContext,
        source_state: SourceState,
        grants: &[(&DiagnosticEvidenceRef, &ExecutionGrantObservation<Request>)],
        wait: impl FnOnce(&Request) -> Option<&ActivityWait<Native>>,
    ) -> Result<Self> {
        let invalid = || culprit_model::locate_error!(CollectionStop::InvalidPage.error());
        if !request.fits_context(&basis_context) {
            return Err(invalid());
        }
        let point =
            GrantPoint::new(request.origin, &result_context.observed_from, &result_context.observed_until, None)
                .ok_or_else(invalid)?;
        let subject = point.subject_index(grants.iter().map(|(_, grant)| *grant))?;
        let mut peers = Vec::with_capacity(grants.len().saturating_sub(1));
        for (index, (receipt, grant)) in grants.iter().enumerate() {
            if receipt.row_ordinal as usize != index
                || native_key(receipt, &grant.source) != Some(grant.key()?.as_str())
            {
                return Err(invalid());
            }
            if Some(index) != subject {
                peers.push((*receipt).clone());
            }
        }
        let subject_wait = subject.and_then(|index| grants[index].1.request.as_ref()).and_then(wait);
        let answer = Self {
            basis: request.receipt.clone(),
            basis_context,
            result: result.clone(),
            result_context: result_context.clone(),
            source_state,
            subject: subject.map(|index| grants[index].0.clone()),
            peers,
            original_wait_ms: request.elapsed_ms.map(str::to_owned),
            observed_output_wait_ms: output_wait_ms(subject_wait).map(str::to_owned),
        };
        answer.is_valid().then_some(answer).ok_or_else(invalid)
    }

    pub fn matches_request(&self, request: OutputRequest<'_>) -> bool {
        request.receipt == &self.basis
            && request.fits_context(&self.basis_context)
            && request.elapsed_ms == self.original_wait_ms.as_deref()
    }

    pub fn is_valid(&self) -> bool {
        let Ok(scope) = LocalResourceReadScope::from_context(&self.result_context) else { return false };
        let records = self.peers.len() + usize::from(self.subject.is_some());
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
            && distinct_rows(
                &self.result,
                crate::sources::CURRENT_REQUEST_MEMORY.name,
                records,
                [self.subject.as_slice(), self.peers.as_slice()],
            ) == Some(records)
            && [&self.original_wait_ms, &self.observed_output_wait_ms]
                .into_iter()
                .flatten()
                .all(|value| value.parse::<u64>().is_ok_and(|count| count.to_string() == *value))
            && match self.source_state {
                SourceState::Collected => self.subject.is_some(),
                SourceState::Partial => true,
                SourceState::Empty | SourceState::Unavailable | SourceState::NotApplicable => self.subject.is_none(),
            }
    }
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.basis).chain(self.subject.iter()).chain(&self.peers)
    }

    pub fn matches_subject_wait<Native>(&self, wait: Option<&ActivityWait<Native>>) -> bool {
        self.observed_output_wait_ms.as_deref() == output_wait_ms(wait)
    }
}

fn output_wait_ms<Native>(wait: Option<&ActivityWait<Native>>) -> Option<&str> {
    wait.filter(|wait| {
        wait.native_type.as_deref().and_then(crate::activity::waits::mechanism)
            == Some(WaitMechanism::ClientResultOutput)
    })?
    .elapsed_ms
    .as_deref()
}
