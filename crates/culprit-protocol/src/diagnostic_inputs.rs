//! Ordered original receipts behind a diagnostic answer. Different roles can share a receipt,
//! but a reused ordinal or a conflicting manifest cannot identify a second original.
use crate::{
    DiagnosticEvidenceRef, MAX_BLOCKING_PARTICIPANTS, NativeRecordIdentity, TelemetryStream,
    custody::original_receipts::OriginalReceipts,
};

pub const MAX_DIAGNOSTIC_INPUTS: usize = 256;

#[derive(Clone, Copy)]
pub struct DiagnosticInputs<'a> {
    pub observation: &'a DiagnosticEvidenceRef,
    pub prerequisite: Option<&'a DiagnosticEvidenceRef>,
    pub participants: &'a [DiagnosticEvidenceRef],
    pub context: &'a [DiagnosticEvidenceRef],
}

impl<'a> DiagnosticInputs<'a> {
    pub fn from_observation(observation: &'a DiagnosticEvidenceRef, participants: &'a [DiagnosticEvidenceRef]) -> Self {
        Self { observation, participants, prerequisite: None, context: &[] }
    }

    fn roles(self) -> impl Iterator<Item = &'a DiagnosticEvidenceRef> {
        std::iter::once(self.observation).chain(self.prerequisite).chain(self.participants).chain(self.context)
    }

    /// Keep the first use of each original, including rejected receipts for callers that inspect them.
    pub fn references(self) -> impl Iterator<Item = &'a DiagnosticEvidenceRef> {
        let mut seen = Vec::new();
        self.roles().filter(move |reference| {
            if seen.contains(reference) {
                false
            } else {
                seen.push(*reference);
                true
            }
        })
    }

    pub fn originals_agree(self) -> bool {
        let mut receipts = OriginalReceipts::default();
        self.roles().all(|reference| receipts.record(reference).is_some_and(|index| index < MAX_DIAGNOSTIC_INPUTS))
    }

    pub fn same_stream_participants(self) -> bool {
        self.participants.len() < MAX_DIAGNOSTIC_INPUTS
            && DiagnosticEvidenceRef::are_distinct(self.participants)
            && self.participants.iter().all(|peer| {
                peer != self.observation
                    && peer.capture_ref() == self.observation.capture_ref()
                    && peer.stream == self.observation.stream
            })
    }

    pub fn valid_blocking_population(self) -> bool {
        self.observation.stream == TelemetryStream::ActivityObservations
            && self.participants.len() < MAX_BLOCKING_PARTICIPANTS as usize
            && self.same_stream_participants()
            && self.roles().all(|reference| matches!(reference.native_key, NativeRecordIdentity::Activity(_)))
    }
}
