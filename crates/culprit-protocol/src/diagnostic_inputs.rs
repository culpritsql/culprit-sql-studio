//! Ordered original receipts behind a diagnostic answer. Different roles can share a receipt,
//! but a reused ordinal or a conflicting manifest cannot identify a second original.
use crate::{
    DiagnosticEvidenceRef, MAX_BLOCKING_PARTICIPANTS, NativeRecordIdentity, TelemetryStream,
    custody::original_receipts::OriginalReceipts,
};

use std::collections::HashSet;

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
        let mut seen = HashSet::new();
        let single = self.prerequisite.is_none() && self.participants.is_empty() && self.context.is_empty();
        self.roles().filter(move |reference| single || seen.insert(*reference))
    }

    pub fn originals_agree(self) -> bool {
        let mut receipts = OriginalReceipts::default();
        self.roles().all(|reference| receipts.record(reference).is_some_and(|index| index < MAX_DIAGNOSTIC_INPUTS))
    }

    pub fn same_stream_participants(self) -> bool {
        if self.participants.is_empty() {
            return true;
        }
        let input = self.observation.capture_ref();
        self.participants.len() < MAX_DIAGNOSTIC_INPUTS
            && DiagnosticEvidenceRef::are_distinct(self.participants)
            && self.participants.iter().all(|peer| {
                peer != self.observation && peer.belongs_to(&input) && peer.stream == self.observation.stream
            })
    }

    /// Any other row belongs to the participants. The texts can come from another capture or with the measurement.
    pub fn context_is_of_texts(self) -> bool {
        DiagnosticEvidenceRef::are_distinct(self.context)
            && self.context.iter().all(|row| row.native_key.defines_counted_statements())
    }

    pub fn valid_blocking_population(self) -> bool {
        self.observation.stream == TelemetryStream::ActivityObservations
            && self.participants.len() < MAX_BLOCKING_PARTICIPANTS as usize
            && self.same_stream_participants()
            && self.roles().all(|reference| matches!(reference.native_key, NativeRecordIdentity::Activity(_)))
    }
}

/// Which histories of statements and of database failures stay with one database across captures.
pub trait OwnDiagnosticInputs {
    /// Whether the hours of this query history belong to one database, so that an incident can go on from one to the next.
    fn query_history_namespace(
        name: &str,
        target: &crate::CollectionTarget,
        partition: &crate::SourcePartition,
        query_ids: &crate::QueryIdGeneration,
    ) -> std::result::Result<(), crate::DiagnosticInputIneligibility>;

    fn database_failure_events(
        target: &crate::CollectionTarget,
        partition: &crate::SourcePartition,
        source: &str,
    ) -> std::result::Result<(), crate::DiagnosticInputIneligibility>;
}
