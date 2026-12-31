//! A source read is a new acquisition. Its focused source scope includes the question key,
//! so neither the original capture nor the original scope can be the result's receipt.
use super::{ReadAuthority, SameAs, SourceReadExecutionScope};
use crate::{DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity};
use culprit_model::{EngineId, ObservationBounds, SourceState};

/// Shared input for a native answer. The host authenticates the two exports and coverage.
/// Each answer still proves its own native scope, timing and participant on construction and replay.
pub struct SnapshotReceipts {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: SourceState,
}

impl DiagnosticEvidenceRef {
    /// A single-point read has no later ordinal, even when the response is partial.
    /// Receipt validity also binds the operational identity to the declared stream.
    pub fn singleton_operational_key(&self, source: &str) -> Option<&str> {
        match &self.native_key {
            NativeRecordIdentity::Operational { source: recorded, key }
                if recorded == source && self.row_ordinal == 0 && self.is_valid() =>
            {
                Some(key)
            }
            _ => None,
        }
    }
}

impl DiagnosticCaptureRef {
    /// The original source may have stopped before or after producing its only point.
    pub fn admits_operational_singleton(
        &self,
        source: &str,
        state: SourceState,
        observation: Option<&DiagnosticEvidenceRef>,
    ) -> bool {
        match observation {
            Some(point) => {
                matches!(state, SourceState::Collected | SourceState::Partial)
                    && point.belongs_to(self)
                    && point.singleton_operational_key(source).is_some()
            }
            None => match state {
                SourceState::Collected => false,
                SourceState::Partial | SourceState::Empty | SourceState::Unavailable | SourceState::NotApplicable => {
                    true
                }
            },
        }
    }

    pub fn is_source_result_for(&self, basis: &DiagnosticEvidenceRef) -> bool {
        self.is_valid()
            && basis.is_valid()
            && self.capture != basis.capture
            && self.source_scope_id != basis.source_scope_id
    }

    /// The caller still proves the logical namespace or shared resource of this engine's read.
    pub fn follows_native_read(
        &self,
        engine: EngineId,
        basis: &DiagnosticEvidenceRef,
        original: &NativeReadContext,
        execution: &NativeReadContext,
    ) -> bool {
        self.is_source_result_for(basis)
            && execution.target.engine() == engine
            && original.target.engine() == engine
            && ObservationBounds::new(&original.observed_until, &execution.observed_from).is_some()
    }

    /// The answer comes from the database, or from the server if the question may be about one, and from the member and
    /// process of the original. Only the answer has to know the role of the database, and a node that has none doesn't. If
    /// the server hides its start, the answer had to show when it came in that it's still the same process.
    pub fn follows_local_read(
        &self,
        engine: EngineId,
        authority: ReadAuthority,
        basis: &DiagnosticEvidenceRef,
        original: &NativeReadContext,
        execution: &NativeReadContext,
    ) -> bool {
        self.follows_native_read(engine, basis, original, execution)
            && execution.target == original.target
            && SourceReadExecutionScope::at(authority, SameAs::Run, execution)
                .is_ok_and(|scope| scope.matches_original_context(original))
    }
}

#[cfg(test)]
mod tests;
