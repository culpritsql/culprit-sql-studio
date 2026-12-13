//! A source read is a new acquisition. Its focused source scope includes the question key,
//! so neither the original capture nor the original scope can be the result's receipt.
use crate::{DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext};
use culprit_model::{EngineId, ObservationBounds};

/// Shared input for a native answer. The host authenticates the two exports and coverage.
/// Each answer still proves its own native scope, timing and participant on construction and replay.
pub struct SnapshotReceipts {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: culprit_model::SourceState,
}

impl DiagnosticCaptureRef {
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

    /// Use the original local member and process. Only this read must know its current database role.
    pub fn follows_local_read(
        &self,
        engine: EngineId,
        basis: &DiagnosticEvidenceRef,
        original: &NativeReadContext,
        execution: &NativeReadContext,
    ) -> bool {
        self.follows_native_read(engine, basis, original, execution)
            && execution.database_writable.is_some()
            && execution.same_local_database_owner(original)
    }
}
