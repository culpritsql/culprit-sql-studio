//! Bind file-backed recovery to the admitted native manifest and diagnostic policy.
use super::diagnostic_recovery;
use async_trait::async_trait;
use culprit_collector::delivery::recovery::RecoveryStore;
use culprit_collector_host::file_store::{self, RecoveryPolicy};
use culprit_core::evidence::{NativeRange, RangeManifest, diagnostic_completion, settled_diagnostic_parent};
use culprit_core::telemetry::diagnostic_custody::eligible_manifest;
use culprit_evidence::delivery::{heads::DiagnosticCompletion, originals::OriginalHistoryPointer};
use culprit_model::Result;
use culprit_protocol::DiagnosticCaptureRef;

pub use file_store::FileOwnership;
pub type FileRecoveryStore = file_store::FileRecoveryStore<NativeRecovery>;
pub struct NativeRecovery;

#[async_trait]
impl RecoveryPolicy for NativeRecovery {
    type Domain = NativeRange;

    fn eligible(manifest: &RangeManifest) -> Result<bool> {
        eligible_manifest(&manifest.source, manifest.investigation.as_ref(), &manifest.reference_coverage)
    }

    fn settled_parent(manifest: &RangeManifest) -> Option<&DiagnosticCaptureRef> {
        settled_diagnostic_parent(&manifest.source)
    }

    fn completion(manifest: &RangeManifest) -> Option<DiagnosticCompletion<'_>> {
        diagnostic_completion(&manifest.source)
    }

    fn validate_pending_input(
        manifest: &RangeManifest,
        input: &DiagnosticCaptureRef,
        controller_version: u32,
    ) -> Result<()> {
        diagnostic_recovery::validate_pending_input(manifest, input, controller_version)
    }

    async fn validate_staged(
        store: &dyn RecoveryStore<NativeRange>,
        manifest: &RangeManifest,
    ) -> Result<Vec<OriginalHistoryPointer>> {
        diagnostic_recovery::validate_staged(store, manifest).await
    }
}
