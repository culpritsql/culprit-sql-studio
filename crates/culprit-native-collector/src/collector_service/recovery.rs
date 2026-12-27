//! Recovery selection is independent of warehouse selection. Native providers own configuration and authentication.
use crate::collector::delivery::{
    diagnostic_recovery::{load_diagnostic_checkpoint, load_diagnostic_input},
    recovery::{RecoveryStore, is_unusable},
};
use crate::collector::outbox::{EvidenceRead, Outbox};
use culprit_admission::recovery_config::{RecoveryConfig, valid_provider_name};
use culprit_auth::CredentialResolver;
use culprit_core::evidence::NativeRange;
use culprit_core::evidence::RangeManifest;
use culprit_core::telemetry::BuiltinCaptureFiles;
use culprit_evidence::delivery::heads::{DiagnosticHead, capture_reference};
use culprit_evidence::delivery::object_store::provider::{RecoveryProvider, RecoveryTarget};
use culprit_model::{error::Result, error_detail::DeliveryProblem};
use culprit_protocol::{DiagnosisRefusal, DiagnosticCapturePolicy};
use std::{collections::BTreeMap, sync::Arc};

#[derive(Default)]
pub(super) struct RecoveryRegistry(BTreeMap<String, Arc<dyn RecoveryProvider>>);
impl RecoveryRegistry {
    pub fn builtins(providers: Vec<Arc<dyn RecoveryProvider>>) -> Self {
        Self(providers.into_iter().map(|provider| (provider.name().to_string(), provider)).collect())
    }

    pub fn register(&mut self, provider: Arc<dyn RecoveryProvider>) -> Result<()> {
        let name = provider.name();
        if !valid_provider_name(name) || self.0.contains_key(name) {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        self.0.insert(name.to_string(), provider);
        Ok(())
    }
    pub fn configure(&self, config: &RecoveryConfig, credentials: &dyn CredentialResolver) -> Result<RecoveryTarget> {
        config.validate()?;
        self.0.get(&config.provider).ok_or_else(|| DeliveryProblem::InvalidContract.error())?.configure(
            &config.options.to_json_value(),
            &config.credential,
            credentials,
        )
    }
}

pub(super) async fn restore_head(
    outbox: &Outbox,
    store: &dyn RecoveryStore<NativeRange>,
    head: &DiagnosticHead,
) -> Result<()> {
    match load_diagnostic_checkpoint(store, head).await {
        Ok(checkpoint) => outbox.restore_diagnostics(checkpoint).await,
        // The next diagnosis of this database starts a new history, and every other database keeps its own.
        Err(error) if is_unusable(&error) => {
            outbox.refused_diagnosis(&head.controller_key, &head.target, DiagnosisRefusal::HistoryMissing);
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// Whether nothing of this sample has to come back. A copy of what the queue still holds would only take room from it.
pub(super) async fn holds_original(outbox: &Outbox, manifest: &RangeManifest) -> Result<bool> {
    let eligible = BuiltinCaptureFiles::eligible_manifest(
        &manifest.source,
        manifest.investigation.as_ref(),
        &manifest.reference_coverage,
    )?;
    Ok(!eligible || outbox.holds_diagnostic_input(&capture_reference(manifest)?).await?)
}

pub(super) async fn restore_original(
    outbox: &Outbox,
    store: &dyn RecoveryStore<NativeRange>,
    manifest: &RangeManifest,
) -> Result<()> {
    if holds_original(outbox, manifest).await? {
        return Ok(());
    }
    let connection = manifest.source.logical_source_id()?;
    let restored = match load_diagnostic_input(store, &manifest.range_id).await {
        Ok(input) => outbox.restore_diagnostic_input(&connection, input, store).await,
        Err(error) => Err(error),
    };
    match restored {
        Err(error) if is_unusable(&error) => {
            let connection_name = manifest.source.target.name();
            let capture = &manifest.capture;
            outbox.unusable(
                EvidenceRead { operation: "restore", connection: connection_name, capture, row: None },
                &error,
            );
            outbox.refused_diagnosis(&connection, &manifest.source.target, DiagnosisRefusal::HistoryMissing);
            Ok(())
        }
        restored => restored,
    }
}
