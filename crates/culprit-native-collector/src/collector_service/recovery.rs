//! Recovery selection is independent of warehouse selection. Native providers own configuration and authentication.
use crate::collector::delivery::{
    diagnostic_recovery::{load_diagnostic_checkpoint, load_diagnostic_input},
    recovery::{RecoveryStore, is_unusable},
};
use crate::collector::outbox::Outbox;
use culprit_admission::recovery_config::{RecoveryConfig, valid_provider_name};
use culprit_auth::CredentialResolver;
use culprit_core::evidence::NativeRange;
use culprit_core::evidence::RangeManifest;
use culprit_core::telemetry::BuiltinCaptureFiles;
use culprit_evidence::delivery::heads::DiagnosticHead;
use culprit_evidence::delivery::object_store::provider::{RecoveryProvider, RecoveryTarget};
use culprit_model::{error::Result, error_detail::DeliveryProblem};
use culprit_protocol::{DiagnosisRefusal, DiagnosticCapturePolicy, DiagnosticRestore};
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

pub(super) struct OutboxDiagnosticRestore<'a>(pub &'a mut Outbox);

#[async_trait::async_trait]
impl<'store> DiagnosticRestore<dyn RecoveryStore<NativeRange> + 'store, DiagnosticHead, RangeManifest>
    for OutboxDiagnosticRestore<'_>
{
    fn recovery_store_id(&self) -> Option<&str> {
        self.0.recovery_store_id()
    }

    async fn restore_head(
        &mut self,
        store: &(dyn RecoveryStore<NativeRange> + 'store),
        head: &DiagnosticHead,
    ) -> Result<()> {
        match load_diagnostic_checkpoint(store, head).await {
            Ok(checkpoint) => self.0.restore_diagnostics(checkpoint).await,
            // The next diagnosis of this database starts a new history, and every other database keeps its own.
            Err(error) if is_unusable(&error) => {
                self.0.refused_diagnosis(&head.controller_key, &head.target, DiagnosisRefusal::HistoryMissing);
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    async fn restore_original(
        &mut self,
        store: &(dyn RecoveryStore<NativeRange> + 'store),
        manifest: &RangeManifest,
    ) -> Result<()> {
        if BuiltinCaptureFiles::eligible_manifest(
            &manifest.source,
            manifest.investigation.as_ref(),
            &manifest.reference_coverage,
        )? {
            let connection = manifest.source.logical_source_id()?;
            let restored = match load_diagnostic_input(store, &manifest.range_id).await {
                Ok(input) => self.0.restore_diagnostic_input(&connection, input, store).await,
                Err(error) => Err(error),
            };
            match restored {
                Err(error) if is_unusable(&error) => {
                    self.0.refused_diagnosis(&connection, &manifest.source.target, DiagnosisRefusal::HistoryMissing);
                }
                restored => restored?,
            }
        }
        Ok(())
    }
}
