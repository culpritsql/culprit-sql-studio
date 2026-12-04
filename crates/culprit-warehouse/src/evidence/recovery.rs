//! Register recovery readers without installing a write or collector capability.
use super::{invalid, store_kind};
use crate::recovery_config::RecoveryConfig;
use culprit_auth::CredentialResolver;
pub use culprit_evidence::adapter_registration::EvidenceRecoveryProvider;
use culprit_evidence::delivery::object_store::transport::ObjectReadTransport;
use culprit_model::{Result, StoreKind};
use std::{collections::BTreeMap, sync::Arc};

#[derive(Default)]
pub(super) struct RecoveryRegistry(BTreeMap<StoreKind, Arc<dyn EvidenceRecoveryProvider>>);

impl RecoveryRegistry {
    pub fn builtins() -> Self {
        let providers: Vec<Arc<dyn EvidenceRecoveryProvider>> = vec![
            #[cfg(feature = "evidence-azure")]
            Arc::new(culprit_blob_azure::READ),
            #[cfg(feature = "evidence-s3")]
            Arc::new(culprit_blob_s3::READ),
        ];
        let mut registry = Self::default();
        for provider in providers {
            registry.register(provider).expect("built-in recovery kinds are valid and unique");
        }
        registry
    }

    pub fn register(&mut self, provider: Arc<dyn EvidenceRecoveryProvider>) -> Result<()> {
        let kind = store_kind(provider.name())?;
        if self.0.contains_key(&kind) {
            return Err(invalid());
        }
        self.0.insert(kind, provider);
        Ok(())
    }

    pub(super) fn provider(&self, name: &str) -> Result<&dyn EvidenceRecoveryProvider> {
        self.0.get(&store_kind(name)?).map(Arc::as_ref).ok_or_else(invalid)
    }

    pub fn configure(
        &self,
        config: &RecoveryConfig,
        credentials: &dyn CredentialResolver,
    ) -> Result<Arc<dyn ObjectReadTransport>> {
        self.provider(&config.provider)?.configure(&config.options, &config.credential, credentials)
    }
}
