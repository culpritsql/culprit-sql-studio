//! Native stores register their read-only configuration, metadata and query helper assets.
use super::{EvidenceStoreConfig, invalid, store_kind};
use culprit_auth::CredentialResolver;
pub use culprit_evidence::adapter_registration::EvidenceStoreProvider;
use culprit_evidence::analytical::read_store::AnalyticalReadStore;
use culprit_model::{Result, StoreKind};
use std::{collections::BTreeMap, sync::Arc};

#[derive(Default)]
pub struct StoreRegistry(BTreeMap<StoreKind, Arc<dyn EvidenceStoreProvider>>);

impl StoreRegistry {
    pub fn register(&mut self, provider: Arc<dyn EvidenceStoreProvider>) -> Result<()> {
        let kind = store_kind(provider.name())?;
        if self.0.contains_key(&kind) {
            return Err(invalid());
        }
        self.0.insert(kind, provider);
        Ok(())
    }

    pub(super) fn provider(&self, name: &str) -> Result<&dyn EvidenceStoreProvider> {
        self.0.get(&store_kind(name)?).map(Arc::as_ref).ok_or_else(invalid)
    }

    pub fn kinds(&self) -> Vec<&str> {
        self.0.keys().map(StoreKind::as_str).collect()
    }

    pub fn configure(
        &self,
        target: &EvidenceStoreConfig,
        credentials: &dyn CredentialResolver,
    ) -> Result<Arc<dyn AnalyticalReadStore>> {
        self.provider(&target.provider)?.configure(&target.options, &target.credential, credentials)
    }
}
