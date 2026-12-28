//! Read-only warehouse configuration and registered adapter selection.
mod catalog;
mod config;
mod selection;

pub(crate) use culprit_protocol::saved_report::Companion;
pub use culprit_protocol::saved_report::{RetainedBaseline, RetainedDefinition};
pub use selection::{CompanionBinding, CompanionReadPlan, DefinitionRead, ReadPlan};
pub mod recovery;
pub mod stores;

pub use catalog::{Admission, Analysis, ArchivedReport};
pub use config::{EvidenceConfig, EvidenceStoreConfig};
pub use recovery::EvidenceRecoveryProvider;
pub use stores::EvidenceStoreProvider;

use culprit_auth::{CredentialProfileProvider, CredentialProfileRegistry, CredentialResolver};
use culprit_evidence::analytical::query_helpers::{QueryHelperAssets, QueryHelperBinding};
use culprit_evidence::analytical::{evidence::EvidenceReader, indexes::ProjectionIndexes};
use culprit_evidence::delivery::{contract::Contract, object_store::transport::ObjectReadTransport};
use culprit_model::{Error, Result, Roster, StoreKind, error_detail::DeliveryProblem};
use culprit_protocol::WarehouseReplay;
use serde_json::Value;
use std::sync::Arc;

/// The host selects a replay implementation and the read-only store and recovery registrations.
pub struct EvidenceRuntime<A> {
    roster: Arc<Roster>,
    replay: A,
    recovery: recovery::RecoveryRegistry,
    stores: stores::StoreRegistry,
    credentials: Option<Arc<dyn CredentialResolver>>,
    credential_providers: CredentialProfileRegistry,
}

impl<A: WarehouseReplay<EvidenceReader, Arc<dyn ObjectReadTransport>, Contract>> EvidenceRuntime<A> {
    pub fn new(
        roster: Arc<Roster>,
        replay: A,
        stores: stores::StoreRegistry,
        recovery: recovery::RecoveryRegistry,
    ) -> Self {
        Self {
            roster,
            replay,
            recovery,
            stores,
            credentials: None,
            credential_providers: CredentialProfileRegistry::default(),
        }
    }

    pub fn empty(roster: Arc<Roster>, replay: A) -> Self {
        Self {
            roster,
            replay,
            recovery: Default::default(),
            stores: Default::default(),
            credentials: None,
            credential_providers: CredentialProfileRegistry::default(),
        }
    }

    pub fn with_credentials(mut self, credentials: Arc<dyn CredentialResolver>) -> Self {
        self.credentials = Some(credentials);
        self
    }

    pub fn with_credential_providers(mut self, providers: CredentialProfileRegistry) -> Self {
        self.credential_providers = providers;
        self
    }

    pub fn with_credential_provider(mut self, provider: Arc<dyn CredentialProfileProvider>) -> Result<Self> {
        self.credential_providers.register(provider)?;
        Ok(self)
    }

    pub fn with_recovery_provider(mut self, provider: Arc<dyn EvidenceRecoveryProvider>) -> Result<Self> {
        self.recovery.register(provider)?;
        Ok(self)
    }

    pub fn with_evidence_store_provider(mut self, provider: Arc<dyn EvidenceStoreProvider>) -> Result<Self> {
        self.stores.register(provider)?;
        Ok(self)
    }

    pub fn query_assets(&self, config: &EvidenceConfig, binding: QueryHelperBinding) -> Result<QueryHelperAssets> {
        let store = self.stores.provider(&config.warehouse.provider)?;
        let build = store.query_assets().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
        build(binding)
    }

    pub fn archive_settings(&self, config: &EvidenceConfig) -> Result<(Value, Value)> {
        let store = &config.warehouse;
        let recovery = &config.recovery;
        recovery.validate()?;
        let warehouse = self.stores.provider(&store.provider)?.archive_settings(&store.options, &store.credential)?;
        let recovery = self
            .recovery
            .provider(&recovery.provider)?
            .archive_settings(&recovery.options.to_json_value(), &recovery.credential)?;
        Ok((warehouse, recovery))
    }

    pub fn evidence(&self, config: &EvidenceConfig) -> Result<A::Service> {
        let credentials: Arc<dyn CredentialResolver> = match &self.credentials {
            Some(credentials) => credentials.clone(),
            None => Arc::new(config.credentials(&self.credential_providers)?),
        };
        self.evidence_with_credentials(config, credentials)
    }

    pub fn evidence_with_credentials(
        &self,
        config: &EvidenceConfig,
        credentials: Arc<dyn CredentialResolver>,
    ) -> Result<A::Service> {
        let recovery = self.recovery.configure(&config.recovery, credentials.as_ref())?;
        let store = self.stores.configure(&config.warehouse, credentials.as_ref())?;
        let contract = Contract::new(
            config.pipeline.clone(),
            config.shard.clone(),
            store.destination().into(),
            store.catalog().digest().into(),
        )?;
        let reader = EvidenceReader::new(store, Arc::new(ProjectionIndexes::new(recovery.clone())));
        Ok(self.replay.bind(self.roster.clone(), reader, recovery, contract))
    }
}

fn invalid() -> Error {
    DeliveryProblem::InvalidContract.error()
}

fn store_kind(name: &str) -> Result<StoreKind> {
    if !crate::recovery_config::valid_provider_name(name) {
        return Err(invalid());
    }
    StoreKind::parse(name).map_err(|_| invalid())
}
