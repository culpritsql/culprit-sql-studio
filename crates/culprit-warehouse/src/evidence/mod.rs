//! Read-only warehouse configuration and registered adapter selection.
mod catalog;
mod config;
mod recovery;
pub mod stores;

pub use catalog::Analysis;
pub use config::{EvidenceConfig, EvidenceStoreConfig};
pub use recovery::EvidenceRecoveryProvider;
pub use stores::EvidenceStoreProvider;

use culprit_auth::{CommandRunner, CredentialResolver};
use culprit_evidence::analytical::query_helpers::{QueryHelperAssets, QueryHelperBinding};
use culprit_evidence::analytical::{evidence::EvidenceReader, indexes::ProjectionIndexes};
use culprit_evidence::delivery::{contract::Contract, object_store::transport::ObjectReadTransport};
use culprit_model::{Error, Result, StoreKind, error_detail::DeliveryProblem};
use culprit_protocol::WarehouseProjection;
use serde_json::Value;
use std::sync::Arc;

/// One configured read-only store, its recovery namespace and the host's native projection.
pub struct EvidenceBackend<P: WarehouseProjection> {
    pub contract: Contract,
    pub recovery: Arc<dyn ObjectReadTransport>,
    pub reader: EvidenceReader,
    pub projection: Arc<P>,
}

#[derive(Default)]
pub struct ReadOnlyStores {
    recovery: recovery::RecoveryRegistry,
    stores: stores::StoreRegistry,
    credentials: Option<Arc<dyn CredentialResolver>>,
    aws_runner: Option<Arc<dyn CommandRunner>>,
}

impl ReadOnlyStores {
    pub fn new(stores: stores::StoreRegistry) -> Self {
        Self { recovery: recovery::RecoveryRegistry::builtins(), stores, ..Self::default() }
    }

    pub fn with_credentials(mut self, credentials: Arc<dyn CredentialResolver>) -> Self {
        self.credentials = Some(credentials);
        self
    }

    pub fn with_aws_command_runner(mut self, runner: Arc<dyn CommandRunner>) -> Self {
        self.aws_runner = Some(runner);
        self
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
        let warehouse = self.stores.provider(&store.provider)?.archive_settings(&store.options, &store.credential)?;
        let recovery =
            self.recovery.provider(&recovery.provider)?.archive_settings(&recovery.options, &recovery.credential)?;
        Ok((warehouse, recovery))
    }

    pub fn open<P: WarehouseProjection>(
        &self,
        config: &EvidenceConfig,
        projection: Arc<P>,
    ) -> Result<EvidenceBackend<P>> {
        let credentials: Arc<dyn CredentialResolver> = match &self.credentials {
            Some(credentials) => credentials.clone(),
            None => Arc::new(config.credentials(self.aws_runner.clone())?),
        };
        self.open_with(config, credentials, projection)
    }

    pub fn open_with<P: WarehouseProjection>(
        &self,
        config: &EvidenceConfig,
        credentials: Arc<dyn CredentialResolver>,
        projection: Arc<P>,
    ) -> Result<EvidenceBackend<P>> {
        let recovery = self.recovery.configure(&config.recovery, credentials.as_ref())?;
        let store = self.stores.configure(&config.warehouse, credentials.as_ref())?;
        let contract = Contract::new(
            config.pipeline.clone(),
            config.shard.clone(),
            store.destination().into(),
            store.catalog().digest().into(),
        )?;
        let reader = EvidenceReader::new(store, Arc::new(ProjectionIndexes::new(recovery.clone())));
        Ok(EvidenceBackend { contract, recovery, reader, projection })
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
