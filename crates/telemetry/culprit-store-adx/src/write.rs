//! ADX write registration. The host supplies independent query, ingestion and recovery credentials.

mod batching;
mod options;
pub use batching::BatchingWindow;
pub use options::{AdxDeliveryConfig, AdxDeliveryTransport, WriteOptions};

use crate::{
    READ,
    catalog::SchemaCatalog,
    client::{AdxClient, AdxConfig, QueryTransport},
    deployment::DeploymentAssets,
    ingestion::IngestionTransport,
    queued::QueuedDispatcher,
    ready::ReadyDispatcher,
    sink::AdxStore,
};
use culprit_auth::BearerTokenProvider;

use culprit_evidence::analytical::write_store::{OpenedStore, StoreDeployment, StoreWriteProvider};
use culprit_evidence::{
    analytical::indexes::ProjectionIndexWriter, delivery::object_store::transport::ObjectTransport,
};
use culprit_model::Result;
use std::sync::Arc;

pub const WRITE: WriteRegistration = WriteRegistration;

pub struct WriteRegistration;

pub enum Staging<'a> {
    Queued { endpoint: Option<&'a str>, credential: Arc<dyn BearerTokenProvider> },
    EventGrid { ready: Arc<dyn ObjectTransport>, access_scope: String },
}

impl StoreWriteProvider for WriteRegistration {
    fn name(&self) -> &'static str {
        READ.name()
    }
    fn deployment_assets(&self, replicated: bool) -> Result<StoreDeployment> {
        if replicated {
            return Err(culprit_model::Error::invalid(culprit_model::t!(
                "delivery.cli.replicated_requires_clickhouse"
            )));
        }
        let assets = self.deployment()?;
        StoreDeployment::from_assets(&assets, assets.script())
    }
}

impl WriteRegistration {
    pub fn configure(
        &self,
        query: &AdxConfig,
        credential: Arc<dyn BearerTokenProvider>,
        staging: Staging<'_>,
        batching: BatchingWindow,
        validation: Arc<dyn ObjectTransport>,
    ) -> Result<WriteDestination> {
        let (ingestion, staging_scope): (Arc<dyn IngestionTransport>, Option<String>) = match staging {
            Staging::Queued { endpoint, credential } => {
                (Arc::new(QueuedDispatcher::new(query, endpoint, credential)?), None)
            }
            Staging::EventGrid { ready, access_scope } => (Arc::new(ReadyDispatcher::new(ready)), Some(access_scope)),
        };
        Ok(WriteDestination {
            query: Arc::new(AdxClient::new(query.clone(), credential)?),
            ingestion,
            validation,
            staging_scope,
            batching,
            catalog: SchemaCatalog::new()?,
        })
    }

    pub fn deployment(&self) -> Result<DeploymentAssets> {
        DeploymentAssets::new()
    }
}

pub struct WriteDestination {
    query: Arc<AdxClient>,
    ingestion: Arc<dyn IngestionTransport>,
    validation: Arc<dyn ObjectTransport>,
    catalog: SchemaCatalog,
    staging_scope: Option<String>,
    batching: BatchingWindow,
}

impl culprit_evidence::analytical::write_store::StoreWriteDestination for WriteDestination {
    fn store(&self) -> &'static str {
        "ADX"
    }

    fn destination(&self) -> &str {
        self.query.destination()
    }

    fn schema_digest(&self) -> &str {
        self.catalog.digest()
    }

    fn visibility_check_ms(&self) -> Option<u32> {
        Some(self.batching.check_ms())
    }

    fn visibility_expected_ms(&self) -> Option<u32> {
        Some(self.batching.expected_ms())
    }

    fn visibility_timeout_ms(&self) -> Option<u32> {
        Some(self.batching.timeout_ms())
    }

    fn staging_scope(&self) -> Option<&str> {
        self.staging_scope.as_deref()
    }

    fn open(self: Box<Self>) -> Result<OpenedStore> {
        Ok(OpenedStore {
            store: Arc::new(AdxStore::new(self.query, self.ingestion)?),
            indexes: ProjectionIndexWriter::new(self.validation),
        })
    }
}
