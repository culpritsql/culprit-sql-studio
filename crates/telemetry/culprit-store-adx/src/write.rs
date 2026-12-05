//! ADX write registration. The host supplies independent query, ingestion and recovery credentials.
use culprit_collector::analytical::sink::{NativePublicationDomain, NativeRecoveryRead};

use crate::{
    READ,
    catalog::SchemaCatalog,
    client::{AdxClient, AdxConfig, QueryTransport},
    deployment::DeploymentAssets,
    ingestion::IngestionTransport,
    queued::QueuedDispatcher,
    ready::ReadyDispatcher,
    sink,
};
use culprit_auth::BearerTokenProvider;
use culprit_collector::{analytical::sink::AnalyticalSink, delivery::driver::DeliveryPolicy};

use culprit_evidence::delivery::{contract::Contract, object_store::transport::ObjectTransport};
use culprit_model::Result;
use std::{path::Path, sync::Arc};

// Allow the default five-minute ADX batching window before emitting another physical attempt.
const VISIBILITY_TIMEOUT_MS: u32 = 6 * 60_000;

pub const WRITE: WriteRegistration = WriteRegistration;

pub struct WriteRegistration;

pub enum Staging<'a> {
    Queued { endpoint: Option<&'a str>, credential: Arc<dyn BearerTokenProvider> },
    EventGrid { ready: Arc<dyn ObjectTransport>, access_scope: String },
}

impl WriteRegistration {
    pub fn name(&self) -> &'static str {
        READ.name()
    }

    pub fn configure(
        &self,
        query: &AdxConfig,
        credential: Arc<dyn BearerTokenProvider>,
        staging: Staging<'_>,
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
}

impl WriteDestination {
    pub fn destination(&self) -> &str {
        self.query.destination()
    }

    pub fn schema_digest(&self) -> &str {
        self.catalog.digest()
    }

    pub fn delivery_policy(&self) -> DeliveryPolicy {
        DeliveryPolicy { visibility_timeout_ms: Some(VISIBILITY_TIMEOUT_MS), ..DeliveryPolicy::default() }
    }

    pub fn staging_scope(&self) -> Option<&str> {
        self.staging_scope.as_deref()
    }

    pub fn open(
        self,
        contract: Contract,
        recovery: Arc<NativeRecoveryRead>,
        scratch: &Path,
        publication: Arc<NativePublicationDomain>,
    ) -> Result<AnalyticalSink> {
        sink::new_in(contract, recovery, self.validation, self.ingestion, self.query, scratch, publication)
    }
}
