//! ClickHouse write registration. Credentials are fetched when the sink is opened.
use culprit_collector::analytical::sink::{NativePublicationDomain, NativeRecoveryRead};

use crate::{
    READ,
    catalog::SchemaCatalog,
    client::{ClickHouseConfig, Credentials},
    deployment::{DeploymentAssets, TableLayout},
    ingestion::{ClickHouseIngestor, WritePolicy},
    sink,
};
use culprit_auth::CredentialResolver;
use culprit_collector::analytical::sink::AnalyticalSink;

use culprit_evidence::delivery::{contract::Contract, object_store::transport::ObjectTransport};
use culprit_model::Result;
use std::{path::Path, sync::Arc};

pub const WRITE: WriteRegistration = WriteRegistration;

pub struct WriteRegistration;

impl WriteRegistration {
    pub fn name(&self) -> &'static str {
        READ.name()
    }

    pub fn configure(
        &self,
        query: &ClickHouseConfig,
        profile: &str,
        policy: WritePolicy,
        credentials: Arc<dyn CredentialResolver>,
        validation: Arc<dyn ObjectTransport>,
    ) -> Result<WriteDestination> {
        credentials.validate_password(profile)?;
        policy.validate()?;
        Ok(WriteDestination {
            id: query.destination_id()?,
            query: query.clone(),
            profile: profile.into(),
            credentials,
            validation,
            catalog: SchemaCatalog::new()?,
            policy,
        })
    }

    pub fn deployment(&self, layout: TableLayout) -> Result<DeploymentAssets> {
        DeploymentAssets::with_layout(layout)
    }
}

pub struct WriteDestination {
    id: String,
    query: ClickHouseConfig,
    profile: String,
    credentials: Arc<dyn CredentialResolver>,
    validation: Arc<dyn ObjectTransport>,
    catalog: SchemaCatalog,
    policy: WritePolicy,
}

impl WriteDestination {
    pub fn destination(&self) -> &str {
        &self.id
    }

    pub fn schema_digest(&self) -> &str {
        self.catalog.digest()
    }

    pub fn open(
        self,
        contract: Contract,
        recovery: Arc<NativeRecoveryRead>,
        scratch: &Path,
        publication: Arc<NativePublicationDomain>,
    ) -> Result<AnalyticalSink> {
        let credential = self.credentials.password(&self.profile)?;
        let ingestion = Arc::new(ClickHouseIngestor::new(
            self.query,
            Credentials::new(credential.username, credential.password)?,
            self.policy,
        )?);
        let query = ingestion.query_transport();
        sink::new_in(contract, recovery, self.validation, ingestion, query, scratch, publication)
    }
}
