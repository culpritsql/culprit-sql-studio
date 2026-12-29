//! ClickHouse write registration. Credentials are fetched when the sink is opened.

mod options;
pub use options::WriteOptions;

use crate::{
    READ,
    catalog::SchemaCatalog,
    client::{ClickHouseConfig, Credentials},
    deployment::{DeploymentAssets, TableLayout},
    ingestion::{ClickHouseIngestor, WritePolicy},
    sink::ClickHouseStore,
};
use culprit_auth::CredentialResolver;

use culprit_evidence::analytical::write_store::{OpenedStore, StoreDeployment, StoreWriteProvider};
use culprit_evidence::{
    analytical::indexes::ProjectionIndexWriter, delivery::object_store::transport::ObjectTransport,
};
use culprit_model::Result;
use std::sync::Arc;

pub const WRITE: WriteRegistration = WriteRegistration;

pub struct WriteRegistration;

impl StoreWriteProvider for WriteRegistration {
    fn name(&self) -> &'static str {
        READ.name()
    }
    fn deployment_assets(&self, replicated: bool) -> Result<StoreDeployment> {
        let layout = if replicated { TableLayout::Replicated } else { TableLayout::SingleNode };
        let assets = self.deployment(layout)?;
        StoreDeployment::from_assets(&assets, assets.script())
    }
}

impl WriteRegistration {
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

impl culprit_evidence::analytical::write_store::StoreWriteDestination for WriteDestination {
    fn store(&self) -> &'static str {
        "ClickHouse"
    }

    fn destination(&self) -> &str {
        &self.id
    }

    fn schema_digest(&self) -> &str {
        self.catalog.digest()
    }

    /// Inserts are synchronous, so the answer to one comes when its rows can be read. Only a replica that is behind lacks
    /// them for a moment.
    fn visibility_expected_ms(&self) -> Option<u32> {
        Some(0)
    }

    fn open(self: Box<Self>) -> Result<OpenedStore> {
        let credential = self.credentials.password(&self.profile)?;
        let ingestion = Arc::new(ClickHouseIngestor::new(
            self.query,
            Credentials::new(credential.username, credential.password)?,
            self.policy,
        )?);
        let query = ingestion.query_transport();
        Ok(OpenedStore {
            store: Arc::new(ClickHouseStore::new(query, ingestion)?),
            indexes: ProjectionIndexWriter::new(self.validation),
        })
    }
}
