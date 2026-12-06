use super::WRITE;
use crate::{client::ClickHouseConfig, ingestion::WritePolicy};
use culprit_auth::CredentialResolver;
use culprit_evidence::{
    analytical::write_store::{StoreWriteDestination, StoreWriteOptions},
    delivery::object_store::transport::ObjectTransport,
};
use culprit_model::Result;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteOptions {
    pub query: ClickHouseConfig,
    pub credential: String,
    #[serde(default)]
    pub write: WritePolicy,
}

impl StoreWriteOptions for WriteOptions {
    fn configure_target(
        &self,
        credentials: Arc<dyn CredentialResolver>,
        validation: Arc<dyn ObjectTransport>,
    ) -> Result<Box<dyn StoreWriteDestination>> {
        Ok(Box::new(WRITE.configure(&self.query, &self.credential, self.write, credentials, validation)?))
    }
}
