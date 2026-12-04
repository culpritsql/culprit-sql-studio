use crate::{
    client::{AdxClient, AdxConfig},
    evidence::AdxReadStore,
    query_assets,
};
use culprit_auth::CredentialResolver;
use culprit_evidence::{
    adapter_registration::{ReadOptions, StoreReadRegistration},
    analytical::read_store::AnalyticalReadStore,
};
use culprit_model::Result;
use std::sync::Arc;

pub const READ: StoreReadRegistration = StoreReadRegistration::new::<AdxConfig>("adx", Some(query_assets::configured));

impl ReadOptions for AdxConfig {
    type Reader = dyn AnalyticalReadStore;

    fn open(self, profile: &str, credentials: &dyn CredentialResolver) -> Result<Arc<Self::Reader>> {
        let credential = credentials.bearer(profile)?;
        let client = Arc::new(AdxClient::new(self, credential)?);
        Ok(Arc::new(AdxReadStore::new(client)?))
    }

    fn archive_fields(self, profile: &str) -> Result<serde_json::Map<String, serde_json::Value>> {
        self.destination_id()?;
        Ok([
            ("endpoint".into(), self.endpoint.into()),
            ("database".into(), self.database.into()),
            ("authentication".into(), serde_json::json!({"name": profile, "tenant": null})),
        ]
        .into_iter()
        .collect())
    }
}
