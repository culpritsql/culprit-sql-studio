use crate::{
    client::{ClickHouseClient, ClickHouseConfig},
    evidence::ClickHouseReadStore,
    query_assets,
};
use culprit_auth::CredentialResolver;
use culprit_evidence::{
    adapter_registration::{ReadOptions, StoreReadRegistration},
    analytical::read_store::AnalyticalReadStore,
};
use culprit_model::Result;
use std::sync::Arc;

pub const READ: StoreReadRegistration =
    StoreReadRegistration::new::<ClickHouseConfig>("clickhouse", Some(query_assets::configured));

impl ReadOptions for ClickHouseConfig {
    type Reader = dyn AnalyticalReadStore;

    fn open(self, profile: &str, credentials: &dyn CredentialResolver) -> Result<Arc<Self::Reader>> {
        let password = credentials.password(profile)?;
        let credential = crate::client::Credentials::new(password.username, password.password)?;
        let client = Arc::new(ClickHouseClient::new(self, credential)?);
        Ok(Arc::new(ClickHouseReadStore::new(client)?))
    }

    fn archive_fields(self, profile: &str) -> Result<serde_json::Map<String, serde_json::Value>> {
        self.destination_id()?;
        Ok([
            ("endpoint".into(), self.endpoint.into()),
            ("database".into(), self.database.into()),
            ("username".into(), "reader".into()),
            ("credential_name".into(), profile.into()),
        ]
        .into_iter()
        .collect())
    }
}
