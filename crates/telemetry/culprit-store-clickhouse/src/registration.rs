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
        // `ClickHouseConfig` holds only public endpoint/database options; the login lives in the credential profile,
        // which `archive_fields` never resolves. `WarehouseEndpoint::Clickhouse` requires a non-empty `username` field.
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

#[cfg(test)]
mod tests {
    use super::READ;
    use serde_json::json;

    #[test]
    fn public_archive_settings_preserve_warehouse_endpoint_contract_without_resolving_credentials() {
        let settings = READ
            .archive_settings(
                &json!({"endpoint": "https://warehouse.example:8443", "database": "telemetry"}),
                "ch_read",
            )
            .unwrap();
        assert_eq!(
            settings,
            json!({
                "kind": "clickhouse",
                "endpoint": "https://warehouse.example:8443",
                "database": "telemetry",
                "username": "reader",
                "credential_name": "ch_read",
            })
        );
        assert!(
            READ.archive_settings(&json!({"endpoint": "http://remote.example", "database": "telemetry"}), "ch_read")
                .is_err()
        );
    }
}
