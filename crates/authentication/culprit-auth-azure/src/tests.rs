use super::{
    Audience, AzureCredential, AzureProfile, AzureProfileProvider, FAILURE_BACKOFF, IdentityConfig, IdentityEndpoint,
    MAX_CONFIGURATION_BYTES, PROFILE_KIND, endpoint, parse_token, test_engine,
};
use culprit_model::{ErrorCode, Result};
use endpoint::{IdentityReply, IdentityRequest};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::Instant;

struct Script {
    replies: Mutex<VecDeque<Result<IdentityReply>>>,
    requests: Mutex<Vec<(String, Option<culprit_model::Secret>)>>,
}
impl Script {
    fn new(replies: Vec<Result<IdentityReply>>) -> Arc<Self> {
        Arc::new(Self { replies: Mutex::new(replies.into()), requests: Mutex::new(Vec::new()) })
    }
}
#[async_trait::async_trait]
impl IdentityEndpoint for Script {
    async fn request(&self, request: IdentityRequest) -> Result<IdentityReply> {
        let assertion = match request.config {
            IdentityConfig::WorkloadIdentity { token_file, .. } => Some(endpoint::read_assertion(&token_file)?),
            IdentityConfig::ManagedIdentity { .. } => None,
        };
        self.requests.lock().unwrap().push((request.audience.resource().into(), assertion));
        self.replies.lock().unwrap().pop_front().expect("unexpected identity request")
    }
}
fn reply(token: &str, lifetime: u64) -> Result<IdentityReply> {
    Ok(IdentityReply::from_json(
        200,
        serde_json::json!({"access_token":token,"token_type":"Bearer","expires_in":lifetime}),
    ))
}
fn workload(path: &std::path::Path) -> IdentityConfig {
    IdentityConfig::WorkloadIdentity {
        tenant_id: "00000000-0000-0000-0000-000000000001".into(),
        client_id: "00000000-0000-0000-0000-000000000002".into(),
        token_file: path.into(),
    }
}

#[tokio::test(start_paused = true)]
async fn token_refresh_reopens_rotated_assertions_and_keeps_audience_caches_separate() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("token");
    std::fs::write(&path, "projected-assertion-one").unwrap();
    let endpoint =
        Script::new(vec![reply("sql-token-one", 100), reply("storage-token", 100), reply("sql-token-two", 100)]);
    let credential = AzureCredential::with_endpoint(workload(&path), endpoint.clone()).unwrap();
    let sql = Audience::database(test_engine("mssql")).unwrap();
    let (a, b) = tokio::join!(credential.token(&sql), credential.token(&sql));
    assert!(a.unwrap().expose_secret() == "sql-token-one", "credential did not match the fixture");
    assert!(b.unwrap().expose_secret() == "sql-token-one", "credential did not match the fixture");
    assert_eq!(endpoint.requests.lock().unwrap().len(), 1);
    assert!(
        credential.token(&Audience::storage()).await.unwrap().expose_secret() == "storage-token",
        "credential did not match the fixture"
    );
    let replacement = directory.path().join("replacement");
    std::fs::write(&replacement, "projected-assertion-two").unwrap();
    std::fs::rename(&replacement, &path).unwrap();
    tokio::time::advance(Duration::from_secs(81)).await;
    assert!(
        credential.token(&sql).await.unwrap().expose_secret() == "sql-token-two",
        "credential did not match the fixture"
    );
    let requests = endpoint.requests.lock().unwrap();
    assert_eq!(requests[0].0, sql.resource());
    assert!(
        requests[0].1.as_ref().unwrap().expose_secret() == "projected-assertion-one",
        "credential did not match the fixture"
    );
    assert_eq!(requests[1].0, Audience::storage().resource());
    assert_eq!(requests[2].0, sql.resource());
    assert!(
        requests[2].1.as_ref().unwrap().expose_secret() == "projected-assertion-two",
        "credential did not match the fixture"
    );
}

#[tokio::test(start_paused = true)]
async fn identity_errors_are_bounded_sanitized_and_retried_after_backoff_without_other_credentials() {
    let endpoint = Script::new(vec![
        Ok(IdentityReply::from_json(401, serde_json::json!({"error_description":"private-assertion-canary"}))),
        reply("refreshed-token", 100),
    ]);
    let credential =
        AzureCredential::with_endpoint(IdentityConfig::ManagedIdentity { client_id: None }, endpoint.clone()).unwrap();
    for _ in 0..4 {
        let error = credential.token(&Audience::storage()).await.err().expect("credential refused");
        assert_eq!(error.code, ErrorCode::AuthFailed);
        assert!(!error.message.contains("private-assertion-canary"));
    }
    assert_eq!(endpoint.requests.lock().unwrap().len(), 1);
    tokio::time::advance(FAILURE_BACKOFF).await;
    assert!(
        credential.token(&Audience::storage()).await.unwrap().expose_secret() == "refreshed-token",
        "credential did not match the fixture"
    );
    assert_eq!(endpoint.requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn hostile_database_hosts_are_rejected_before_any_identity_request() {
    let endpoint = Script::new(vec![]);
    let credential =
        AzureCredential::with_endpoint(IdentityConfig::ManagedIdentity { client_id: None }, endpoint.clone()).unwrap();
    let error = credential
        .database_token(test_engine("mssql"), "database.windows.net.attacker.example")
        .await
        .err()
        .expect("credential refused");
    assert_eq!(error.code, ErrorCode::PermissionDenied);
    assert!(endpoint.requests.lock().unwrap().is_empty());
}

#[test]
fn invalid_identity_configuration_and_incomplete_token_replies_are_not_accepted() {
    assert!(AzureCredential::new(workload(std::path::Path::new("relative-token"))).is_err());
    assert!(AzureCredential::new(IdentityConfig::ManagedIdentity { client_id: Some("not-a-guid".into()) }).is_err());
    for json in [
        serde_json::json!({"access_token":"token","token_type":"Bearer","expires_in":100,"expires_on":"1"}),
        serde_json::json!({"access_token":"token","expires_in":100}),
        serde_json::json!({"access_token":"token","token_type":"Bearer","expires_in":0}),
        serde_json::json!({"access_token":"token\r\nsecret","token_type":"Bearer","expires_in":100}),
        serde_json::json!({"access_token":"token","token_type":"Bearer","expires_in":100,"resource":"https://database.windows.net/"}),
    ] {
        assert!(parse_token(IdentityReply::from_json(200, json), &Audience::storage(), Instant::now()).is_err());
    }
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("token");
    for content in [vec![b'x'; 32769], vec![0xff], b"\n\t ".to_vec()] {
        std::fs::write(&path, content).unwrap();
        assert!(endpoint::read_assertion(&path).is_err());
    }
}

#[test]
fn identity_configuration_files_are_bounded_and_do_not_expose_bad_contents() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("identity.json");
    std::fs::write(&path, r#"{"kind":"managed-identity","client_id":null}"#).unwrap();
    assert!(AzureCredential::from_file(&path).is_ok());
    for content in
        [b"{\"private-config-canary\":true}".to_vec(), vec![b'x'; MAX_CONFIGURATION_BYTES as usize + 1], vec![0xff]]
    {
        std::fs::write(&path, content).unwrap();
        let error = AzureCredential::from_file(&path).err().unwrap();
        assert!(!error.message.contains("private-config-canary"));
    }
}

#[tokio::test]
async fn bearer_interface_rejects_untrusted_resources_before_acquiring_any_token() {
    let endpoint = Script::new(vec![]);
    let credential =
        AzureCredential::with_endpoint(IdentityConfig::ManagedIdentity { client_id: None }, endpoint.clone()).unwrap();
    for resource in [
        "https://attacker.example",
        "http://x.kusto.windows.net",
        "https://x.kusto.windows.net/path",
        "https://x.kusto.windows.net@attacker.example",
        "https://storage.azure.com/?token=private-canary",
    ] {
        let error = culprit_auth::BearerTokenProvider::bearer_token(&credential, resource)
            .await
            .err()
            .expect("credential refused");
        assert!(!error.message.contains("private-canary"));
    }
    assert!(endpoint.requests.lock().unwrap().is_empty());
}

#[test]
fn azure_profile_provider_declares_capabilities_and_validates_schema() {
    use culprit_auth::{ConfiguredCredentials, CredentialProfile, CredentialProfileRegistry, CredentialResolver};
    use std::collections::BTreeMap;

    let mut registry = CredentialProfileRegistry::default();
    registry.register(Arc::new(AzureProfileProvider)).unwrap();

    let profiles = BTreeMap::from([(
        "azure-main".into(),
        AzureProfile::new(IdentityConfig::ManagedIdentity { client_id: None }).into_profile(),
    )]);
    let configured = ConfiguredCredentials::with_providers(&profiles, &registry).unwrap();
    assert_eq!(configured.owner_kind("azure-main").unwrap(), PROFILE_KIND);
    assert!(configured.bearer("azure-main").is_ok());
    assert!(configured.database("azure-main").is_ok());
    assert!(configured.access_keys("azure-main").is_err());
    assert!(configured.validate_password("azure-main").is_err());
    assert!(configured.validate_secret("azure-main").is_err());

    let bad_client_id = BTreeMap::from([(
        "bad".into(),
        AzureProfile::new(IdentityConfig::ManagedIdentity { client_id: Some("not-a-guid".into()) }).into_profile(),
    )]);
    assert!(ConfiguredCredentials::with_providers(&bad_client_id, &registry).is_err());

    let unknown_field: CredentialProfile = serde_json::from_value(
        serde_json::json!({"kind": "azure", "identity": {"kind": "managed-identity"}, "extra": 1}),
    )
    .unwrap();
    let with_extra = BTreeMap::from([("bad".into(), unknown_field)]);
    assert!(ConfiguredCredentials::with_providers(&with_extra, &registry).is_err());
}
