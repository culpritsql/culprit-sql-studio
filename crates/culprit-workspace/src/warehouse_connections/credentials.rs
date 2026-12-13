//! Exact independently named read credentials. No database token/profile fallback or identity discovery.

use super::*;
use crate::{
    evidence::{EvidenceConfig, EvidenceStoreConfig},
    recovery_config::{RecoveryConfig, RecoveryOptions},
};
use culprit_auth::{
    AccessKeyProvider, BearerTokenProvider, ConfiguredCredentials, CredentialProfile, CredentialResolver,
    DatabaseTokenProvider, PasswordCredential,
};
use culprit_model::Secret;
use culprit_model::{
    error::{Error, ErrorCode, Result},
    error_detail::DeliveryProblem,
};
use serde_json::json;

type AudienceValidator = Arc<dyn Fn(&str) -> Result<()> + Send + Sync>;

struct ScopedAzure {
    validate_audience: AudienceValidator,
    tenant: Option<String>,
}
impl ScopedAzure {
    fn with_validator(validate_audience: AudienceValidator, tenant: Option<String>) -> Self {
        Self { validate_audience, tenant }
    }
    #[cfg(any(feature = "evidence-azure", all(test, feature = "warehouse-adx", feature = "auth-azure")))]
    fn exact_audience(expected: &'static str, tenant: Option<String>) -> Self {
        Self::with_validator(
            Arc::new(move |resource| if resource == expected { Ok(()) } else { Err(invalid()) }),
            tenant,
        )
    }
}
#[async_trait::async_trait]
impl BearerTokenProvider for ScopedAzure {
    async fn bearer_token(&self, resource: &str) -> Result<Secret> {
        (self.validate_audience)(resource)?;
        azure_token(resource, self.tenant.clone()).await
    }
}
#[cfg(feature = "auth-azure")]
async fn azure_token(resource: &str, tenant: Option<String>) -> Result<Secret> {
    let credential = culprit_auth_azure::cli::AzureCliCredential::for_audience(
        crate::credentials::azure_commands(),
        resource.into(),
        tenant,
    )?;
    credential.bearer_token(resource).await
}
#[cfg(not(feature = "auth-azure"))]
async fn azure_token(_: &str, _: Option<String>) -> Result<Secret> {
    Err(DeliveryProblem::UnsupportedSchema.error())
}
#[cfg(feature = "warehouse-adx")]
fn adx_audience_validator(endpoint: String) -> AudienceValidator {
    Arc::new(move |resource| culprit_store_adx::authentication::Audience::kusto(&endpoint, resource).map(|_| ()))
}
#[cfg(not(feature = "warehouse-adx"))]
fn adx_audience_validator(_: String) -> AudienceValidator {
    Arc::new(|_| Err(DeliveryProblem::UnsupportedSchema.error()))
}
#[cfg(feature = "evidence-azure")]
fn blob_bearer(tenant: Option<String>) -> ScopedAzure {
    ScopedAzure::exact_audience(culprit_blob_azure::STORAGE_AUDIENCE, tenant)
}
#[cfg(not(feature = "evidence-azure"))]
fn blob_bearer(tenant: Option<String>) -> ScopedAzure {
    ScopedAzure::with_validator(Arc::new(|_| Err(DeliveryProblem::UnsupportedSchema.error())), tenant)
}
struct PasswordReference {
    profile: String,
    username: String,
    account: String,
}
struct Credentials {
    bearer: BTreeMap<String, Arc<dyn BearerTokenProvider>>,
    cloud: ConfiguredCredentials,
    password_reference: Option<PasswordReference>,
    secrets: Arc<dyn SecretStore>,
}
impl CredentialResolver for Credentials {
    fn bearer(&self, profile: &str) -> Result<Arc<dyn BearerTokenProvider>> {
        self.bearer.get(profile).cloned().ok_or_else(invalid)
    }
    fn access_keys(&self, profile: &str) -> Result<Arc<dyn AccessKeyProvider>> {
        self.cloud.access_keys(profile)
    }
    fn database(&self, _: &str) -> Result<Arc<dyn DatabaseTokenProvider>> {
        Err(invalid())
    }
    fn validate_password(&self, profile: &str) -> Result<()> {
        if self.password_reference.as_ref().is_none_or(|reference| reference.profile != profile) {
            return Err(invalid());
        }
        Ok(())
    }
    fn password(&self, profile: &str) -> Result<PasswordCredential> {
        self.validate_password(profile)?;
        let reference = self.password_reference.as_ref().ok_or_else(invalid)?;
        let password = self.secrets.get(&reference.account)?.ok_or_else(|| {
            Error::new(ErrorCode::AuthFailed, culprit_model::t!("warehouse.connection.password_unavailable"))
        })?;
        Ok(PasswordCredential { username: reference.username.clone(), password })
    }
}
pub(super) fn validate_settings(settings: &WarehouseConnectionSettings) -> Result<()> {
    for label in [&settings.pipeline, &settings.shard] {
        if label.len() > 128 || !culprit_evidence::delivery::contract::bounded_id(label) {
            return Err(invalid());
        }
    }
    let warehouse = match &settings.warehouse {
        WarehouseEndpoint::Adx { endpoint, database, authentication } => {
            azure(authentication)?;
            validate_adx(endpoint, database)?;
            &authentication.name
        }
        WarehouseEndpoint::Clickhouse { endpoint, database, username, credential_name } => {
            profile_name(credential_name)?;
            if username.is_empty() || username.len() > 256 || username.chars().any(char::is_control) {
                return Err(invalid());
            }
            validate_clickhouse(endpoint, database)?;
            credential_name
        }
    };
    let recovery = match &settings.recovery {
        WarehouseRecovery::AzureBlob { account, container, prefix, authentication } => {
            azure(authentication)?;
            validate_blob(account, container, prefix)?;
            &authentication.name
        }
        WarehouseRecovery::S3 { bucket, region, prefix, expected_owner, authentication } => {
            profile_name(&authentication.name)?;
            if authentication.profile.as_ref().is_some_and(|profile| {
                profile.is_empty() || profile.len() > 128 || profile.chars().any(char::is_control)
            }) {
                return Err(invalid());
            }
            validate_s3(bucket, region, prefix, expected_owner)?;
            &authentication.name
        }
    };
    if warehouse == recovery {
        return Err(invalid());
    }
    Ok(())
}
fn azure(profile: &WarehouseAzureProfile) -> Result<()> {
    profile_name(&profile.name)?;
    validate_tenant(profile.tenant.as_deref())
}
#[cfg(feature = "auth-azure")]
fn validate_tenant(tenant: Option<&str>) -> Result<()> {
    if tenant.is_some_and(|tenant| !culprit_auth_azure::is_guid(tenant)) { Err(invalid()) } else { Ok(()) }
}
#[cfg(not(feature = "auth-azure"))]
fn validate_tenant(_: Option<&str>) -> Result<()> {
    Err(DeliveryProblem::UnsupportedSchema.error())
}
#[cfg(feature = "warehouse-adx")]
fn validate_adx(endpoint: &str, database: &str) -> Result<()> {
    culprit_store_adx::client::AdxConfig { endpoint: endpoint.into(), database: database.into() }
        .destination_id()
        .map(|_| ())
}
#[cfg(not(feature = "warehouse-adx"))]
fn validate_adx(_: &str, _: &str) -> Result<()> {
    Err(DeliveryProblem::UnsupportedSchema.error())
}
#[cfg(feature = "warehouse-clickhouse")]
fn validate_clickhouse(endpoint: &str, database: &str) -> Result<()> {
    culprit_store_clickhouse::client::ClickHouseConfig { endpoint: endpoint.into(), database: database.into() }
        .destination_id()
        .map(|_| ())
}
#[cfg(not(feature = "warehouse-clickhouse"))]
fn validate_clickhouse(_: &str, _: &str) -> Result<()> {
    Err(DeliveryProblem::UnsupportedSchema.error())
}
#[cfg(feature = "evidence-azure")]
fn validate_blob(account: &str, container: &str, prefix: &str) -> Result<()> {
    culprit_blob_azure::AzureBlobConfig { account: account.into(), container: container.into(), prefix: prefix.into() }
        .access_scope()
        .map(|_| ())
}
#[cfg(not(feature = "evidence-azure"))]
fn validate_blob(_: &str, _: &str, _: &str) -> Result<()> {
    Err(DeliveryProblem::UnsupportedSchema.error())
}
#[cfg(feature = "evidence-s3")]
fn validate_s3(bucket: &str, region: &str, prefix: &str, owner: &str) -> Result<()> {
    culprit_blob_s3::S3Config {
        bucket: bucket.into(),
        region: region.into(),
        prefix: prefix.into(),
        expected_owner: Some(owner.into()),
        endpoint: None,
    }
    .access_scope()
    .map(|_| ())
}
#[cfg(not(feature = "evidence-s3"))]
fn validate_s3(_: &str, _: &str, _: &str, _: &str) -> Result<()> {
    Err(DeliveryProblem::UnsupportedSchema.error())
}
#[cfg(feature = "auth-aws")]
fn aws_profile(profile: Option<String>) -> Result<CredentialProfile> {
    Ok(culprit_auth_aws::AwsProfile::new(profile).into_profile())
}
#[cfg(not(feature = "auth-aws"))]
fn aws_profile(_: Option<String>) -> Result<CredentialProfile> {
    Err(DeliveryProblem::UnsupportedSchema.error())
}
fn profile_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 128
        || !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(invalid());
    }
    Ok(())
}
pub(super) fn compose(
    saved: &storage::Stored,
    secrets: Arc<dyn SecretStore>,
) -> Result<(EvidenceConfig, Arc<dyn CredentialResolver>)> {
    validate_settings(&saved.settings)?;
    let settings = &saved.settings;
    let mut bearer = BTreeMap::<String, Arc<dyn BearerTokenProvider>>::new();
    let mut cloud = BTreeMap::new();
    let mut password_reference = None;
    let warehouse = match &settings.warehouse {
        WarehouseEndpoint::Adx { endpoint, database, authentication } => {
            bearer.insert(
                authentication.name.clone(),
                Arc::new(ScopedAzure::with_validator(
                    adx_audience_validator(endpoint.clone()),
                    authentication.tenant.clone(),
                )),
            );
            EvidenceStoreConfig {
                provider: "adx".into(),
                options: json!({"endpoint":endpoint,"database":database}),
                credential: authentication.name.clone(),
            }
        }
        WarehouseEndpoint::Clickhouse { endpoint, database, username, credential_name } => {
            password_reference = Some(PasswordReference {
                profile: credential_name.clone(),
                username: username.clone(),
                account: saved.password_account.clone().ok_or_else(invalid)?,
            });
            EvidenceStoreConfig {
                provider: "clickhouse".into(),
                options: json!({"endpoint":endpoint,"database":database}),
                credential: credential_name.clone(),
            }
        }
    };
    let recovery = match &settings.recovery {
        WarehouseRecovery::AzureBlob { account, container, prefix, authentication } => {
            bearer.insert(authentication.name.clone(), Arc::new(blob_bearer(authentication.tenant.clone())));
            let options = RecoveryOptions::from_entries([
                ("account", account.as_str()),
                ("container", container.as_str()),
                ("prefix", prefix.as_str()),
            ])?;
            RecoveryConfig { provider: "azure-blob".into(), options, credential: authentication.name.clone() }
        }
        WarehouseRecovery::S3 { bucket, region, prefix, expected_owner, authentication } => {
            cloud.insert(authentication.name.clone(), aws_profile(authentication.profile.clone())?);
            let options = RecoveryOptions::from_entries([
                ("bucket", bucket.as_str()),
                ("region", region.as_str()),
                ("prefix", prefix.as_str()),
                ("expected_owner", expected_owner.as_str()),
            ])?;
            RecoveryConfig { provider: "s3".into(), options, credential: authentication.name.clone() }
        }
    };
    let credentials = Arc::new(Credentials {
        bearer,
        cloud: ConfiguredCredentials::with_providers(&cloud, &crate::credentials::profile_registry())?,
        password_reference,
        secrets,
    });
    Ok((
        EvidenceConfig {
            pipeline: settings.pipeline.clone(),
            shard: settings.shard.clone(),
            credentials: BTreeMap::new(),
            warehouse,
            recovery,
        },
        credentials,
    ))
}

#[cfg(all(test, feature = "warehouse-adx", feature = "auth-azure"))]
mod tests;
