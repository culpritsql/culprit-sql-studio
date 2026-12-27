//! Azure Blob recovery transport. Tokens never leave this crate or appear in errors.
//! REST contracts: https://learn.microsoft.com/rest/api/storageservices/put-blob
//! and https://learn.microsoft.com/rest/api/storageservices/get-blob.
#[cfg(feature = "write")]
use std::path::Path;
mod config;
mod http;
mod registration;
use culprit_evidence::delivery::object_store::bridge as reader;
#[cfg(all(test, feature = "write"))]
mod tests;

use async_trait::async_trait;
pub use config::AzureBlobConfig;
use config::Endpoint;
use culprit_auth::{BearerTokenProvider, CredentialResolver, Secret};
#[cfg(feature = "write")]
use culprit_evidence::delivery::contract::MAX_MANIFEST_BYTES;
use culprit_evidence::delivery::contract::MAX_RANGE_BYTES;
use culprit_evidence::delivery::object_store::transport::{ObjectRead, WriteCondition};
#[cfg(feature = "write")]
use culprit_evidence::delivery::object_store::transport::{ObjectTransport, ObjectWrite};
use culprit_evidence::delivery::sign_in::SignIn;
use culprit_model::{Result, error_detail::DeliveryProblem};
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::sync::Semaphore;

const STORAGE_VERSION: &str = "2023-11-03";
pub const STORAGE_AUDIENCE: &str = "https://storage.azure.com/";
pub use registration::READ;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// The collector archives as many captures side by side.
const MAX_PARALLEL_REQUESTS: usize = 8;

#[async_trait]
trait BlobAuthorization: Send + Sync {
    async fn authorize(&self) -> Result<Box<dyn RequestSigner>>;
}

pub(crate) trait RequestSigner: Send + Sync {
    fn header(
        &self,
        method: &str,
        path: &str,
        bytes: u64,
        condition: Option<&WriteCondition<'_>>,
        date: &str,
    ) -> Secret;
}

struct BearerAuthorization(Arc<dyn BearerTokenProvider>);

#[async_trait]
impl BlobAuthorization for BearerAuthorization {
    async fn authorize(&self) -> Result<Box<dyn RequestSigner>> {
        let token = self.0.bearer_token(STORAGE_AUDIENCE).await.map_err(|cause| SignIn::Archive.failed(cause))?;
        Ok(Box::new(BearerRequestSigner(token)))
    }
}

struct BearerRequestSigner(Secret);

impl RequestSigner for BearerRequestSigner {
    fn header(
        &self,
        _method: &str,
        _path: &str,
        _bytes: u64,
        _condition: Option<&WriteCondition<'_>>,
        _date: &str,
    ) -> Secret {
        Secret::new(format!("Bearer {}", self.0.expose_secret()))
    }
}

pub struct AzureBlobTransport {
    endpoint: Arc<Endpoint>,
    authorization: Arc<dyn BlobAuthorization>,
    requests: Arc<Semaphore>,
}
impl AzureBlobTransport {
    pub fn new(config: AzureBlobConfig, credential: Arc<dyn BearerTokenProvider>) -> Result<Self> {
        Ok(Self {
            endpoint: Arc::new(config.endpoint()?),
            authorization: Arc::new(BearerAuthorization(credential)),
            requests: Arc::new(Semaphore::new(MAX_PARALLEL_REQUESTS)),
        })
    }
    async fn authorization(&self) -> Result<Box<dyn RequestSigner>> {
        self.authorization.authorize().await
    }
    #[cfg(feature = "write")]
    async fn upload(&self, key: &str, body: Upload, condition: Condition) -> Result<ObjectWrite> {
        let permit = self.requests.clone().acquire_owned().await.map_err(|_| transport_error())?;
        let path = self.endpoint.path(key)?;
        let request = http::BlobRequest::new(self.endpoint.clone(), path, self.authorization().await?);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            request.upload(body, condition)
        })
        .await
        .map_err(|_| transport_error())?
    }
}
#[cfg(feature = "write")]
#[async_trait]
impl ObjectTransport for AzureBlobTransport {
    async fn put(&self, key: &str, bytes: Vec<u8>, condition: WriteCondition<'_>) -> Result<ObjectWrite> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(DeliveryProblem::Capacity.error());
        }
        self.upload(key, Upload::Bytes(bytes), Condition::from(condition)).await
    }
    async fn put_file(&self, key: &str, path: &Path, bytes: u64) -> Result<ObjectWrite> {
        if bytes > MAX_RANGE_BYTES {
            return Err(DeliveryProblem::Capacity.error());
        }
        let file = reader::open_upload(path, bytes)?;
        self.upload(key, Upload::File { file, bytes }, Condition::Absent).await
    }
    async fn put_verified_file(
        &self,
        key: &str,
        file: std::fs::File,
        _path: &Path,
        bytes: u64,
        sha256: &str,
    ) -> Result<ObjectWrite> {
        if bytes > MAX_RANGE_BYTES {
            return Err(DeliveryProblem::Capacity.error());
        }
        if !culprit_model::valid_digest(sha256) {
            return Err(DeliveryProblem::Integrity.error());
        }
        self.upload(key, Upload::File { file, bytes }, Condition::Absent).await
    }
}
#[async_trait]
impl culprit_evidence::delivery::object_store::transport::ObjectReadTransport for AzureBlobTransport {
    fn native_reads_settled(&self) -> bool {
        self.requests.available_permits() == MAX_PARALLEL_REQUESTS
    }
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        let path = self.endpoint.path(key)?;
        // The wait for a free slot can outlast the token, so it comes first.
        let permit = self.requests.clone().acquire_owned().await.map_err(|_| transport_error())?;
        let request = http::BlobRequest::new(self.endpoint.clone(), path, self.authorization().await?);
        reader::download(permit, move || {
            request.download().map(|download| {
                download.map(|(response, etag, bytes)| reader::Download {
                    etag,
                    bytes,
                    body: Box::new(response.into_body().into_reader()),
                })
            })
        })
        .await
    }
}

#[cfg(feature = "write")]
enum Upload {
    Bytes(Vec<u8>),
    File { file: std::fs::File, bytes: u64 },
}
#[cfg(feature = "write")]
impl Upload {
    fn len(&self) -> u64 {
        match self {
            Self::Bytes(bytes) => bytes.len() as u64,
            Self::File { bytes, .. } => *bytes,
        }
    }
}
#[cfg(feature = "write")]
enum Condition {
    Absent,
    Matches(String),
}
#[cfg(feature = "write")]
impl From<WriteCondition<'_>> for Condition {
    fn from(value: WriteCondition<'_>) -> Self {
        match value {
            WriteCondition::Absent => Self::Absent,
            WriteCondition::Matches(etag) => Self::Matches(etag.into()),
        }
    }
}
fn etag(headers: &ureq::http::HeaderMap) -> Option<String> {
    let etag = headers.get("ETag")?.to_str().ok()?;
    (!etag.is_empty() && etag.len() <= 256).then(|| etag.to_owned())
}
fn response_metadata(response: &ureq::http::Response<ureq::Body>) -> Result<(String, u64)> {
    let headers = response.headers();
    if headers.contains_key("Content-Range") || headers.get("Content-Encoding").is_some_and(|value| value != "identity")
    {
        return Err(DeliveryProblem::Integrity.error());
    }
    let etag = etag(headers).ok_or_else(transport_error)?;
    let bytes = headers
        .get("Content-Length")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(transport_error)?;
    if bytes > MAX_RANGE_BYTES {
        return Err(DeliveryProblem::Integrity.error());
    }
    Ok((etag, bytes))
}
fn storage_date() -> String {
    chrono::Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string()
}
fn transport_error() -> culprit_model::Error {
    DeliveryProblem::Transport.error()
}
fn agent(secure: bool) -> &'static ureq::Agent {
    static AZURE: OnceLock<ureq::Agent> = OnceLock::new();
    static EMULATOR: OnceLock<ureq::Agent> = OnceLock::new();
    let agent = if secure { &AZURE } else { &EMULATOR };
    agent.get_or_init(|| culprit_http::direct_agent(secure, REQUEST_TIMEOUT))
}

#[cfg(all(test, feature = "write"))]
#[path = "../../../../tests/support/http.rs"]
mod http_fixture;

#[cfg(feature = "write")]
impl culprit_evidence::delivery::object_store::provider::StagingLocation for AzureBlobConfig {
    fn configure_staging(
        &self,
        profile: &str,
        credentials: &dyn CredentialResolver,
    ) -> Result<culprit_evidence::delivery::object_store::provider::RecoveryTarget> {
        let target = configure(self.clone(), profile, credentials)?;
        Ok(culprit_evidence::delivery::object_store::provider::RecoveryTarget {
            transport: target.transport,
            access_scope: target.access_scope,
        })
    }
}

/// Native recovery registration; archive and warehouse policy remain in the shared collector.
#[cfg(feature = "write")]
pub struct AzureRecoveryProvider;

#[cfg(feature = "write")]
pub const WRITE: AzureRecoveryProvider = AzureRecoveryProvider;
#[cfg(feature = "write")]
impl culprit_evidence::delivery::object_store::provider::RecoveryProvider for AzureRecoveryProvider {
    fn name(&self) -> &str {
        READ.name()
    }
    fn configure(
        &self,
        options: &serde_json::Value,
        profile: &str,
        credentials: &dyn CredentialResolver,
    ) -> Result<culprit_evidence::delivery::object_store::provider::RecoveryTarget> {
        let configured = configure_transport(options, profile, credentials)?;
        Ok(culprit_evidence::delivery::object_store::provider::RecoveryTarget {
            transport: configured.transport,
            access_scope: configured.access_scope,
        })
    }
}

pub struct ConfiguredTransport {
    pub transport: Arc<AzureBlobTransport>,
    pub access_scope: String,
}
/// Resolve the named credential provider after decoding and validating the backend options.
pub fn configure_transport(
    options: &serde_json::Value,
    profile: &str,
    credentials: &dyn CredentialResolver,
) -> Result<ConfiguredTransport> {
    configure(culprit_evidence::adapter_registration::decode_options(options)?, profile, credentials)
}

fn configure(
    config: AzureBlobConfig,
    profile: &str,
    credentials: &dyn CredentialResolver,
) -> Result<ConfiguredTransport> {
    let access_scope = config.access_scope()?;
    Ok(ConfiguredTransport {
        transport: Arc::new(AzureBlobTransport::new(config, credentials.bearer(profile)?)?),
        access_scope,
    })
}

#[cfg(any(all(test, feature = "write"), feature = "conformance-tests"))]
struct EmulatorAuthorization {
    account: String,
    key: Secret<Vec<u8>>,
}

#[cfg(any(all(test, feature = "write"), feature = "conformance-tests"))]
#[async_trait]
impl BlobAuthorization for EmulatorAuthorization {
    async fn authorize(&self) -> Result<Box<dyn RequestSigner>> {
        Ok(Box::new(SharedKeySigner { account: self.account.clone(), key: self.key.copy_secret() }))
    }
}

#[cfg(any(all(test, feature = "write"), feature = "conformance-tests"))]
struct SharedKeySigner {
    account: String,
    key: Secret<Vec<u8>>,
}

#[cfg(any(all(test, feature = "write"), feature = "conformance-tests"))]
impl RequestSigner for SharedKeySigner {
    fn header(
        &self,
        method: &str,
        path: &str,
        bytes: u64,
        condition: Option<&WriteCondition<'_>>,
        date: &str,
    ) -> Secret {
        shared_key(&self.account, self.key.expose_secret(), method, path, bytes, condition, date)
    }
}

#[cfg(any(all(test, feature = "write"), feature = "conformance-tests"))]
#[doc(hidden)]
pub fn fixture_transport(port: u16, prefix: &str) -> AzureBlobTransport {
    AzureBlobTransport {
        endpoint: Arc::new(Endpoint { origin: format!("http://127.0.0.1:{port}"), path_prefix: prefix.into() }),
        authorization: Arc::new(EmulatorAuthorization {
            account: "culprittest".into(),
            key: Secret::new(vec![42; 32]),
        }),
        requests: Arc::new(Semaphore::new(MAX_PARALLEL_REQUESTS)),
    }
}

#[cfg(any(all(test, feature = "write"), feature = "conformance-tests"))]
fn shared_key(
    account: &str,
    key: &[u8],
    method: &str,
    path: &str,
    bytes: u64,
    condition: Option<&WriteCondition<'_>>,
    date: &str,
) -> Secret {
    use base64::{Engine, prelude::BASE64_STANDARD};
    let mut fields = vec![
        method.to_owned(),
        String::new(),
        String::new(),
        if bytes == 0 { String::new() } else { bytes.to_string() },
        String::new(),
        if method == "PUT" { "application/octet-stream".into() } else { String::new() },
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
    ];
    match condition {
        Some(WriteCondition::Matches(etag)) => fields[8] = (*etag).to_owned(),
        Some(WriteCondition::Absent) => fields[9] = "*".into(),
        None => (),
    }
    let blob_type = if method == "PUT" { "x-ms-blob-type:BlockBlob\n" } else { "" };
    let canonical =
        format!("{}\n{blob_type}x-ms-date:{date}\nx-ms-version:{STORAGE_VERSION}\n/{account}{path}", fields.join("\n"));
    let signature = ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key), canonical.as_bytes());
    Secret::new(format!("SharedKey {account}:{}", BASE64_STANDARD.encode(signature.as_ref())))
}
