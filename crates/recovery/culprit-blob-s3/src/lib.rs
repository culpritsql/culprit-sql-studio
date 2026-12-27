//! Conditional S3 object transport. Credentials are injected; the adapter never discovers identities.
#[cfg(feature = "write")]
use std::io::{Read, Seek};
#[cfg(feature = "write")]
use std::path::Path;
mod config;
mod registration;
mod signing;
#[cfg(all(test, feature = "write"))]
mod tests;
use async_trait::async_trait;
use config::Endpoint;
pub use config::S3Config;
use culprit_auth::{AccessKeyCredential, AccessKeyProvider};
#[cfg(feature = "write")]
use culprit_evidence::delivery::contract::MAX_MANIFEST_BYTES;
use culprit_evidence::delivery::contract::MAX_RANGE_BYTES;
use culprit_evidence::delivery::object_store::bridge;
#[cfg(feature = "write")]
use culprit_evidence::delivery::object_store::provider::RecoveryProvider;
#[cfg(feature = "write")]
use culprit_evidence::delivery::object_store::provider::RecoveryTarget;
use culprit_evidence::delivery::object_store::transport::ObjectRead;
#[cfg(feature = "write")]
use culprit_evidence::delivery::object_store::transport::{ObjectTransport, ObjectWrite, WriteCondition};
use culprit_evidence::delivery::sign_in::SignIn;
use culprit_model::{Result, error_detail::DeliveryProblem};
use culprit_model::{error::FailureClass, locate_error};
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::sync::Semaphore;

pub use registration::READ;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// The collector archives as many captures side by side.
const MAX_PARALLEL_REQUESTS: usize = 8;
pub struct S3Transport {
    endpoint: Arc<Endpoint>,
    credentials: Arc<dyn AccessKeyProvider>,
    requests: Arc<Semaphore>,
}
impl S3Transport {
    pub fn new(config: S3Config, credentials: Arc<dyn AccessKeyProvider>) -> Result<Self> {
        Ok(Self {
            endpoint: Arc::new(config.endpoint()?),
            credentials,
            requests: Arc::new(Semaphore::new(MAX_PARALLEL_REQUESTS)),
        })
    }
    async fn access_keys(&self) -> Result<AccessKeyCredential> {
        self.credentials.access_keys().await.map_err(|cause| SignIn::Archive.failed(cause))
    }
    #[cfg(feature = "write")]
    async fn upload(&self, key: &str, body: Upload, condition: OwnedCondition) -> Result<ObjectWrite> {
        let path = self.endpoint.path(key)?;
        // The wait for a free slot can outlast the credential, so it comes first.
        let permit = self.requests.clone().acquire_owned().await.map_err(|_| transport())?;
        let credentials = self.access_keys().await?;
        let endpoint = self.endpoint.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            write(&endpoint, &path, body, condition, credentials)
        })
        .await
        .map_err(|_| transport())?
    }
}
#[cfg(feature = "write")]
#[async_trait]
impl ObjectTransport for S3Transport {
    async fn put(&self, key: &str, bytes: Vec<u8>, condition: WriteCondition<'_>) -> Result<ObjectWrite> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(DeliveryProblem::Capacity.error());
        }
        self.upload(key, Upload::Bytes(bytes), condition.into()).await
    }
    async fn put_file(&self, key: &str, path: &Path, bytes: u64) -> Result<ObjectWrite> {
        if bytes > MAX_RANGE_BYTES {
            return Err(DeliveryProblem::Capacity.error());
        }
        // Open before yielding: a cancelled caller may retire its temporary pathname while the native worker owns it.
        let file = bridge::open_upload(path, bytes)?;
        self.upload(key, Upload::File { file, bytes, sha256: None }, OwnedCondition::Absent).await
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
            return Err(integrity());
        }
        self.upload(key, Upload::File { file, bytes, sha256: Some(sha256.to_owned()) }, OwnedCondition::Absent).await
    }
}
#[async_trait]
impl culprit_evidence::delivery::object_store::transport::ObjectReadTransport for S3Transport {
    fn native_reads_settled(&self) -> bool {
        self.requests.available_permits() == MAX_PARALLEL_REQUESTS
    }
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        let path = self.endpoint.path(key)?;
        let permit = self.requests.clone().acquire_owned().await.map_err(|_| locate_error!(transport()))?;
        let credentials = self.access_keys().await?;
        let endpoint = self.endpoint.clone();
        bridge::download(permit, move || {
            let headers =
                signing::sign("GET", &path, &endpoint, &credentials, &signing::sha256(b""), None, chrono::Utc::now())?;
            let request = headers.apply(
                agent(endpoint.origin.starts_with("https://"))
                    .get(format!("{}{path}", endpoint.origin))
                    .header("accept-encoding", "identity"),
            );
            let response = request.call().map_err(|_| transport())?;
            match response.status().as_u16() {
                404 => match names_missing_bucket(response) {
                    true => Err(locate_error!(transport())),
                    false => Ok(None),
                },
                200 => {
                    let (etag, bytes) = metadata(&response)?;
                    Ok(Some(bridge::Download { etag, bytes, body: Box::new(response.into_body().into_reader()) }))
                }
                _ => Err(locate_error!(SignIn::Archive.refused(rejection_class(&response)))),
            }
        })
        .await
    }
}

/// Without the bucket nothing can be said about one of its objects. Only the body of the answer tells the two apart.
fn names_missing_bucket(response: ureq::http::Response<ureq::Body>) -> bool {
    use std::io::Read;
    const MAX_ERROR_BYTES: u64 = 8 * 1024;
    let mut body = Vec::new();
    let _ = response.into_body().into_reader().take(MAX_ERROR_BYTES).read_to_end(&mut body);
    String::from_utf8_lossy(&body).contains("<Code>NoSuchBucket</Code>")
}

#[cfg(feature = "write")]
enum OwnedCondition {
    Absent,
    Matches(String),
}
#[cfg(feature = "write")]
impl From<WriteCondition<'_>> for OwnedCondition {
    fn from(value: WriteCondition<'_>) -> Self {
        match value {
            WriteCondition::Absent => Self::Absent,
            WriteCondition::Matches(etag) => Self::Matches(etag.into()),
        }
    }
}
#[cfg(feature = "write")]
enum Upload {
    Bytes(Vec<u8>),
    File { file: std::fs::File, bytes: u64, sha256: Option<String> },
}
#[cfg(feature = "write")]
impl Upload {
    fn len(&self) -> u64 {
        match self {
            Self::Bytes(bytes) => bytes.len() as u64,
            Self::File { bytes, .. } => *bytes,
        }
    }
    fn sha256(&mut self) -> Result<String> {
        match self {
            Self::Bytes(bytes) => Ok(signing::sha256(bytes)),
            Self::File { file, bytes, sha256: Some(sha256) } => {
                let metadata = file.metadata().map_err(|_| transport())?;
                if !metadata.is_file() || metadata.len() != *bytes {
                    return Err(integrity());
                }
                file.rewind().map_err(|_| transport())?;
                Ok(sha256.clone())
            }
            Self::File { file, bytes, sha256: None } => {
                use sha2::{Digest, Sha256};
                let mut hash = Sha256::new();
                let mut read = 0u64;
                let mut buffer = [0u8; 64 * 1024];
                loop {
                    let count = file.read(&mut buffer).map_err(|_| transport())?;
                    if count == 0 {
                        break;
                    }
                    read += count as u64;
                    if read > *bytes {
                        return Err(integrity());
                    }
                    hash.update(&buffer[..count]);
                }
                if read != *bytes {
                    return Err(integrity());
                }
                file.rewind().map_err(|_| transport())?;
                Ok(signing::hex(&hash.finalize()))
            }
        }
    }
}
#[cfg(feature = "write")]
fn write(
    endpoint: &Endpoint,
    path: &str,
    mut body: Upload,
    condition: OwnedCondition,
    credentials: AccessKeyCredential,
) -> Result<ObjectWrite> {
    let precondition = match &condition {
        OwnedCondition::Absent => ("if-none-match", "*"),
        OwnedCondition::Matches(etag)
            if !etag.is_empty() && etag.len() <= 256 && !etag.bytes().any(|b| b.is_ascii_control()) =>
        {
            ("if-match", etag.as_str())
        }
        OwnedCondition::Matches(_) => return Err(integrity()),
    };
    let headers =
        signing::sign("PUT", path, endpoint, &credentials, &body.sha256()?, Some(precondition), chrono::Utc::now())?;
    let request = headers.apply(
        agent(endpoint.origin.starts_with("https://"))
            .put(format!("{}{path}", endpoint.origin))
            .header("content-length", body.len().to_string())
            .header("content-type", "application/octet-stream"),
    );
    let response = match body {
        Upload::Bytes(bytes) => request.send(bytes),
        Upload::File { file, bytes, .. } => request.send(ureq::SendBody::from_owned_reader(file.take(bytes))),
    }
    .map_err(|_| transport())?;
    match response.status().as_u16() {
        200 => Ok(ObjectWrite::Written(etag(response.headers()))),
        412 => Ok(ObjectWrite::ConditionNotMet),
        // A racing delete/conditional write has no commit proof. The shared protocol reconciles before another attempt.
        409 => Err(locate_error!(DeliveryProblem::Conflict.error()).with_class(rejection_class(&response))),
        _ => Err(locate_error!(SignIn::Archive.refused(rejection_class(&response)))),
    }
}
fn etag(headers: &ureq::http::HeaderMap) -> Option<String> {
    let etag = headers.get("etag")?.to_str().ok()?;
    (!etag.is_empty() && etag.len() <= 256).then(|| etag.to_owned())
}
fn metadata(response: &ureq::http::Response<ureq::Body>) -> Result<(String, u64)> {
    let headers = response.headers();
    if headers.contains_key("content-range") || headers.get("content-encoding").is_some_and(|v| v != "identity") {
        return Err(integrity());
    }
    // Without them it isn't the archive's own answer, so it says nothing about the object.
    let etag = etag(headers).ok_or_else(transport)?;
    let bytes = headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .ok_or_else(transport)?;
    if bytes > MAX_RANGE_BYTES {
        return Err(integrity());
    }
    Ok((etag, bytes))
}

fn rejection_class(response: &ureq::http::Response<ureq::Body>) -> FailureClass {
    culprit_http::rejection_class(response, chrono::Utc::now())
}
fn agent(secure: bool) -> &'static ureq::Agent {
    static SECURE: OnceLock<ureq::Agent> = OnceLock::new();
    static LOOPBACK: OnceLock<ureq::Agent> = OnceLock::new();
    (if secure { &SECURE } else { &LOOPBACK }).get_or_init(|| culprit_http::direct_agent(secure, REQUEST_TIMEOUT))
}
#[cfg(feature = "write")]
pub struct S3RecoveryProvider;

#[cfg(feature = "write")]
pub const WRITE: S3RecoveryProvider = S3RecoveryProvider;
#[cfg(feature = "write")]
impl RecoveryProvider for S3RecoveryProvider {
    fn name(&self) -> &str {
        READ.name()
    }
    fn configure(
        &self,
        options: &serde_json::Value,
        profile: &str,
        credentials: &dyn culprit_auth::CredentialResolver,
    ) -> Result<RecoveryTarget> {
        let configured = configure_transport(options, profile, credentials)?;
        Ok(RecoveryTarget { transport: configured.transport, access_scope: configured.access_scope })
    }
}
fn transport() -> culprit_model::Error {
    DeliveryProblem::Transport.error()
}
fn integrity() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(all(test, feature = "write"))]
#[path = "../../../../tests/support/http.rs"]
mod http_fixture;

pub struct ConfiguredTransport {
    pub transport: Arc<S3Transport>,
    pub access_scope: String,
}
/// Resolve the named credential provider after decoding and validating the backend options.
pub fn configure_transport(
    options: &serde_json::Value,
    profile: &str,
    credentials: &dyn culprit_auth::CredentialResolver,
) -> Result<ConfiguredTransport> {
    configure(culprit_evidence::adapter_registration::decode_options(options)?, profile, credentials)
}

fn configure(
    config: S3Config,
    profile: &str,
    credentials: &dyn culprit_auth::CredentialResolver,
) -> Result<ConfiguredTransport> {
    let access_scope = config.access_scope()?;
    Ok(ConfiguredTransport {
        transport: Arc::new(S3Transport::new(config, credentials.access_keys(profile)?)?),
        access_scope,
    })
}

#[cfg(feature = "conformance-tests")]
#[doc(hidden)]
pub async fn fixture_transport(settings: S3Config, credentials: Arc<dyn AccessKeyProvider>) -> Arc<S3Transport> {
    let endpoint = settings.endpoint().unwrap();
    assert!(
        endpoint
            .origin
            .strip_prefix("http://127.0.0.1:")
            .and_then(|port| port.parse::<u16>().ok())
            .is_some_and(|port| port > 0),
        "the owned fixture must listen on loopback"
    );
    let keys = credentials.access_keys().await.unwrap();
    let path = format!("/{}", settings.bucket);
    tokio::task::spawn_blocking(move || {
        // RustFS answers /health before its S3 bucket metadata layer finishes initializing (HTTP 503).
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            let headers =
                signing::sign("PUT", &path, &endpoint, &keys, &signing::sha256(b""), None, chrono::Utc::now()).unwrap();
            let request = headers.apply(agent(false).put(format!("{}{path}", endpoint.origin)));
            let status = request.send_empty().unwrap().status().as_u16();
            if status == 200 {
                break;
            }
            assert!(
                status == 503 && std::time::Instant::now() < deadline,
                "owned S3 fixture bucket creation failed with HTTP {status}"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    })
    .await
    .unwrap();
    Arc::new(S3Transport::new(settings, credentials).unwrap())
}
