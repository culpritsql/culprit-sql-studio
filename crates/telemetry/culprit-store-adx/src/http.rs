//! Bounded native Kusto HTTP and authentication, shared by query and ingestion clients.
use crate::authentication::Audience;
use crate::authentication::TokenProvider;
use crate::authentication::kusto_origin;
use crate::response;
use crate::response::Column;
use crate::response::QueryTable;
use culprit_evidence::delivery::sign_in::SignIn;
use culprit_model::{Result, error_detail::DeliveryProblem};
use culprit_model::{error::FailureClass, locate_error};
use flate2::read::MultiGzDecoder;
use ring::rand::SecureRandom;
use serde_json::Value;
use std::io::Read;
use std::sync::Arc;
use std::{sync::OnceLock, time::Duration};
use tokio::sync::{OnceCell, OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

const METADATA_BYTES: u64 = 64 * 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(45);
/// Without TLS, only tests ask, and only this computer.
const LOOPBACK_TIMEOUT: Duration = Duration::from_secs(135);
/// ADX shows all rows of a batching window at once, so hundreds of ranges ask for their receipts together. With two
/// requests at a time they stood in line.
const MAX_PARALLEL_REQUESTS: usize = 4;
static METADATA_REQUESTS: Semaphore = Semaphore::const_new(2);

pub(crate) struct Service {
    origin: String,
    https_only: bool,
    credential: Arc<dyn TokenProvider>,
    audience: OnceCell<Audience>,
    requests: Arc<Semaphore>,
}
impl Service {
    #[cfg(any(all(test, feature = "write"), feature = "conformance-tests"))]
    pub(crate) fn fixture(origin: String, credential: Arc<dyn TokenProvider>) -> Self {
        Self {
            origin,
            https_only: false,
            credential,
            audience: OnceCell::new_with(Some(
                Audience::kusto("https://fixture.kusto.windows.net", "https://kusto.kusto.windows.net").unwrap(),
            )),
            requests: Arc::new(Semaphore::new(MAX_PARALLEL_REQUESTS)),
        }
    }
    pub fn new(endpoint: &str, credential: Arc<dyn TokenProvider>) -> Result<Self> {
        Ok(Self {
            origin: kusto_origin(endpoint)?,
            https_only: true,
            credential,
            audience: OnceCell::new(),
            requests: Arc::new(Semaphore::new(MAX_PARALLEL_REQUESTS)),
        })
    }
    #[cfg(feature = "write")]
    pub(crate) fn https_only(&self) -> bool {
        self.https_only
    }
    pub(crate) fn native_reads_settled(&self) -> bool {
        self.requests.available_permits() == MAX_PARALLEL_REQUESTS
    }

    async fn audience(&self, request: &Arc<OwnedSemaphorePermit>) -> Result<&Audience> {
        self.audience
            .get_or_try_init(|| async {
                let origin = self.origin.clone();
                let https_only = self.https_only;
                let permit = METADATA_REQUESTS.acquire().await.map_err(|_| DeliveryProblem::Transport.error())?;
                let request = request.clone();
                tokio::task::spawn_blocking(move || {
                    // Discovery belongs to this client even when cancelled before the query is submitted.
                    let _request = request;
                    let _permit = permit;
                    discover(&origin, https_only)
                })
                .await
                .map_err(|_| DeliveryProblem::Transport.error())?
            })
            .await
    }
    pub async fn execute<T: Send + 'static>(
        &self,
        work: impl FnOnce(&str, bool, &culprit_auth::Secret) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let permit =
            Arc::new(self.requests.clone().acquire_owned().await.map_err(|_| DeliveryProblem::Transport.error())?);
        let audience = self.audience(&permit).await?;
        let token = self.credential.bearer_token(audience.resource()).await;
        let token = token.map_err(|cause| SignIn::Warehouse.failed(cause))?;
        let origin = self.origin.clone();
        let https_only = self.https_only;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work(&origin, https_only, &token)
        })
        .await
        .map_err(|_| DeliveryProblem::Transport.error())?
    }
}

pub(crate) fn request_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    ring::rand::SystemRandom::new().fill(&mut bytes).map_err(|_| DeliveryProblem::Transport.error())?;
    Ok(format!("Culprit.Delivery;{}", bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>()))
}

#[cfg(feature = "write")]
pub(crate) fn command(
    origin: &str,
    https_only: bool,
    token: &culprit_auth::Secret,
    command: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let authorization = Zeroizing::new(format!("Bearer {}", token.expose_secret()));
    let body = serde_json::json!({"csl":command,
        "properties":serde_json::json!({"Options":{"servertimeout":"00:00:30"}}).to_string()});
    let mut response = agent(https_only)
        .post(format!("{origin}/v1/rest/mgmt"))
        .header("Authorization", authorization.as_str())
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .header("Accept-Encoding", "identity")
        .header("x-ms-app", "Culprit")
        .header("x-ms-client-request-id", request_id()?)
        .send(body.to_string())
        .map_err(|_| DeliveryProblem::Transport.error())?;
    if response.status().as_u16() != 200 {
        return Err(locate_error!(SignIn::Warehouse.refused(rejection_class(&response))));
    }
    response
        .body_mut()
        .with_config()
        .limit(METADATA_BYTES)
        .read_to_vec()
        .map(Zeroizing::new)
        .map_err(|_| DeliveryProblem::Transport.error())
}

pub(crate) fn discover(origin: &str, https_only: bool) -> Result<Audience> {
    let mut response = agent(https_only)
        .get(format!("{origin}/v1/rest/auth/metadata"))
        .header("Accept", "application/json")
        .header("Accept-Encoding", "identity")
        .call()
        .map_err(|_| DeliveryProblem::Transport.error())?;
    if response.status().as_u16() != 200 {
        return Err(locate_error!(DeliveryProblem::Transport.error()).with_class(rejection_class(&response)));
    }
    let bytes = response
        .body_mut()
        .with_config()
        .limit(METADATA_BYTES)
        .read_to_vec()
        .map_err(|_| DeliveryProblem::Transport.error())?;
    audience(origin, &bytes)
}
pub(crate) fn audience(origin: &str, bytes: &[u8]) -> Result<Audience> {
    if bytes.len() as u64 > METADATA_BYTES {
        return Err(DeliveryProblem::Capacity.error());
    }
    let metadata: Value = serde_json::from_slice(bytes).map_err(|_| response::unreadable())?;
    let advertised = metadata
        .get("AzureAD")
        .and_then(|azure| azure.get("KustoServiceResourceId"))
        .and_then(Value::as_str)
        .ok_or_else(response::unreadable)?;
    Audience::kusto(origin, advertised)
}
#[allow(clippy::too_many_arguments)]
pub(crate) fn query(
    origin: &str,
    https_only: bool,
    token: &culprit_auth::Secret,
    request_id: &str,
    body: Vec<u8>,
    columns: &[Column],
    row_limit: usize,
    byte_limit: usize,
) -> Result<QueryTable> {
    let auth = Zeroizing::new(format!("Bearer {}", token.expose_secret()));
    let mut response = agent(https_only)
        .post(format!("{origin}/v2/rest/query"))
        .header("Accept", "application/json")
        .header("Content-Type", "application/json; charset=utf-8")
        .header("Accept-Encoding", "gzip")
        .header("Authorization", auth.as_str())
        .header("x-ms-client-request-id", request_id)
        .header("x-ms-app", "Culprit")
        .header("x-ms-readonly", "true")
        .send(body)
        .map_err(|_| DeliveryProblem::Transport.error())?;
    if response.status().as_u16() != 200 {
        return Err(locate_error!(SignIn::Warehouse.refused(rejection_class(&response))));
    }
    let bytes = query_bytes(&mut response, byte_limit)?;
    response::parse(&bytes, columns, row_limit, byte_limit)
}

// Bound both the HTTP body and the inflated Kusto response. A truncated
// member, an invalid trailer or a second member must never let a partial
// collection of frames masquerade as a complete result.
fn query_bytes(response: &mut ureq::http::Response<ureq::Body>, limit: usize) -> Result<Vec<u8>> {
    let mut encodings = response.headers().get_all("content-encoding").iter();
    let compressed = match (encodings.next(), encodings.next()) {
        (None, None) => false,
        (Some(value), None) if value.as_bytes().eq_ignore_ascii_case(b"identity") => false,
        (Some(value), None) if value.as_bytes().eq_ignore_ascii_case(b"gzip") => true,
        _ => return Err(DeliveryProblem::Transport.error()),
    };
    let body = response.body_mut().with_config().limit(limit as u64);
    if !compressed {
        return body.read_to_vec().map_err(|_| DeliveryProblem::Transport.error());
    }
    let mut bytes = Vec::new();
    MultiGzDecoder::new(body.reader())
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| DeliveryProblem::Transport.error())?;
    if bytes.len() > limit {
        return Err(DeliveryProblem::Capacity.error());
    }
    Ok(bytes)
}

pub(crate) fn rejection_class(response: &ureq::http::Response<ureq::Body>) -> FailureClass {
    culprit_http::rejection_class(response, chrono::Utc::now())
}
pub(crate) fn agent(https_only: bool) -> &'static ureq::Agent {
    static CLOUD: OnceLock<ureq::Agent> = OnceLock::new();
    static LOOPBACK: OnceLock<ureq::Agent> = OnceLock::new();
    let (cell, timeout) = if https_only { (&CLOUD, HTTP_TIMEOUT) } else { (&LOOPBACK, LOOPBACK_TIMEOUT) };
    cell.get_or_init(|| culprit_http::direct_agent(https_only, timeout))
}
