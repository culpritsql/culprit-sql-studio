//! Only these fixed identity endpoints receive assertions. Response/error bodies never become diagnostics.
use super::{Audience, IdentityConfig, authentication_error};
use culprit_model::{
    Error, ErrorCode, Result, Secret,
    error::{FailureClass, HttpFailure},
    t,
};
use std::{io::Read, sync::OnceLock, time::Duration};
use zeroize::Zeroizing;
const IDENTITY_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_REPLY_BYTES: u64 = 64 * 1024;
const MAX_ASSERTION_BYTES: u64 = 32 * 1024;
static IDENTITY_REQUESTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
pub(super) struct IdentityRequest {
    pub config: IdentityConfig,
    pub audience: Audience,
}
pub(super) struct IdentityReply {
    pub status: u16,
    pub failure: HttpFailure,
    pub access_token: Option<Secret>,
    pub token_type: Option<String>,
    pub resource: Option<String>,
    pub expires_in: Option<u64>,
    pub expires_on: std::result::Result<Option<u64>, ()>,
}

impl IdentityReply {
    fn read(mut response: ureq::http::Response<ureq::Body>) -> Result<Self> {
        let status = response.status().as_u16();
        let retry_after = response.headers().get("Retry-After").and_then(|value| value.to_str().ok());
        let failure = HttpFailure::from_headers(status, retry_after);
        let classify = |error: Error| {
            if status == 200 { error } else { error.with_class(FailureClass::Http(failure)) }
        };
        let bytes = crate::interactive_http::read_bounded_body(response.body_mut(), MAX_REPLY_BYTES)
            .map_err(|()| classify(transport_error()))?;
        let text = std::str::from_utf8(&bytes).map_err(|_| classify(authentication_error()))?;
        let json = serde_json::from_str(text).map_err(|_| classify(authentication_error()))?;
        let mut reply = IdentityReply::from_json(status, json);
        reply.failure = failure;
        Ok(reply)
    }

    pub(super) fn from_json(status: u16, mut json: serde_json::Value) -> Self {
        use crate::interactive_http::{seconds, take_text};
        Self {
            status,
            failure: HttpFailure::from_status(status),
            access_token: take_text(&mut json, "access_token").map(Secret::from),
            token_type: take_text(&mut json, "token_type"),
            resource: take_text(&mut json, "resource"),
            expires_in: json.get("expires_in").and_then(seconds),
            expires_on: json.get("expires_on").map(|value| seconds(value).ok_or(())).transpose(),
        }
    }
}
#[async_trait::async_trait]
pub(super) trait IdentityEndpoint: Send + Sync {
    async fn request(&self, request: IdentityRequest) -> Result<IdentityReply>;
}
pub(super) struct HttpEndpoint;
#[async_trait::async_trait]
impl IdentityEndpoint for HttpEndpoint {
    async fn request(&self, request: IdentityRequest) -> Result<IdentityReply> {
        let permit = IDENTITY_REQUESTS.acquire().await.map_err(|_| transport_error())?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let response = match request.config {
                IdentityConfig::WorkloadIdentity { tenant_id, client_id, token_file } => {
                    let assertion = read_assertion(&token_file)?;
                    let scope = format!("{}/.default", request.audience.resource().trim_end_matches('/'));
                    agent(false)
                        .post(format!("https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"))
                        .send_form([
                            ("client_id", client_id.as_str()),
                            ("scope", scope.as_str()),
                            ("grant_type", "client_credentials"),
                            ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
                            ("client_assertion", assertion.expose_secret()),
                        ])
                }
                IdentityConfig::ManagedIdentity { client_id } => {
                    let mut call = agent(true)
                        .get("http://169.254.169.254/metadata/identity/oauth2/token")
                        .header("Metadata", "true")
                        .query("api-version", "2018-02-01")
                        .query("resource", request.audience.resource());
                    if let Some(client_id) = client_id {
                        call = call.query("client_id", client_id);
                    }
                    call.call()
                }
            };
            IdentityReply::read(response.map_err(|_| transport_error())?)
        })
        .await
        .map_err(|_| transport_error())?
    }
}
fn agent(metadata: bool) -> &'static ureq::Agent {
    static LOGIN: OnceLock<ureq::Agent> = OnceLock::new();
    static METADATA: OnceLock<ureq::Agent> = OnceLock::new();
    let agent = if metadata { &METADATA } else { &LOGIN };
    agent.get_or_init(|| culprit_http::direct_agent(!metadata, IDENTITY_TIMEOUT))
}
// Projected Kubernetes tokens rotate by replacing a symlink. Reopen on every refresh, with non-blocking open and bounded read.
pub(super) fn read_assertion(path: &std::path::Path) -> Result<Secret> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(|_| assertion_error())?;
    if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
        return Err(assertion_error());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_ASSERTION_BYTES + 1).read_to_end(&mut bytes).map_err(|_| assertion_error())?;
    if bytes.len() as u64 > MAX_ASSERTION_BYTES {
        return Err(assertion_error());
    }
    let token = std::str::from_utf8(&bytes).map_err(|_| assertion_error())?.trim();
    if token.is_empty() || token.bytes().any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace()) {
        return Err(assertion_error());
    }
    Ok(Secret::new(token.to_string()))
}
fn assertion_error() -> Error {
    Error::new(ErrorCode::AuthFailed, t!("engine.identity.assertion_unavailable"))
}
fn transport_error() -> Error {
    Error::new(ErrorCode::ConnectionFailed, t!("engine.identity.transport_failed"))
}

#[cfg(test)]
mod reply_tests {
    use super::{IdentityReply, MAX_REPLY_BYTES, authentication_error, transport_error};
    use culprit_model::{
        ErrorCode,
        error::{FailureClass, HttpFailure},
    };

    #[test]
    fn rejected_identity_replies_keep_header_class_even_when_the_body_cannot_be_read_as_json() {
        let response = ureq::http::Response::builder()
            .status(429)
            .header("Retry-After", "17")
            .body(ureq::Body::builder().data(b"private-identity-canary".to_vec()))
            .unwrap();
        let error = IdentityReply::read(response).err().expect("identity rejected");
        assert_eq!(error.code, ErrorCode::AuthFailed);
        assert_eq!(
            error.diagnostic().unwrap().class,
            Some(FailureClass::Http(HttpFailure::Throttled { retry_after_seconds: Some(17) }))
        );
        assert!(!format!("{error:?}").contains("private-identity-canary"));
        assert!(!serde_json::to_string(&error).unwrap().contains("private-identity-canary"));
    }

    #[test]
    fn blocking_reader_preserves_the_identity_bound_and_distinguishes_invalid_json() {
        let read = |bytes| IdentityReply::read(ureq::http::Response::new(ureq::Body::builder().data(bytes)));
        let mut bytes = br#"{"access_token":"test-token"}"#.to_vec();
        bytes.resize(MAX_REPLY_BYTES as usize, b' ');
        let reply = read(bytes.clone()).unwrap();
        assert!(
            reply.access_token.is_some_and(|token| token.expose_secret() == "test-token"),
            "missing bearer credential"
        );
        bytes.push(b' ');
        assert_eq!(read(bytes).err().unwrap().code, transport_error().code);
        assert_eq!(read(b"{".to_vec()).err().unwrap().code, authentication_error().code);
        let mut non_utf8 = vec![0xff, 0xfe];
        non_utf8.extend_from_slice(b"CANARY_ENDPOINT_NONUTF8");
        let err = read(non_utf8).err().unwrap();
        assert_eq!(err.code, authentication_error().code);
        assert!(!format!("{err:?}").contains("CANARY_ENDPOINT_NONUTF8"));
        assert!(!serde_json::to_string(&err).unwrap().contains("CANARY_ENDPOINT_NONUTF8"));
    }
}
