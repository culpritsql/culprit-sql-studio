//! Microsoft Entra ID device authorization and refresh requests. HTTPS only, no
//! redirects (a redirect would carry a bearer token or a sign-in code elsewhere), short timeouts. Blocking calls run on the
//! blocking pool.

use std::sync::OnceLock;
use std::time::Duration;

use culprit_model::{Error, ErrorCode, Result, Secret, error::HttpFailure, t};
use serde_json::Value;

/// One HTTPS request to a cloud's API.
const TIMEOUT: Duration = Duration::from_secs(20);

fn agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::Agent::config_builder()
            .https_only(true)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(TIMEOUT))
            .user_agent(concat!("culprit/", env!("CARGO_PKG_VERSION")))
            .build()
            .into()
    })
}

/// The blocking worker moves credential fields out of its temporary JSON document.
pub struct Reply {
    pub status: u16,
    pub(crate) access_token: Option<Secret>,
    pub(crate) refresh_token: Option<Secret>,
    pub(crate) device_code: Option<Secret>,
    pub(crate) user_code: Option<String>,
    pub(crate) verification_uri: Option<String>,
    pub(crate) failure: HttpFailure,
    pub(crate) oauth_status: OAuthStatus,
    pub(crate) expires_in: Option<u64>,
    pub(crate) interval: Option<u64>,
}

/// Only these protocol values can survive reduction of the reply.
#[derive(Clone, Copy)]
pub(crate) enum OAuthStatus {
    Pending,
    SlowDown,
    Declined,
    Expired,
    InvalidRequest,
    InvalidGrant,
    InvalidClient,
    UnauthorizedClient,
    UnsupportedGrantType,
    InvalidScope,
    AccessDenied,
    ServerError,
    TemporarilyUnavailable,
    Unknown,
}

impl OAuthStatus {
    fn parse(value: Option<&str>) -> Self {
        match value {
            Some("authorization_pending") => Self::Pending,
            Some("slow_down") => Self::SlowDown,
            Some("authorization_declined") => Self::Declined,
            Some("expired_token") => Self::Expired,
            Some("invalid_request") => Self::InvalidRequest,
            Some("invalid_grant") => Self::InvalidGrant,
            Some("invalid_client") => Self::InvalidClient,
            Some("unauthorized_client") => Self::UnauthorizedClient,
            Some("unsupported_grant_type") => Self::UnsupportedGrantType,
            Some("invalid_scope") => Self::InvalidScope,
            Some("access_denied") => Self::AccessDenied,
            Some("server_error") => Self::ServerError,
            Some("temporarily_unavailable") => Self::TemporarilyUnavailable,
            _ => Self::Unknown,
        }
    }

    pub(crate) fn label(self) -> std::borrow::Cow<'static, str> {
        match self {
            Self::Pending => "authorization_pending",
            Self::SlowDown => "slow_down",
            Self::Declined => "authorization_declined",
            Self::Expired => "expired_token",
            Self::InvalidRequest => "invalid_request",
            Self::InvalidGrant => "invalid_grant",
            Self::InvalidClient => "invalid_client",
            Self::UnauthorizedClient => "unauthorized_client",
            Self::UnsupportedGrantType => "unsupported_grant_type",
            Self::InvalidScope => "invalid_scope",
            Self::AccessDenied => "access_denied",
            Self::ServerError => "server_error",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
            Self::Unknown => return t!("engine.entra.unknown_error").into(),
        }
        .into()
    }
}

pub(super) fn take_text(json: &mut Value, field: &str) -> Option<String> {
    match json.get_mut(field)?.take() {
        Value::String(value) => Some(value),
        _ => None,
    }
}

pub(super) fn seconds(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| value.as_str().and_then(|text| text.parse().ok()))
}

impl Reply {
    pub fn from_json(status: u16, mut json: Value) -> Self {
        Self {
            status,
            access_token: take_text(&mut json, "access_token").map(Secret::from),
            refresh_token: take_text(&mut json, "refresh_token").map(Secret::from),
            // The device_code authenticates polling. Only user_code is shown to the person signing in.
            device_code: take_text(&mut json, "device_code").map(Secret::from),
            user_code: take_text(&mut json, "user_code"),
            verification_uri: take_text(&mut json, "verification_uri"),
            failure: HttpFailure::from_status(status),
            oauth_status: OAuthStatus::parse(json.get("error").and_then(Value::as_str)),
            expires_in: json.get("expires_in").and_then(seconds),
            interval: json.get("interval").and_then(seconds),
        }
    }
}

/// A sign-in reply, or why the request failed.
fn finish(result: std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Reply> {
    let mut response = result.map_err(|_| {
        Error::new(ErrorCode::ConnectionFailed, t!("engine.http.sign_in_failed"))
            .with_hint(t!("engine.http.failed_hint"))
    })?;
    let status = response.status().as_u16();
    let retry_after = response.headers().get("Retry-After").and_then(|value| value.to_str().ok());
    let failure = HttpFailure::from_headers(status, retry_after);
    let text = zeroize::Zeroizing::new(response.body_mut().read_to_string().unwrap_or_default());
    let mut reply = Reply::from_json(status, serde_json::from_str(&text).unwrap_or(Value::Null));
    reply.failure = failure;
    Ok(reply)
}

/// POST an `application/x-www-form-urlencoded` body to Microsoft Entra ID's sign-in endpoints.
pub async fn post_form(url: String, fields: Vec<(&'static str, culprit_model::Secret)>) -> Result<Reply> {
    tokio::task::spawn_blocking(move || {
        let form: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.expose_secret())).collect();
        finish(agent().post(&url).header("Accept", "application/json").send_form(form))
    })
    .await
    .map_err(|_| Error::internal(t!("engine.http.sign_in_failed")))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_in_never_returns_the_transport_error_sentence() {
        let native = ureq::Error::Io(std::io::Error::other("private-http-canary"));
        let error = finish(Err(native)).err().expect("sign-in transport refused");
        assert_eq!(error.code, ErrorCode::ConnectionFailed);
        assert!(!format!("{error:?}").contains("private-http-canary"));
        assert!(!serde_json::to_string(&error).unwrap().contains("private-http-canary"));
    }

    #[test]
    fn blocking_reader_extracts_private_fields_and_keeps_the_interactive_body_limit() {
        let read = |size| {
            let mut bytes = br#"{"device_code":"test-code","expires_in":"42","message":false}"#.to_vec();
            bytes.resize(size, b' ');
            let response = ureq::http::Response::builder().status(400).body(ureq::Body::builder().data(bytes)).unwrap();
            finish(Ok(response)).unwrap()
        };
        let limit = 10 * 1024 * 1024;
        let reply = read(limit);
        assert_eq!(reply.status, 400);
        assert!(reply.device_code.is_some_and(|code| code.expose_secret() == "test-code"), "missing device credential");
        assert_eq!(reply.expires_in, Some(42));
        let oversized = read(limit + 1);
        assert_eq!(oversized.status, 400);
        assert!(oversized.device_code.is_none());
    }
}
