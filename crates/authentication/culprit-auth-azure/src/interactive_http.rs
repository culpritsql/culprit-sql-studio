//! Microsoft Entra ID device authorization and refresh requests. HTTPS only, no
//! redirects (a redirect would carry a bearer token or a sign-in code elsewhere), short timeouts. Blocking calls run on the
//! blocking pool.

use std::sync::OnceLock;
use std::time::Duration;

use culprit_core::{Error, ErrorCode, Result, Secret, t};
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
    pub(crate) message: Option<String>,
    pub(crate) error: Option<String>,
    pub(crate) error_description: Option<String>,
    pub(crate) expires_in: Option<u64>,
    pub(crate) interval: Option<u64>,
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
            message: take_text(&mut json, "message"),
            error: take_text(&mut json, "error"),
            error_description: take_text(&mut json, "error_description"),
            expires_in: json.get("expires_in").and_then(seconds),
            interval: json.get("interval").and_then(seconds),
        }
    }
}

/// A sign-in reply, or why the request failed.
fn finish(result: std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Reply> {
    let mut response = result.map_err(|e| {
        Error::new(ErrorCode::ConnectionFailed, t!("engine.http.sign_in_failed", error = e.to_string()))
            .with_hint(t!("engine.http.failed_hint"))
    })?;
    let status = response.status().as_u16();
    let text = zeroize::Zeroizing::new(response.body_mut().read_to_string().unwrap_or_default());
    Ok(Reply::from_json(status, serde_json::from_str(&text).unwrap_or(Value::Null)))
}

/// POST an `application/x-www-form-urlencoded` body to Microsoft Entra ID's sign-in endpoints.
pub async fn post_form(url: String, fields: Vec<(&'static str, culprit_core::Secret)>) -> Result<Reply> {
    tokio::task::spawn_blocking(move || {
        let form: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.expose_secret())).collect();
        finish(agent().post(&url).header("Accept", "application/json").send_form(form))
    })
    .await
    .map_err(|e| Error::internal(e.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(reply.message.is_none());
        let oversized = read(limit + 1);
        assert_eq!(oversized.status, 400);
        assert!(oversized.device_code.is_none());
    }
}
