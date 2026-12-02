//! The few HTTPS calls Culprit makes itself: Microsoft Entra ID sign-in and Azure Resource Manager listings. HTTPS only, no
//! redirects (a redirect would carry a bearer token or a sign-in code elsewhere), short timeouts. Blocking calls run on the
//! blocking pool.

use std::sync::OnceLock;
use std::time::Duration;

use culprit_core::error::{FailureClass, HttpFailure};
use culprit_core::{Error, ErrorCode, Result, locate_error, t};
use serde_json::Value;

/// One HTTPS request to a cloud's API.
const TIMEOUT: Duration = Duration::from_secs(20);
/// Native inventory reads that may run at once. A reader keeps its permit until it finishes, even after its caller
/// gave up, so abandoned searches can't pile up requests.
static INVENTORY_HTTP: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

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

/// A bounded JSON response with its status and classified header facts.
pub struct Reply {
    pub status: u16,
    pub json: Value,
    pub failure: HttpFailure,
}

/// One page of an Azure Resource Manager database listing. Responses stay bounded even when an ARM endpoint returns an
/// unpaged list.
pub async fn get_bearer_limited(url: String, token: culprit_core::Secret, limit: u64) -> Result<Reply> {
    let guard = culprit_core::limits::OperationGuard::new(TIMEOUT)?;
    let handle = guard.handle();
    let permit = INVENTORY_HTTP.acquire().await.map_err(|_| Error::internal(t!("engine.http.readers_unavailable")))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        handle.check()?;
        request_inventory(agent(), &url, &token, limit)
    })
    .await
    .map_err(|_| Error::internal(t!("engine.http.reader_stopped")))?
}

fn request_inventory(agent: &ureq::Agent, url: &str, token: &culprit_core::Secret, limit: u64) -> Result<Reply> {
    let response = agent
        .get(url)
        .header("Authorization", &format!("Bearer {}", token.expose_secret()))
        .header("Accept", "application/json")
        .call()
        .map_err(|_| Error::new(ErrorCode::ConnectionFailed, t!("engine.http.azure_databases_failed")))?;
    read_reply(response, limit)
}

fn read_reply(mut response: ureq::http::Response<ureq::Body>, limit: u64) -> Result<Reply> {
    let received_at = chrono::Utc::now();
    let status = response.status().as_u16();
    let retry_after = response.headers().get("Retry-After").and_then(|value| value.to_str().ok());
    let failure = HttpFailure::classify(status, retry_after, received_at);
    let diagnose = |error: Error| {
        if status != 200 { error.with_class(FailureClass::Http(failure)) } else { error }
    };
    let text = response.body_mut().with_config().limit(limit).read_to_string().map_err(|_| {
        diagnose(locate_error!(Error::new(ErrorCode::QueryFailed, t!("engine.http.azure_databases_too_large"))))
    })?;
    let json = serde_json::from_str(&text).map_err(|_| {
        diagnose(locate_error!(Error::new(ErrorCode::QueryFailed, t!("engine.http.azure_databases_invalid_json"))))
    })?;
    Ok(Reply { status, json, failure })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_fixture;

    #[test]
    fn arm_replies_classify_headers_even_when_json_cannot_be_read() {
        for (status, failure) in [
            (401, HttpFailure::Authentication),
            (403, HttpFailure::Authentication),
            (429, HttpFailure::Throttled { retry_after_seconds: Some(23) }),
            (503, HttpFailure::Server),
        ] {
            for (body, limit) in [("{}", 8), ("{", 8), ("private body", 1)] {
                let response = ureq::http::Response::builder()
                    .status(status)
                    .header("Retry-After", "23")
                    .body(ureq::Body::builder().data(body.as_bytes().to_vec()))
                    .unwrap();
                let reply = read_reply(response, limit);
                assert_eq!(reply.is_ok(), body == "{}");
                match reply {
                    Ok(reply) => {
                        assert_eq!(reply.json, serde_json::json!({}));
                        assert_eq!(reply.status, status);
                        assert_eq!(reply.failure, failure);
                    }
                    Err(error) => {
                        let message = if limit == 1 {
                            t!("engine.http.azure_databases_too_large")
                        } else {
                            t!("engine.http.azure_databases_invalid_json")
                        };
                        assert_eq!(error.message, message);
                        assert_eq!(error.diagnostic().unwrap().class, Some(FailureClass::Http(failure)));
                    }
                }
            }
        }
    }
    #[test]
    fn arm_replies_drop_request_header_and_malformed_body_from_the_whole_error() {
        use std::{io::Write, net::TcpListener};

        const REQUEST_MARKER: &str = "arm-request-canary";
        const HEADER_MARKER: &str = "arm-header-canary";
        const BODY_MARKER: &str = "arm-body-canary";

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/databases?cursor={REQUEST_MARKER}", listener.local_addr().unwrap());
        let fixture = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let request = String::from_utf8(http_fixture::request(&mut socket).unwrap()).unwrap();
            let body = format!("{{{BODY_MARKER}");
            write!(
                socket,
                "HTTP/1.1 429 Rejected\r\nRetry-After: 23\r\nX-Failure-Fixture: {HEADER_MARKER}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ).unwrap();
            request
        });

        let loopback: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .proxy(None)
            .timeout_global(Some(TIMEOUT))
            .build()
            .into();
        let error = request_inventory(&loopback, &url, &"fixture".into(), 64).err().unwrap();
        let request = fixture.join().unwrap();
        assert!(request.starts_with(&format!("GET /databases?cursor={REQUEST_MARKER} ")));
        assert_eq!(error.message, t!("engine.http.azure_databases_invalid_json"));
        assert_eq!(
            error.diagnostic().unwrap().class,
            Some(FailureClass::Http(HttpFailure::Throttled { retry_after_seconds: Some(23) }))
        );
        let whole_error = format!("{error:?}");
        for marker in [REQUEST_MARKER, HEADER_MARKER, BODY_MARKER] {
            assert!(!whole_error.contains(marker), "remote data entered the ARM error");
        }
    }
}
