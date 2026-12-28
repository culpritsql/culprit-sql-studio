//! Microsoft Entra ID device authorization and refresh requests. HTTPS only, no
//! redirects (a redirect would carry a bearer token or a sign-in code elsewhere), short timeouts. Blocking calls run on the
//! blocking pool.

use std::sync::OnceLock;
use std::time::Duration;

use culprit_model::{
    Error, ErrorCode, Result, Secret,
    error::{FailureClass, HttpFailure},
    t,
};
use serde_json::Value;

/// One HTTPS request to a cloud's API.
const TIMEOUT: Duration = Duration::from_secs(20);
/// OAuth token replies carry access, refresh, and device tokens in one JSON body; 256 KiB leaves
/// headroom for Entra tokens while strictly bounding memory before decoding.
const MAX_REPLY_BYTES: u64 = 256 * 1024;
const MAX_CONCURRENT_SIGN_IN_REQUESTS: usize = 4;
static SIGN_IN_REQUESTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_CONCURRENT_SIGN_IN_REQUESTS);

fn agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        culprit_http::HttpClientOptions::direct(TIMEOUT)
            .proxy(culprit_http::ProxyPolicy::Ambient)
            .user_agent(concat!("culprit/", env!("CARGO_PKG_VERSION")))
            .build()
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

/// Read an HTTP response body into a zeroized buffer while enforcing `limit` on the stream itself
/// (never allocating from `Content-Length` and never buffering more than `limit + 1` bytes).
pub(crate) fn read_bounded_body(
    body: &mut ureq::Body,
    limit: u64,
) -> std::result::Result<zeroize::Zeroizing<Vec<u8>>, ()> {
    use std::io::Read;
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    body.as_reader().take(limit.saturating_add(1)).read_to_end(&mut bytes).map_err(|_| ())?;
    if bytes.len() as u64 > limit {
        return Err(());
    }
    Ok(bytes)
}

fn sign_in_failed() -> Error {
    Error::new(ErrorCode::ConnectionFailed, t!("engine.http.sign_in_failed")).with_hint(t!("engine.http.failed_hint"))
}

/// A sign-in reply, or why the request failed.
pub(crate) fn finish(result: std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Reply> {
    let mut response = result.map_err(|_| sign_in_failed())?;
    let status = response.status().as_u16();
    let retry_after = response.headers().get("Retry-After").and_then(|value| value.to_str().ok());
    let failure = HttpFailure::from_headers(status, retry_after);
    let classify = |error: Error| {
        if status == 200 { error } else { error.with_class(FailureClass::Http(failure)) }
    };
    let bytes = read_bounded_body(response.body_mut(), MAX_REPLY_BYTES).map_err(|()| classify(sign_in_failed()))?;
    let text = std::str::from_utf8(&bytes).map_err(|_| classify(sign_in_failed()))?;
    let json: Value = serde_json::from_str(text).map_err(|_| classify(sign_in_failed()))?;
    let mut reply = Reply::from_json(status, json);
    reply.failure = failure;
    Ok(reply)
}

/// POST an `application/x-www-form-urlencoded` body to Microsoft Entra ID's sign-in endpoints.
pub async fn post_form(url: String, fields: Vec<(&'static str, culprit_model::Secret)>) -> Result<Reply> {
    sign_in(move || {
        let form: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.expose_secret())).collect();
        agent().post(&url).header("Accept", "application/json").send_form(form)
    })
    .await
}

async fn sign_in(
    request: impl FnOnce() -> std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error> + Send + 'static,
) -> Result<Reply> {
    let permit = SIGN_IN_REQUESTS.acquire().await.map_err(|_| Error::internal(t!("engine.http.sign_in_failed")))?;
    let language = culprit_model::i18n::LanguageContext::current();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        language.run(|| finish(request()))
    })
    .await
    .map_err(|_| Error::internal(t!("engine.http.sign_in_failed")))?
}

#[cfg(test)]
mod tests {
    use super::{MAX_REPLY_BYTES, finish};
    use culprit_model::{
        ErrorCode,
        error::{FailureClass, HttpFailure},
    };
    use std::io::{self, Read};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    const EXPECTED_MAX_REPLY_BYTES: usize = MAX_REPLY_BYTES as usize;

    struct CountingReader {
        prefix: Vec<u8>,
        prefix_pos: usize,
        remaining: usize,
        read_total: Arc<AtomicUsize>,
    }

    impl Read for CountingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.prefix_pos < self.prefix.len() {
                let n = (self.prefix.len() - self.prefix_pos).min(buf.len());
                buf[..n].copy_from_slice(&self.prefix[self.prefix_pos..self.prefix_pos + n]);
                self.prefix_pos += n;
                self.read_total.fetch_add(n, Ordering::SeqCst);
                return Ok(n);
            }
            if self.remaining == 0 {
                return Ok(0);
            }
            let n = self.remaining.min(buf.len());
            buf[..n].fill(b' ');
            self.remaining -= n;
            self.read_total.fetch_add(n, Ordering::SeqCst);
            Ok(n)
        }
    }

    struct FailingReader {
        chunk: Vec<u8>,
        sent: bool,
    }

    impl Read for FailingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.sent {
                self.sent = true;
                let n = self.chunk.len().min(buf.len());
                buf[..n].copy_from_slice(&self.chunk[..n]);
                return Ok(n);
            }
            Err(io::Error::new(io::ErrorKind::UnexpectedEof, "stream-read-error-canary"))
        }
    }

    fn assert_no_canary(error: &culprit_model::Error, canary: &str, label: &str) {
        assert!(!error.message.contains(canary), "{label}: message leaked {canary}");
        assert!(!error.to_string().contains(canary), "{label}: Display leaked {canary}");
        assert!(!format!("{error:?}").contains(canary), "{label}: Debug leaked {canary}");
        assert!(!serde_json::to_string(error).unwrap().contains(canary), "{label}: JSON leaked {canary}");
    }

    #[tokio::test]
    async fn concurrent_sign_in_failures_keep_their_own_request_language() {
        use culprit_model::i18n::LanguageContext;

        let french = LanguageContext::try_new("fr").unwrap();
        let english = LanguageContext::english();
        let offline = || Err(ureq::Error::Io(io::Error::other("no response")));
        let (fr, en) =
            tokio::join!(french.run_async(super::sign_in(offline)), english.run_async(super::sign_in(offline)));
        let fr = fr.err().expect("French failure");
        let en = en.err().expect("English failure");
        assert_ne!(fr.message, en.message);
        assert_ne!(fr.hint, en.hint);
        for (error, language) in [(fr, french), (en, english)] {
            let expected = language.run(super::sign_in_failed);
            assert_eq!(error.code, ErrorCode::ConnectionFailed);
            assert_eq!(error.message, expected.message);
            assert_eq!(error.hint, expected.hint);
        }
    }

    #[tokio::test]
    async fn concurrent_sign_in_requests_are_bounded_by_the_blocking_semaphore() {
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..10 {
            let (active, peak) = (active.clone(), peak.clone());
            tasks.push(tokio::spawn(async move {
                super::sign_in(move || {
                    let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(current, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    active.fetch_sub(1, Ordering::SeqCst);
                    Err(ureq::Error::Io(io::Error::other("bounded-worker")))
                })
                .await
            }));
        }
        for task in tasks {
            let err = task.await.unwrap().err().expect("offline fixture failure");
            assert_eq!(err.code, ErrorCode::ConnectionFailed);
        }
        let observed_peak = peak.load(Ordering::SeqCst);
        assert!(
            (1..=super::MAX_CONCURRENT_SIGN_IN_REQUESTS).contains(&observed_peak),
            "expected peak concurrency within 1..={}, observed {observed_peak}",
            super::MAX_CONCURRENT_SIGN_IN_REQUESTS
        );
    }

    #[test]
    fn signing_in_never_returns_the_transport_error_sentence() {
        let native = ureq::Error::Io(std::io::Error::other("private-http-canary"));
        let error = finish(Err(native)).err().expect("sign-in transport refused");
        assert_eq!(error.code, ErrorCode::ConnectionFailed);
        assert_no_canary(&error, "private-http-canary", "transport");
    }

    #[test]
    fn blocking_reader_extracts_private_fields_and_enforces_bounded_typed_errors() {
        let limit = EXPECTED_MAX_REPLY_BYTES;

        // 1. Exact cap (256 KiB) succeeds and extracts private fields.
        let mut exact = br#"{"device_code":"test-code","expires_in":"42","message":false}"#.to_vec();
        exact.resize(limit, b' ');
        let response = ureq::http::Response::builder().status(400).body(ureq::Body::builder().data(exact)).unwrap();
        let reply = finish(Ok(response)).expect("reply at exact 256 KiB cap must succeed");
        assert_eq!(reply.status, 400);
        assert!(reply.device_code.is_some_and(|code| code.expose_secret() == "test-code"), "missing device credential");
        assert_eq!(reply.expires_in, Some(42));

        // 2. Cap + 1 is refused with typed ConnectionFailed, status-only FailureClass, zero body echo,
        // and bounded streaming read (never reads an unbounded 2 MiB body into memory).
        let read_total = Arc::new(AtomicUsize::new(0));
        let prefix = br#"{"device_code":"CANARY_OVERCAP_TOKEN"}"#.to_vec();
        let reader =
            CountingReader { remaining: 2 * 1024 * 1024, prefix, prefix_pos: 0, read_total: read_total.clone() };
        let oversized = ureq::http::Response::builder().status(400).body(ureq::Body::builder().reader(reader)).unwrap();
        let err = finish(Ok(oversized)).err().expect("reply over 256 KiB cap must return typed Err");
        assert_eq!(err.code, ErrorCode::ConnectionFailed);
        assert_eq!(err.diagnostic().and_then(|d| d.class), Some(FailureClass::Http(HttpFailure::Other)));
        assert_no_canary(&err, "CANARY_OVERCAP_TOKEN", "over-cap");
        assert!(
            read_total.load(Ordering::SeqCst) <= limit + 8 * 1024,
            "must stop reading near cap, read {} bytes",
            read_total.load(Ordering::SeqCst)
        );

        let mut cap_plus_one = br#"{"device_code":"CANARY_CAP_PLUS_ONE"}"#.to_vec();
        cap_plus_one.resize(limit + 1, b' ');
        let response =
            ureq::http::Response::builder().status(200).body(ureq::Body::builder().data(cap_plus_one)).unwrap();
        let err = finish(Ok(response)).err().expect("cap + 1 must be refused");
        assert_eq!(err.code, ErrorCode::ConnectionFailed);
        assert_eq!(err.diagnostic().and_then(|d| d.class), None);
        assert_no_canary(&err, "CANARY_CAP_PLUS_ONE", "cap+1");

        // 3. Mid-stream read error / truncated transport returns typed Err with zero body or io::Error leak.
        let failing =
            ureq::http::Response::builder()
                .status(503)
                .body(ureq::Body::builder().reader(FailingReader {
                    chunk: br#"{"access_token":"CANARY_STREAM_PARTIAL""#.to_vec(),
                    sent: false,
                }))
                .unwrap();
        let err = finish(Ok(failing)).err().expect("mid-stream read error must return typed Err");
        assert_eq!(err.code, ErrorCode::ConnectionFailed);
        assert_eq!(err.diagnostic().and_then(|d| d.class), Some(FailureClass::Http(HttpFailure::Server)));
        assert_no_canary(&err, "CANARY_STREAM_PARTIAL", "stream-error-body");
        assert_no_canary(&err, "stream-read-error-canary", "stream-error-io");

        // 4. Truncated JSON body returns typed Err with zero body leak.
        let truncated = ureq::http::Response::builder()
            .status(200)
            .body(ureq::Body::builder().data(br#"{"access_token":"CANARY_TRUNCATED_JSON"#.to_vec()))
            .unwrap();
        let err = finish(Ok(truncated)).err().expect("truncated JSON must return typed Err");
        assert_eq!(err.code, ErrorCode::ConnectionFailed);
        assert_no_canary(&err, "CANARY_TRUNCATED_JSON", "truncated-json");

        // 5. Non-UTF-8 body returns typed Err with zero body leak.
        let mut non_utf8 = vec![0xff, 0xfe];
        non_utf8.extend_from_slice(b"CANARY_NONUTF8_BODY");
        let response = ureq::http::Response::builder().status(401).body(ureq::Body::builder().data(non_utf8)).unwrap();
        let err = finish(Ok(response)).err().expect("non-UTF-8 body must return typed Err");
        assert_eq!(err.code, ErrorCode::ConnectionFailed);
        assert_eq!(err.diagnostic().and_then(|d| d.class), Some(FailureClass::Http(HttpFailure::Authentication)));
        assert_no_canary(&err, "CANARY_NONUTF8_BODY", "non-utf8");

        // 6. Invalid JSON body on non-200 preserves status-only HttpFailure (including Retry-After) and leaks nothing.
        let invalid = ureq::http::Response::builder()
            .status(429)
            .header("Retry-After", "19")
            .body(ureq::Body::builder().data(b"not-json CANARY_INVALID_JSON".to_vec()))
            .unwrap();
        let err = finish(Ok(invalid)).err().expect("invalid JSON must return typed Err");
        assert_eq!(err.code, ErrorCode::ConnectionFailed);
        assert_eq!(
            err.diagnostic().and_then(|d| d.class),
            Some(FailureClass::Http(HttpFailure::Throttled { retry_after_seconds: Some(19) }))
        );
        assert_no_canary(&err, "CANARY_INVALID_JSON", "invalid-json");
    }
}
