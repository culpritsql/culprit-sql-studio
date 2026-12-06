//! Shared bounded HTTP client policy for native adapters, providers, and host utilities.
//!
//! Every `ureq::Agent` in the workspace is built here so TLS certificate verification and
//! hostname checks cannot be disabled, status codes are handled explicitly, timeouts stay
//! bounded, and response bodies are read within explicit size limits without logging
//! headers or payloads.
use chrono::{DateTime, Utc};
use culprit_model::error::{FailureClass, HttpFailure};
use std::{sync::Arc, time::Duration};
use ureq::{
    http::Response,
    tls::{Certificate, RootCerts, TlsConfig},
};

/// Upper bound applied to TCP/TLS connection establishment unless a caller sets a shorter global timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Default response-size ceiling for bounded HTTP body reads when a caller does not specify a tighter cap.
pub const DEFAULT_MAX_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;

/// Hard upper bound on HTTP redirect hops even when redirects are explicitly enabled.
pub const MAX_REDIRECTS: u32 = 10;

/// Proxy resolution policy for outbound HTTP requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyPolicy {
    /// Connect directly without consulting ambient proxy environment variables.
    Direct,
    /// Allow `ureq`'s standard ambient proxy resolution for user-facing HTTPS calls.
    Ambient,
}

/// Safe-by-default options for constructing a `ureq::Agent`.
///
/// Defaults: HTTPS-only, no ambient proxy, redirects disabled, HTTP error statuses returned
/// to the caller for explicit classification, bounded connect and global timeouts, and
/// verified WebPKI TLS roots. There is no option to disable certificate or hostname verification.
#[derive(Clone)]
pub struct HttpClientOptions {
    https_only: bool,
    proxy: ProxyPolicy,
    max_redirects: u32,
    connect_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    global_timeout: Option<Duration>,
    user_agent: Option<&'static str>,
    root_certs: Option<Arc<Vec<Certificate<'static>>>>,
}

impl HttpClientOptions {
    /// Start from Culprit's standard direct HTTPS-only policy with a bounded global timeout.
    pub fn direct(timeout: Duration) -> Self {
        Self {
            https_only: true,
            proxy: ProxyPolicy::Direct,
            max_redirects: 0,
            connect_timeout: Some(timeout.min(DEFAULT_CONNECT_TIMEOUT)),
            read_timeout: None,
            global_timeout: Some(timeout),
            user_agent: None,
            root_certs: None,
        }
    }

    /// Control whether plaintext HTTP is rejected. Callers must validate the endpoint before permitting HTTP.
    pub fn https_only(mut self, https_only: bool) -> Self {
        self.https_only = https_only;
        self
    }

    /// Select whether requests bypass or consult ambient proxy settings.
    pub fn proxy(mut self, proxy: ProxyPolicy) -> Self {
        self.proxy = proxy;
        self
    }

    /// Override the connection establishment timeout.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }

    /// Set a per-phase response header and body read timeout.
    pub fn read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = Some(timeout);
        self
    }

    /// Override the overall request timeout.
    pub fn global_timeout(mut self, timeout: Duration) -> Self {
        self.global_timeout = Some(timeout);
        self
    }

    /// Set the maximum redirect hops (default `0`, capped at [`MAX_REDIRECTS`]). Use only on unauthenticated endpoints such as release downloads.
    pub fn max_redirects(mut self, max_redirects: u32) -> Self {
        self.max_redirects = max_redirects.min(MAX_REDIRECTS);
        self
    }

    /// Set a static `User-Agent` header value.
    pub fn user_agent(mut self, user_agent: &'static str) -> Self {
        self.user_agent = Some(user_agent);
        self
    }

    /// Replace the default WebPKI root store with an explicit set of trusted CA certificates.
    pub fn root_certs(mut self, certs: Arc<Vec<Certificate<'static>>>) -> Self {
        self.root_certs = Some(certs);
        self
    }

    /// Build a `ureq::Agent` enforcing verified TLS and all configured limits.
    pub fn build(&self) -> ureq::Agent {
        let mut builder = ureq::Agent::config_builder()
            .https_only(self.https_only)
            .max_redirects(self.max_redirects)
            .http_status_as_error(false)
            .timeout_connect(self.connect_timeout)
            .timeout_recv_response(self.read_timeout)
            .timeout_recv_body(self.read_timeout)
            .timeout_global(self.global_timeout);
        if self.proxy == ProxyPolicy::Direct {
            builder = builder.proxy(None);
        }
        if let Some(user_agent) = self.user_agent {
            builder = builder.user_agent(user_agent);
        }
        if let Some(certs) = &self.root_certs {
            builder = builder.tls_config(TlsConfig::builder().root_certs(RootCerts::Specific(certs.clone())).build());
        }
        builder.build().into()
    }
}

/// Build a direct, redirect-disabled agent for credentialed adapters.
/// The caller validates its endpoint before choosing whether to permit HTTP.
pub fn direct_agent(https_only: bool, timeout: Duration) -> ureq::Agent {
    HttpClientOptions::direct(timeout).https_only(https_only).build()
}

/// Classify a rejection at receipt so a date-form Retry-After uses the same clock as its response.
pub fn rejection_class<T>(response: &Response<T>, received_at: DateTime<Utc>) -> FailureClass {
    let retry_after = response.headers().get("Retry-After").and_then(|value| value.to_str().ok());
    FailureClass::Http(HttpFailure::classify(response.status().as_u16(), retry_after, received_at))
}

/// Read an HTTP response body into memory while enforcing a hard byte ceiling.
pub fn read_bounded_bytes(
    response: &mut Response<ureq::Body>,
    limit: u64,
) -> std::result::Result<Vec<u8>, ureq::Error> {
    response.body_mut().with_config().limit(limit).read_to_vec()
}

/// Read a UTF-8 HTTP response body into memory while enforcing a hard byte ceiling.
pub fn read_bounded_string(
    response: &mut Response<ureq::Body>,
    limit: u64,
) -> std::result::Result<String, ureq::Error> {
    response.body_mut().with_config().limit(limit).read_to_string()
}

#[cfg(test)]
mod tests {
    use crate::{
        DEFAULT_CONNECT_TIMEOUT, HttpClientOptions, MAX_REDIRECTS, ProxyPolicy, direct_agent, read_bounded_bytes,
        read_bounded_string, rejection_class,
    };
    use chrono::{DateTime, Utc};
    use culprit_model::error::{FailureClass, HttpFailure};
    use std::time::Duration;
    use ureq::{Body, http::Response, tls::RootCerts};

    #[test]
    fn credentialed_adapter_agents_never_follow_redirects_or_use_an_ambient_proxy() {
        let timeout = Duration::from_secs(3);
        for https_only in [true, false] {
            let agent = direct_agent(https_only, timeout);
            let config = agent.config();
            assert_eq!(config.https_only(), https_only);
            assert!(config.proxy().is_none());
            assert_eq!(config.max_redirects(), 0);
            assert!(!config.http_status_as_error());
            assert_eq!(config.timeouts().connect, Some(timeout));
            assert_eq!(config.timeouts().global, Some(timeout));
            assert!(!config.tls_config().disable_verification());
            assert!(matches!(config.tls_config().root_certs(), RootCerts::WebPki));
        }
    }

    #[test]
    fn options_support_explicit_redirects_timeouts_and_proxy_without_disabling_tls() {
        let agent = HttpClientOptions::direct(Duration::from_secs(300))
            .proxy(ProxyPolicy::Ambient)
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(20))
            .max_redirects(5)
            .user_agent("culprit-test/1.0")
            .build();
        let config = agent.config();
        assert!(config.https_only());
        assert_eq!(config.max_redirects(), 5);
        assert!(!config.http_status_as_error());
        assert_eq!(config.timeouts().connect, Some(Duration::from_secs(10)));
        assert_eq!(config.timeouts().recv_response, Some(Duration::from_secs(20)));
        assert_eq!(config.timeouts().recv_body, Some(Duration::from_secs(20)));
        assert_eq!(config.timeouts().global, Some(Duration::from_secs(300)));
        assert!(!config.tls_config().disable_verification());

        let capped = HttpClientOptions::direct(Duration::from_secs(120)).build();
        assert_eq!(capped.config().timeouts().connect, Some(DEFAULT_CONNECT_TIMEOUT));

        let redirects_capped = HttpClientOptions::direct(Duration::from_secs(30)).max_redirects(100).build();
        assert_eq!(redirects_capped.config().max_redirects(), MAX_REDIRECTS);
    }

    #[test]
    fn bounded_body_readers_enforce_their_byte_cap() {
        let mut ok = Response::builder().status(200).body(Body::builder().data(b"hello".to_vec())).unwrap();
        assert_eq!(read_bounded_bytes(&mut ok, 5).unwrap(), b"hello");

        let mut too_large = Response::builder().status(200).body(Body::builder().data(b"hello!".to_vec())).unwrap();
        assert!(read_bounded_bytes(&mut too_large, 5).is_err());

        let mut text = Response::builder().status(200).body(Body::builder().data(b"ok".to_vec())).unwrap();
        assert_eq!(read_bounded_string(&mut text, 2).unwrap(), "ok");
    }

    #[test]
    fn retry_after_and_http_authentication_keep_the_model_classification() {
        let date = "Sun, 06 Nov 1994 08:49:37 GMT";
        let received_at = DateTime::parse_from_rfc2822("Sun, 06 Nov 1994 08:49:30 +0000").unwrap().with_timezone(&Utc);
        for (status, header, expected) in [
            (429, "17", HttpFailure::Throttled { retry_after_seconds: Some(17) }),
            (429, date, HttpFailure::Throttled { retry_after_seconds: Some(7) }),
            (401, "17", HttpFailure::Authentication),
        ] {
            let response = Response::builder().status(status).header("Retry-After", header).body(()).unwrap();
            assert_eq!(rejection_class(&response, received_at), FailureClass::Http(expected));
        }
    }
}
