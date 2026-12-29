//! Shared bounded HTTP client policy for native adapters, providers, and host utilities.
//!
//! Every `ureq::Agent` in the workspace is built here so TLS certificate verification and
//! hostname checks cannot be disabled, status codes are handled explicitly, timeouts stay
//! bounded, and response bodies are read within explicit size limits without logging
//! headers or payloads.
use chrono::{DateTime, Utc};
use culprit_model::error::{FailureClass, HttpFailure};
use culprit_model::proxy_endpoint::{self, ProxyEndpoint, ProxyScheme};
use std::{
    cell::RefCell,
    ffi::OsString,
    sync::Arc,
    time::{Duration, Instant},
};
use ureq::{
    Agent, Body, Proxy, ProxyProtocol, SendBody,
    http::{Method, Request, Response, Uri, header},
    middleware::{Middleware, MiddlewareNext},
    tls::{Certificate, RootCerts, TlsConfig},
    unversioned::{
        resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver},
        transport::{Buffers, ConnectionDetails, Connector, DefaultConnector, NextTimeout, Transport},
    },
};

/// Upper bound applied to TCP/TLS connection establishment unless a caller sets a shorter global timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// For one object of an archive with its transfer. The largest take a while on a slow line.
const OBJECT_TIMEOUT: Duration = Duration::from_secs(120);

/// An archive answers within seconds once it has the whole request, however large the object is. One that is silent for
/// longer doesn't answer at all, and whoever waits for it should hear so.
const ARCHIVE_ANSWER_TIMEOUT: Duration = Duration::from_secs(30);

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
    global_timeout: Option<Duration>,
    answer_timeout: Option<Duration>,
    user_agent: Option<&'static str>,
    root_certs: Option<Arc<Vec<Certificate<'static>>>>,
    marks_unserved: bool,
}

impl HttpClientOptions {
    /// Start from Culprit's standard direct HTTPS-only policy with a bounded global timeout.
    pub fn direct(timeout: Duration) -> Self {
        Self {
            https_only: true,
            proxy: ProxyPolicy::Direct,
            max_redirects: 0,
            connect_timeout: Some(timeout.min(DEFAULT_CONNECT_TIMEOUT)),
            global_timeout: Some(timeout),
            answer_timeout: None,
            user_agent: None,
            root_certs: None,
            marks_unserved: false,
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

    /// Bound the time from the end of the request to the headers of its answer. By default only the global timeout does.
    pub fn answer_timeout(mut self, timeout: Duration) -> Self {
        self.answer_timeout = Some(timeout);
        self
    }

    /// Set the maximum redirect hops (default `0`, capped at [`MAX_REDIRECTS`]). Redirects are only honored when
    /// `https_only` is enabled; non-HTTPS clients always disable redirects, and authorization headers are never
    /// forwarded across redirects.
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

    /// Mark the error of a request that no HTTP server took, so that [`take_unserved`] can tell it from a lost reply.
    pub fn marks_unserved(mut self) -> Self {
        self.marks_unserved = true;
        self
    }

    /// Build a `ureq::Agent` enforcing verified TLS and all configured limits.
    pub fn build(&self) -> ureq::Agent {
        self.build_with_env(|name| std::env::var_os(name))
    }

    /// Build a `ureq::Agent` using an explicit environment reader for ambient proxy resolution.
    pub fn build_with_env(&self, env: impl Fn(&str) -> Option<OsString>) -> ureq::Agent {
        // Non-HTTPS-only agents never follow redirects, and HTTPS-only agents reject any non-HTTPS redirect hop.
        let effective_max_redirects = if self.https_only { self.max_redirects.min(MAX_REDIRECTS) } else { 0 };
        let ambient_proxy = match self.proxy {
            ProxyPolicy::Direct => Ok(None),
            ProxyPolicy::Ambient => resolve_ambient_proxy(&env),
        };
        let proxy_invalid = ambient_proxy.is_err();
        let resolved_proxy = ambient_proxy.ok().flatten();

        let make_builder = |max_redirects: u32, proxy: Option<Proxy>| {
            let mut builder = ureq::Agent::config_builder()
                .https_only(self.https_only)
                .max_redirects(max_redirects)
                .redirect_auth_headers(ureq::config::RedirectAuthHeaders::Never)
                .http_status_as_error(false)
                .timeout_connect(self.connect_timeout)
                .timeout_global(self.global_timeout)
                .timeout_recv_response(self.answer_timeout)
                .proxy(proxy);
            if let Some(user_agent) = self.user_agent {
                builder = builder.user_agent(user_agent);
            }
            if let Some(certs) = &self.root_certs {
                builder =
                    builder.tls_config(TlsConfig::builder().root_certs(RootCerts::Specific(certs.clone())).build());
            }
            builder
        };

        let mut outer = make_builder(effective_max_redirects, resolved_proxy.clone());
        if proxy_invalid {
            outer = outer.middleware(RejectInvalidAmbientProxy);
        } else if effective_max_redirects > 0 {
            let inner: Agent = make_builder(0, resolved_proxy).build().into();
            outer = outer.middleware(SafeRedirectMiddleware {
                inner,
                max_redirects: effective_max_redirects,
                https_only: self.https_only,
                global_timeout: self.global_timeout,
            });
        }
        if self.marks_unserved {
            let (connector, resolver) = (Marking(DefaultConnector::default()), Marking(DefaultResolver::default()));
            return Agent::with_parts(outer.build(), connector, resolver);
        }
        outer.build().into()
    }
}

/// The error of a request that no HTTP server took. Either it never left, because its host wasn't found, didn't accept
/// the connection or failed the TLS handshake, or something answered that doesn't speak HTTP. Where it failed is the
/// proof. The kind of the error isn't, because a lost reply can have the same one.
#[derive(Debug)]
struct Unserved(ureq::Error);

impl std::fmt::Display for Unserved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(safe_error_reason(&self.0))
    }
}

impl std::error::Error for Unserved {}

/// Whether no HTTP server took the request, and the error itself. Only an agent built with
/// [`HttpClientOptions::marks_unserved`] knows. For any other, the answer is `false`.
pub fn take_unserved(error: ureq::Error) -> (bool, ureq::Error) {
    match error {
        ureq::Error::Other(other) => match other.downcast::<Unserved>() {
            Ok(unserved) => (true, unserved.0),
            Err(other) => (false, ureq::Error::Other(other)),
        },
        error => (false, error),
    }
}

/// Everything ureq does before it writes a request goes through its resolver and its connector, and each answer comes
/// through the transport that the connector gives it.
#[derive(Debug)]
struct Marking<T>(T);

fn unserved(error: ureq::Error) -> ureq::Error {
    ureq::Error::Other(Box::new(Unserved(error)))
}

impl<T: Resolver> Resolver for Marking<T> {
    fn resolve(
        &self,
        uri: &Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> std::result::Result<ResolvedSocketAddrs, ureq::Error> {
        self.0.resolve(uri, config, timeout).map_err(unserved)
    }
}

impl<T: Connector> Connector for Marking<T> {
    type Out = OnlyHttp<T::Out>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<()>,
    ) -> std::result::Result<Option<Self::Out>, ureq::Error> {
        let transport = self.0.connect(details, chained).map_err(unserved)?;
        Ok(transport.map(|transport| OnlyHttp { transport, answered: false }))
    }
}

thread_local! {
    /// What the request on this thread asks before it sends anything.
    static MAY_SEND: RefCell<Option<Box<dyn Fn() -> bool>>> = const { RefCell::new(None) };
}

/// Make a request that asks `may_send` once its connection is open, right before each part of it is sent. Opening one can
/// take long, and by then nobody may want the request any more. The answer `false` closes the connection, and the
/// request counts as unserved. Only an agent of [`HttpClientOptions::marks_unserved`] asks.
///
/// ureq has no place for this in a request. It does all of its work on the calling thread, so the question waits there.
pub fn send_if<T>(may_send: impl Fn() -> bool + 'static, request: impl FnOnce() -> T) -> T {
    struct Forget;
    impl Drop for Forget {
        fn drop(&mut self) {
            MAY_SEND.take();
        }
    }
    MAY_SEND.set(Some(Box::new(may_send)));
    let _forget = Forget;
    request()
}

/// Asks whether a request may still be sent, and refuses the first answer of a connection by its first bytes, if they
/// aren't those of HTTP.
#[derive(Debug)]
struct OnlyHttp<T> {
    transport: T,
    answered: bool,
}

impl<T: Transport> Transport for OnlyHttp<T> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.transport.buffers()
    }
    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> std::result::Result<(), ureq::Error> {
        if !MAY_SEND.with_borrow(|ask| ask.as_ref().is_none_or(|may_send| may_send())) {
            return Err(unserved(ureq::Error::Other(Box::new(NotWanted))));
        }
        self.transport.transmit_output(amount, timeout)
    }
    fn await_input(&mut self, timeout: NextTimeout) -> std::result::Result<bool, ureq::Error> {
        let progress = self.transport.await_input(timeout)?;
        if !self.answered {
            // ureq leaves the bytes in the buffer until the whole header is there.
            match begins_as_http(self.transport.buffers().input()) {
                Some(false) => return Err(unserved(ureq::Error::Other(Box::new(NotHttp)))),
                begins => self.answered = begins.is_some(),
            }
        }
        Ok(progress)
    }
    fn is_open(&mut self) -> bool {
        self.transport.is_open()
    }
    fn is_tls(&self) -> bool {
        self.transport.is_tls()
    }
}

/// Whether an answer begins with a status line, which may have empty lines before it. `None` while too few bytes came.
fn begins_as_http(answer: &[u8]) -> Option<bool> {
    const STATUS_LINE: &[u8] = b"HTTP/";
    let start = answer.iter().position(|byte| !matches!(byte, b'\r' | b'\n')).unwrap_or(answer.len());
    let first = &answer[start..answer.len().min(start + STATUS_LINE.len())];
    if STATUS_LINE.starts_with(first) { (first.len() == STATUS_LINE.len()).then_some(true) } else { Some(false) }
}

#[derive(Debug)]
struct NotWanted;

impl std::fmt::Display for NotWanted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("nobody waits for this request any more")
    }
}

impl std::error::Error for NotWanted {}

#[derive(Debug)]
struct NotHttp;

impl std::fmt::Display for NotHttp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the answer isn't HTTP")
    }
}

impl std::error::Error for NotHttp {}

// Ambient proxy selection is for HTTPS requests. Validate even inactive variables so an
// invalid environment never silently causes a direct connection.
const HTTPS_PROXY_ENV: &[&str] = &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"];
const HTTP_ONLY_PROXY_ENV: &[&str] = &["HTTP_PROXY", "http_proxy"];
const AMBIENT_NO_PROXY_ENV: &[&str] = &["NO_PROXY", "no_proxy"];

fn parse_proxy_url(raw: &str) -> std::result::Result<(ProxyProtocol, &str, Option<u16>), ureq::Error> {
    let endpoint = ProxyEndpoint::parse(raw).ok_or(ureq::Error::InvalidProxyUrl)?;
    let protocol = match endpoint.scheme {
        ProxyScheme::Http => ProxyProtocol::Http,
        ProxyScheme::Https => ProxyProtocol::Https,
        ProxyScheme::Socks4 => ProxyProtocol::Socks4,
        ProxyScheme::Socks4A => ProxyProtocol::Socks4A,
        ProxyScheme::Socks5 => ProxyProtocol::Socks5,
        ProxyScheme::Socks5h => ProxyProtocol::Socks5h,
    };
    Ok((protocol, endpoint.host, endpoint.port))
}

/// Validate a proxy URL, rejecting embedded credentials, queries, fragments, non-root paths,
/// control characters, and malformed hosts or ports without echoing the URL.
pub fn validate_proxy_url(raw: &str) -> std::result::Result<&str, ureq::Error> {
    parse_proxy_url(raw)?;
    Ok(raw)
}

fn validate_no_proxy(raw: &str) -> std::result::Result<&str, ureq::Error> {
    proxy_endpoint::validate_bypass_list(raw).ok_or(ureq::Error::InvalidProxyUrl)
}

fn resolve_ambient_proxy(env: &impl Fn(&str) -> Option<OsString>) -> std::result::Result<Option<Proxy>, ureq::Error> {
    let mut no_proxy_value: Option<String> = None;
    for &name in AMBIENT_NO_PROXY_ENV {
        let Some(raw) = env(name) else {
            continue;
        };
        let text = raw.to_str().ok_or(ureq::Error::InvalidProxyUrl)?;
        if text.is_empty() {
            continue;
        }
        let validated = validate_no_proxy(text)?;
        if no_proxy_value.is_none() {
            no_proxy_value = Some(validated.to_owned());
        }
    }

    let mut chosen: Option<String> = None;
    for &name in HTTPS_PROXY_ENV.iter().chain(HTTP_ONLY_PROXY_ENV) {
        let Some(raw) = env(name) else {
            continue;
        };
        let text = raw.to_str().ok_or(ureq::Error::InvalidProxyUrl)?;
        if text.is_empty() {
            continue;
        }
        validate_proxy_url(text)?;
        if chosen.is_none() && HTTPS_PROXY_ENV.contains(&name) {
            chosen = Some(text.to_owned());
        }
    }

    let Some(proxy_url) = chosen else {
        return Ok(None);
    };
    let (protocol, host, port) = parse_proxy_url(&proxy_url)?;
    let mut builder = Proxy::builder(protocol).host(host);
    if let Some(port) = port {
        builder = builder.port(port);
    }
    if let Some(no_proxy) = &no_proxy_value {
        for entry in no_proxy.split(',').map(str::trim).filter(|entry| !entry.is_empty()) {
            builder = builder.no_proxy(entry);
        }
    }
    Ok(Some(builder.build()?))
}

struct RejectInvalidAmbientProxy;

impl Middleware for RejectInvalidAmbientProxy {
    fn handle(
        &self,
        _request: Request<SendBody>,
        _next: MiddlewareNext,
    ) -> std::result::Result<Response<Body>, ureq::Error> {
        Err(ureq::Error::InvalidProxyUrl)
    }
}

struct SafeRedirectMiddleware {
    inner: Agent,
    max_redirects: u32,
    https_only: bool,
    global_timeout: Option<Duration>,
}

fn uri_origin(uri: &Uri) -> Option<(String, String, u16)> {
    let scheme = uri.scheme_str()?.to_ascii_lowercase();
    let host = uri.host()?.to_ascii_lowercase();
    let port = uri.port_u16().unwrap_or(match scheme.as_str() {
        "https" => 443,
        "http" => 80,
        _ => 0,
    });
    Some((scheme, host, port))
}

fn resolve_redirect_uri(base: &Uri, location: &str) -> std::result::Result<Uri, ureq::Error> {
    let raw = location.trim();
    let without_fragment = raw.split('#').next().unwrap_or(raw);
    if without_fragment.is_empty() {
        return Err(ureq::Error::RedirectFailed);
    }
    let resolved = if let Some(rest) = without_fragment.strip_prefix("//") {
        let scheme = base.scheme_str().ok_or(ureq::Error::RedirectFailed)?;
        format!("{scheme}://{rest}").parse::<Uri>().map_err(|_| ureq::Error::RedirectFailed)?
    } else if without_fragment.contains("://")
        || without_fragment.split_once(':').is_some_and(|(s, _)| {
            !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        })
    {
        without_fragment.parse::<Uri>().map_err(|_| ureq::Error::RedirectFailed)?
    } else {
        let scheme = base.scheme().ok_or(ureq::Error::RedirectFailed)?.clone();
        let authority = base.authority().ok_or(ureq::Error::RedirectFailed)?.clone();
        let path_and_query = if without_fragment.starts_with('/') {
            without_fragment.to_owned()
        } else if without_fragment.starts_with('?') {
            format!("{}{without_fragment}", base.path())
        } else {
            let base_path = base.path();
            let prefix = match base_path.rfind('/') {
                Some(idx) => &base_path[..=idx],
                None => "/",
            };
            format!("{prefix}{without_fragment}")
        };
        Uri::builder()
            .scheme(scheme)
            .authority(authority)
            .path_and_query(path_and_query.as_str())
            .build()
            .map_err(|_| ureq::Error::RedirectFailed)?
    };
    if resolved.scheme().is_none()
        || resolved.authority().is_none_or(|authority| authority.as_str().contains('@') || authority.host().is_empty())
    {
        return Err(ureq::Error::RedirectFailed);
    }
    Ok(resolved)
}

fn redirect_method(method: &Method, status: u16) -> Result<Method, ureq::Error> {
    match (status, method) {
        (301..=303, &Method::HEAD) => Ok(Method::HEAD),
        (301..=303, _) => Ok(Method::GET),
        (307 | 308, &Method::GET | &Method::HEAD) => Ok(method.clone()),
        _ => Err(ureq::Error::RedirectFailed),
    }
}

fn cross_origin_headers(headers: &header::HeaderMap) -> header::HeaderMap {
    // Custom authentication headers cannot be enumerated. Forward only content negotiation.
    let mut public = header::HeaderMap::new();
    for name in [header::ACCEPT, header::ACCEPT_ENCODING, header::ACCEPT_LANGUAGE] {
        for value in headers.get_all(&name) {
            public.append(name.clone(), value.clone());
        }
    }
    public
}

impl Middleware for SafeRedirectMiddleware {
    fn handle(
        &self,
        request: Request<SendBody>,
        _next: MiddlewareNext,
    ) -> std::result::Result<Response<Body>, ureq::Error> {
        let mut current_method = request.method().clone();
        let mut current_uri = request.uri().clone();
        let mut current_headers = request.headers().clone();
        let deadline = self.global_timeout.map(|budget| Instant::now() + budget);

        let mut response = self.inner.run(request)?;
        for hop in 0..=self.max_redirects {
            let status = response.status().as_u16();
            if !matches!(status, 301 | 302 | 303 | 307 | 308) {
                return Ok(response);
            }
            let Some(location_value) = response.headers().get(header::LOCATION) else {
                return Ok(response);
            };
            if hop == self.max_redirects {
                return Err(ureq::Error::TooManyRedirects);
            }
            if deadline.is_some_and(|limit| Instant::now() >= limit) {
                return Err(ureq::Error::Timeout(ureq::Timeout::Global));
            }
            let location = location_value.to_str().map_err(|_| ureq::Error::RedirectFailed)?;
            let next_uri = resolve_redirect_uri(&current_uri, location)?;
            if self.https_only && !next_uri.scheme_str().is_some_and(|scheme| scheme.eq_ignore_ascii_case("https")) {
                return Err(ureq::Error::RequireHttpsOnly(next_uri.to_string()));
            }
            current_method = redirect_method(&current_method, status)?;
            current_headers.remove(header::CONTENT_LENGTH);
            current_headers.remove(header::CONTENT_TYPE);
            current_headers.remove(header::TRANSFER_ENCODING);
            current_headers.remove(header::AUTHORIZATION);
            current_headers.remove(header::HOST);
            if uri_origin(&current_uri) != uri_origin(&next_uri) {
                current_headers = cross_origin_headers(&current_headers);
            }
            drop(response);

            let mut next_builder = Request::builder().method(current_method.clone()).uri(next_uri.clone());
            if let Some(headers_mut) = next_builder.headers_mut() {
                *headers_mut = current_headers.clone();
            }
            let next_request = next_builder.body(()).map_err(ureq::Error::Http)?;
            current_uri = next_uri;
            let remaining = deadline.map(|limit| limit.saturating_duration_since(Instant::now()));
            if remaining == Some(Duration::ZERO) {
                return Err(ureq::Error::Timeout(ureq::Timeout::Global));
            }
            response = self.inner.run(self.inner.configure_request(next_request).timeout_global(remaining).build())?;
        }
        Err(ureq::Error::TooManyRedirects)
    }
}

/// Classify a `ureq::Error` into a fixed, non-sensitive summary without echoing raw URLs,
/// headers, proxy settings, or OS/TLS error text.
pub fn safe_error_reason(error: &ureq::Error) -> &'static str {
    match error {
        ureq::Error::Timeout(_) => "request timed out",
        ureq::Error::HostNotFound => "host could not be resolved",
        ureq::Error::InvalidProxyUrl => "invalid proxy configuration",
        ureq::Error::RequireHttpsOnly(_) => "non-HTTPS redirect rejected",
        ureq::Error::TooManyRedirects => "too many redirects",
        ureq::Error::RedirectFailed => "redirect rejected",
        ureq::Error::BodyExceedsLimit(_) => "response exceeded size limit",
        ureq::Error::LargeResponseHeader(_, _) => "response header exceeded size limit",
        ureq::Error::Tls(_) | ureq::Error::Pem(_) | ureq::Error::Rustls(_) => {
            "TLS handshake or certificate verification failed"
        }
        ureq::Error::ConnectionFailed => "connection failed",
        ureq::Error::BadUri(_) => "invalid request URI",
        ureq::Error::Protocol(_) | ureq::Error::Http(_) => "HTTP protocol error",
        ureq::Error::Io(io) => match io.kind() {
            std::io::ErrorKind::TimedOut => "request timed out",
            std::io::ErrorKind::ConnectionRefused => "connection refused",
            std::io::ErrorKind::ConnectionReset => "connection reset",
            std::io::ErrorKind::ConnectionAborted => "connection aborted",
            std::io::ErrorKind::NotConnected => "not connected",
            std::io::ErrorKind::UnexpectedEof => "unexpected end of stream",
            _ => "network I/O error",
        },
        _ => "HTTP request failed",
    }
}

/// Build a direct, redirect-disabled agent for credentialed adapters.
/// The caller validates its endpoint before choosing whether to permit HTTP.
pub fn direct_agent(https_only: bool, timeout: Duration) -> ureq::Agent {
    HttpClientOptions::direct(timeout).https_only(https_only).build()
}

/// The direct agent of every adapter for an archive of objects.
pub fn archive_agent(https_only: bool) -> ureq::Agent {
    HttpClientOptions::direct(OBJECT_TIMEOUT).https_only(https_only).answer_timeout(ARCHIVE_ANSWER_TIMEOUT).build()
}

/// Classify a rejection at receipt so a date-form Retry-After uses the same clock as its response.
pub fn rejection_class<T>(response: &Response<T>, received_at: DateTime<Utc>) -> FailureClass {
    let retry_after = response.headers().get("Retry-After").and_then(|value| value.to_str().ok());
    FailureClass::Http(HttpFailure::classify(response.status().as_u16(), retry_after, received_at))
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
        ARCHIVE_ANSWER_TIMEOUT, DEFAULT_CONNECT_TIMEOUT, HttpClientOptions, MAX_REDIRECTS, OBJECT_TIMEOUT, ProxyPolicy,
        archive_agent, direct_agent, read_bounded_string, rejection_class, send_if, take_unserved,
    };
    use chrono::{DateTime, Utc};
    use culprit_model::error::{FailureClass, HttpFailure};
    use rustls::ServerConfig;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Duration;
    use ureq::{
        Body,
        config::RedirectAuthHeaders,
        http::Response,
        tls::{Certificate, RootCerts},
    };

    const TEST_CA_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----\n\
MIIBaDCCAQ6gAwIBAgICEAAwCgYIKoZIzj0EAwIwGjEYMBYGA1UEAwwPY3VscHJp\n\
dC10ZXN0LWNhMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjUwMTAxMDAwMDAwWjAaMRgw\n\
FgYDVQQDDA9jdWxwcml0LXRlc3QtY2EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC\n\
AAQmn8h8Jj8LWAv8SuBE735PiGR9HLVN83ylSNC4g4nlb4swNLukdmkPtWlQcg6w\n\
j17pjY+hJTmsfEvqyOTx/n4Go0IwQDAdBgNVHQ4EFgQUtK8DtFu1CZhQzeWMrPjn\n\
ofI4dAwwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0E\n\
AwIDSAAwRQIgJ+6yRXX6i8lZMssdgvPNs6Pd5/Pn1FQqIcmOGC+RUbICIQDk1eF5\n\
+s8vornG/opsLe9xvemWAV1IBMt+ikAhcw/dgg==\n\
-----END CERTIFICATE-----\n";

    const TEST_LEAF_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----\n\
MIIBxTCCAWugAwIBAgICEAEwCgYIKoZIzj0EAwIwGjEYMBYGA1UEAwwPY3VscHJp\n\
dC10ZXN0LWNhMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjUwMTAxMDAwMDAwWjAUMRIw\n\
EAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASTZbbI\n\
lBbwwtvL2WLV38Vz01awCMpm99E8LL7J0MCWUcszy2Or5E9pww6BwPYwDt24hxz1\n\
7S/c6kcZ+vjpJ2jko4GkMIGhMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeA\n\
MBMGA1UdJQQMMAoGCCsGAQUFBwMBMCwGA1UdEQQlMCOCCWxvY2FsaG9zdIcEfwAA\n\
AYcQAAAAAAAAAAAAAAAAAAAAATAdBgNVHQ4EFgQUi1YNj1rjzpaz6AHVyIo4OQRU\n\
82gwHwYDVR0jBBgwFoAUtK8DtFu1CZhQzeWMrPjnofI4dAwwCgYIKoZIzj0EAwID\n\
SAAwRQIgSKx8d5DFcZj7BHXsNSsP1oK02F2VPRBwkd/s3VyP87YCIQDQ/E1+hR82\n\
uB4X0/uJI3LSAiyVMhXA++OKUn6l9pCY4g==\n\
-----END CERTIFICATE-----\n";

    const TEST_KEY_PEM: &[u8] = b"\
-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgtbM+UC2rjjmIKEB+\n\
0rTXbCIK+C7OmEeoh5OkKAp5HMWhRANCAASTZbbIlBbwwtvL2WLV38Vz01awCMpm\n\
99E8LL7J0MCWUcszy2Or5E9pww6BwPYwDt24hxz17S/c6kcZ+vjpJ2jk\n\
-----END PRIVATE KEY-----\n";

    fn test_root_certs() -> Arc<Vec<Certificate<'static>>> {
        Arc::new(vec![Certificate::from_pem(TEST_CA_PEM).unwrap()])
    }

    fn test_server_config() -> Arc<ServerConfig> {
        let cert = CertificateDer::from_pem_slice(TEST_LEAF_PEM).unwrap();
        let key = PrivateKeyDer::from_pem_slice(TEST_KEY_PEM).unwrap();
        Arc::new(
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        )
    }

    fn read_http_head(stream: &mut impl Read) -> String {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 16_384 {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn spawn_tls_once(listener: TcpListener, response: String) -> std::thread::JoinHandle<Option<String>> {
        let config = test_server_config();
        std::thread::spawn(move || {
            let Ok((mut tcp, _)) = listener.accept() else {
                return None;
            };
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(3)));
            let mut conn = rustls::ServerConnection::new(config).ok()?;
            let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
            let head = read_http_head(&mut tls);
            let _ = tls.write_all(response.as_bytes());
            let _ = tls.flush();
            Some(head)
        })
    }

    fn answer_after(read_request: fn(&mut TcpStream), reply: &'static str) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            read_request(&mut tcp);
            let _ = tcp.write_all(reply.as_bytes());
        });
        port
    }

    /// The one-byte POST body can arrive separately. Closing with unread bytes can reset the connection.
    fn answer_post(reply: &'static str) -> u16 {
        answer_after(
            |tcp| {
                let request = read_http_head(tcp);
                let (_, body) = request.split_once("\r\n\r\n").expect("complete request headers");
                let mut byte = [0];
                body.as_bytes().chain(tcp).read_exact(&mut byte).unwrap();
                assert_eq!(byte, *b"x");
            },
            reply,
        )
    }

    #[test]
    fn a_request_that_no_http_server_took_differs_from_a_lost_reply() {
        let marking = HttpClientOptions::direct(Duration::from_secs(5)).https_only(false).marks_unserved().build();
        let send = |agent: &ureq::Agent, address: String| take_unserved(agent.post(address).send("x").unwrap_err());
        // Nobody listens on the port of an open connection. One that was given back could go to the next server.
        let somebody = TcpListener::bind("127.0.0.1:0").unwrap();
        let held = TcpStream::connect(somebody.local_addr().unwrap()).unwrap();
        let refused = held.local_addr().unwrap().port();
        let plain_server = answer_after(
            |tcp| {
                let _ = tcp.read(&mut [0; 4096]);
            },
            "HTTP/1.1 400 Bad Request\r\n\r\n",
        );
        for (address, why) in [
            // RFC 6761 keeps this ending free of hosts.
            ("http://culprit-fixture.invalid:1/".to_owned(), "nobody has this name"),
            (format!("http://127.0.0.1:{refused}/"), "nobody listens"),
            (format!("https://127.0.0.1:{plain_server}/"), "it doesn't speak TLS"),
            (format!("http://127.0.0.1:{}/", answer_post("J\0\0\0\n26.8.1.1\0")), "it doesn't speak HTTP"),
        ] {
            assert!(send(&marking, address).0, "{why}");
        }
        for reply in
            ["", "HT", "\r\nHTTP/1.1 2", "HTTP/1.1 200 OK\r\nContent-Le", "HTTP/1.1 200 OK\r\nno header\r\n\r\n"]
        {
            let (unserved, error) = send(&marking, format!("http://127.0.0.1:{}/", answer_post(reply)));
            assert!(!unserved, "{reply:?} may come from whoever took the request: {error}");
        }
        let plain = direct_agent(false, Duration::from_secs(5));
        let (unserved, error) = send(&plain, format!("http://127.0.0.1:{refused}/"));
        assert!(!unserved, "this agent doesn't tell");
        assert_eq!(crate::safe_error_reason(&error), "connection refused");
    }

    #[test]
    fn a_request_that_nobody_wants_any_more_is_never_sent() {
        let marking = HttpClientOptions::direct(Duration::from_secs(5)).https_only(false).marks_unserved().build();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}/", listener.local_addr().unwrap());
        let (unserved, error) = take_unserved(send_if(|| false, || marking.post(&address).send("x")).unwrap_err());
        assert!(unserved, "{error}");
        let (mut opened, _) = listener.accept().unwrap();
        assert_eq!(opened.read(&mut [0; 16]).unwrap(), 0, "the connection was closed without a byte");

        let served = format!("http://127.0.0.1:{}/", answer_post("HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n"));
        send_if(|| true, || marking.post(&served).send("x")).expect("the request was permitted");
        let served = format!("http://127.0.0.1:{}/", answer_post("HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n"));
        marking.post(&served).send("x").expect("the question belongs to one request");
    }

    #[test]
    fn authorization_header_is_not_forwarded_across_host_redirect() {
        let target_listener = TcpListener::bind("localhost:0").unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        let target_handle = spawn_tls_once(
            target_listener,
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".into(),
        );

        let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();
        let origin_handle = spawn_tls_once(
            origin_listener,
            format!(
                "HTTP/1.1 302 Found\r\nLocation: https://localhost:{target_port}/target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        );

        let agent =
            HttpClientOptions::direct(Duration::from_secs(5)).root_certs(test_root_certs()).max_redirects(3).build();
        assert_eq!(agent.config().redirect_auth_headers(), RedirectAuthHeaders::Never);

        let response = agent
            .get(&format!("https://127.0.0.1:{origin_port}/start"))
            .header("Authorization", "Bearer canary-redirect-token")
            .call()
            .unwrap();
        assert_eq!(response.status().as_u16(), 200);

        let origin_request = origin_handle.join().unwrap().unwrap();
        let target_request = target_handle.join().unwrap().unwrap();
        assert!(origin_request.to_ascii_lowercase().contains("authorization: bearer canary-redirect-token"));
        assert!(!target_request.to_ascii_lowercase().contains("authorization:"));
        assert!(!target_request.contains("canary-redirect-token"));
    }

    #[test]
    fn cross_origin_redirect_strips_authorization_cookie_and_proxy_authorization() {
        let target_listener = TcpListener::bind("localhost:0").unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        let target_handle = spawn_tls_once(
            target_listener,
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".into(),
        );

        let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();
        let origin_handle = spawn_tls_once(
            origin_listener,
            format!(
                "HTTP/1.1 302 Found\r\nLocation: https://localhost:{target_port}/target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        );

        let agent =
            HttpClientOptions::direct(Duration::from_secs(5)).root_certs(test_root_certs()).max_redirects(3).build();

        let response = agent
            .get(&format!("https://127.0.0.1:{origin_port}/start"))
            .header("Authorization", "Bearer canary-auth-token")
            .header("Cookie", "session=canary-session-cookie")
            .header("Proxy-Authorization", "Basic canary-proxy-creds")
            .header("X-Api-Key", "canary-custom-secret")
            .header("X-Amz-Security-Token", "canary-custom-secret")
            .header("Ocp-Apim-Subscription-Key", "canary-custom-secret")
            .header("Referer", "https://example.test/canary-custom-secret")
            .header("Accept", "application/octet-stream")
            .call()
            .unwrap();
        assert_eq!(response.status().as_u16(), 200);

        let origin_request = origin_handle.join().unwrap().unwrap();
        let target_request = target_handle.join().unwrap().unwrap();
        let origin_lower = origin_request.to_ascii_lowercase();
        let target_lower = target_request.to_ascii_lowercase();
        assert!(origin_lower.contains("authorization: bearer canary-auth-token"));
        assert!(origin_lower.contains("cookie: session=canary-session-cookie"));
        assert!(origin_lower.contains("proxy-authorization: basic canary-proxy-creds"));

        assert!(!target_lower.contains("authorization:"), "target leaked Authorization: {target_request}");
        assert!(!target_lower.contains("cookie:"), "target leaked Cookie: {target_request}");
        assert!(!target_lower.contains("proxy-authorization:"), "target leaked Proxy-Authorization: {target_request}");
        assert!(origin_lower.contains("x-api-key: canary-custom-secret"));
        assert!(target_lower.contains("accept: application/octet-stream"));
        for canary in ["canary-auth-token", "canary-session-cookie", "canary-proxy-creds", "canary-custom-secret"] {
            assert!(!target_request.contains(canary), "target leaked {canary}");
        }
    }

    #[test]
    fn ambient_https_proxy_precedence_never_authorizes_an_http_only_proxy() {
        let proxy = |vars: &[(&str, &str)]| {
            super::resolve_ambient_proxy(&|name| {
                vars.iter().find(|(key, _)| *key == name).map(|(_, url)| (*url).into())
            })
        };
        let http = ("HTTP_PROXY", "http://plain.example.test:8080");
        let all = ("ALL_PROXY", "https://all.example.test");
        let https = ("https_proxy", "https://secure.example.test");
        assert!(proxy(&[http]).unwrap().is_none());
        assert_eq!(proxy(&[http, all]).unwrap().unwrap().host(), "all.example.test");
        assert_eq!(proxy(&[all, https]).unwrap().unwrap().host(), "secure.example.test");
        for name in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
            assert!(proxy(&[https, (name, "http://secret@invalid.test")]).is_err());
        }
    }

    #[test]
    fn a_redirect_cannot_introduce_user_information_or_replay_a_mutating_method() {
        let base = "https://example.test/a".parse().unwrap();
        for uri in ["https://user@example.test/b", "//user:canary@example.test/b"] {
            assert!(matches!(super::resolve_redirect_uri(&base, uri), Err(ureq::Error::RedirectFailed)));
        }
        use ureq::http::Method;
        for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            assert!(super::redirect_method(&method, 307).is_err());
            assert!(super::redirect_method(&method, 308).is_err());
            assert_eq!(super::redirect_method(&method, 303).unwrap(), Method::GET);
        }
        assert_eq!(super::redirect_method(&Method::HEAD, 302).unwrap(), Method::HEAD);
        assert_eq!(super::redirect_method(&Method::GET, 307).unwrap(), Method::GET);
    }

    #[test]
    fn ambient_proxy_rejects_credentialed_and_malformed_urls_without_connecting_direct() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = hits.clone();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_clone = stop.clone();
        let config = test_server_config();
        let server = std::thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                if let Ok((mut tcp, _)) = listener.accept() {
                    hits_clone.fetch_add(1, Ordering::Relaxed);
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
                    if let Ok(mut conn) = rustls::ServerConnection::new(config.clone()) {
                        let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                        let _ = read_http_head(&mut tls);
                        let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nleak");
                        let _ = tls.flush();
                    }
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });

        for bad in [
            "http://alice:canary-proxy-pass@proxy.invalid:8080",
            "https://canary-token@proxy.invalid:8443",
            "http://proxy.invalid:8080/path",
            "http://proxy.invalid:8080?q=canary",
            "http://proxy.invalid:8080#canary",
            "http://-bad.invalid:8080",
            "http://..:8080",
            "http://proxy.invalid:0",
            "ftp://proxy.invalid:21",
        ] {
            let agent = HttpClientOptions::direct(Duration::from_secs(5))
                .root_certs(test_root_certs())
                .proxy(ProxyPolicy::Ambient)
                .build_with_env(|name| (name == "HTTPS_PROXY").then(|| bad.into()));
            let err = agent.get(&format!("https://127.0.0.1:{port}/check")).call().unwrap_err();
            assert!(matches!(err, ureq::Error::InvalidProxyUrl), "bad={bad} got {err:?}");
            assert!(!err.to_string().contains("canary"), "error echoed secret for {bad}: {err}");
        }

        for bad_no_proxy in ["localhost\r\nX-Inject: canary", "http://user:canary@proxy.invalid:8080"] {
            let agent = HttpClientOptions::direct(Duration::from_secs(5))
                .root_certs(test_root_certs())
                .proxy(ProxyPolicy::Ambient)
                .build_with_env(|name| match name {
                    "HTTPS_PROXY" => Some("https://proxy.example.test:8443".into()),
                    "NO_PROXY" => Some(bad_no_proxy.into()),
                    _ => None,
                });
            let err = agent.get(&format!("https://127.0.0.1:{port}/check")).call().unwrap_err();
            assert!(matches!(err, ureq::Error::InvalidProxyUrl), "bad_no_proxy={bad_no_proxy} got {err:?}");
            assert!(!err.to_string().contains("canary"));
        }

        assert_eq!(hits.load(Ordering::Relaxed), 0, "invalid ambient proxy must fail closed without connecting direct");

        let valid_agent =
            HttpClientOptions::direct(Duration::from_secs(5)).proxy(ProxyPolicy::Ambient).build_with_env(|name| {
                match name {
                    "HTTPS_PROXY" => Some("https://proxy.example.test:8443/".into()),
                    "NO_PROXY" => Some("localhost,127.0.0.1".into()),
                    _ => None,
                }
            });
        let proxy = valid_agent.config().proxy().expect("valid credential-free ambient proxy should configure");
        assert_eq!(proxy.host(), "proxy.example.test");
        assert_eq!(proxy.port(), 8443);
        assert!(proxy.username().is_none());
        assert!(proxy.password().is_none());
        assert!(proxy.is_no_proxy(&"https://127.0.0.1/check".parse().unwrap()));

        stop.store(true, Ordering::Relaxed);
        let _ = server.join();
    }

    #[test]
    fn downgrade_redirect_and_non_https_redirects_are_refused() {
        // 1. HTTPS-only agent refuses an HTTPS -> HTTP downgrade redirect.
        let plain_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let plain_port = plain_listener.local_addr().unwrap().port();
        plain_listener.set_nonblocking(true).unwrap();
        let plain_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = plain_hits.clone();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_clone = stop.clone();
        let plain_thread = std::thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                if let Ok((mut stream, _)) = plain_listener.accept() {
                    hits_clone.fetch_add(1, Ordering::Relaxed);
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nleak");
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });

        let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();
        let origin_handle = spawn_tls_once(
            origin_listener,
            format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{plain_port}/downgrade\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        );

        let https_agent =
            HttpClientOptions::direct(Duration::from_secs(5)).root_certs(test_root_certs()).max_redirects(3).build();
        let err = https_agent.get(&format!("https://127.0.0.1:{origin_port}/start")).call().unwrap_err();
        assert!(matches!(err, ureq::Error::RequireHttpsOnly(_)), "expected RequireHttpsOnly, got {err:?}");
        let _ = origin_handle.join();
        assert_eq!(plain_hits.load(Ordering::Relaxed), 0, "downgrade target must never be contacted");

        // 2. Non-HTTPS-only agents never follow redirects regardless of option ordering.
        for non_https in [
            HttpClientOptions::direct(Duration::from_secs(5))
                .root_certs(test_root_certs())
                .https_only(false)
                .max_redirects(5)
                .build(),
            HttpClientOptions::direct(Duration::from_secs(5))
                .root_certs(test_root_certs())
                .max_redirects(5)
                .https_only(false)
                .build(),
        ] {
            assert_eq!(non_https.config().max_redirects(), 0);
            let tls_listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let tls_port = tls_listener.local_addr().unwrap().port();
            let tls_handle = spawn_tls_once(
                tls_listener,
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{plain_port}/downgrade\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                ),
            );
            let response = non_https.get(&format!("https://127.0.0.1:{tls_port}/start")).call().unwrap();
            assert_eq!(response.status().as_u16(), 302);
            let _ = tls_handle.join();
            assert_eq!(plain_hits.load(Ordering::Relaxed), 0, "non-https agent must never follow redirects");
        }

        stop.store(true, Ordering::Relaxed);
        let _ = plain_thread.join();
    }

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
    fn a_server_that_takes_the_request_and_stays_silent_is_given_up_long_before_a_transfer_would_be() {
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}/", silent.local_addr().unwrap());
        let options = HttpClientOptions::direct(Duration::from_secs(60)).https_only(false);
        let error = options.answer_timeout(Duration::from_millis(100)).build().get(&address).call().unwrap_err();
        assert!(matches!(error, ureq::Error::Timeout(ureq::Timeout::RecvResponse)), "{error}");
        for https_only in [true, false] {
            let agent = archive_agent(https_only);
            let config = agent.config();
            assert_eq!(config.https_only(), https_only);
            assert!(config.proxy().is_none());
            assert_eq!(config.timeouts().global, Some(OBJECT_TIMEOUT));
            assert_eq!(config.timeouts().recv_response, Some(ARCHIVE_ANSWER_TIMEOUT));
        }
    }

    #[test]
    fn options_support_explicit_redirects_timeouts_and_proxy_without_disabling_tls() {
        let agent = HttpClientOptions::direct(Duration::from_secs(300))
            .proxy(ProxyPolicy::Ambient)
            .connect_timeout(Duration::from_secs(10))
            .max_redirects(5)
            .user_agent("culprit-test/1.0")
            .build();
        let config = agent.config();
        assert!(config.https_only());
        assert_eq!(config.max_redirects(), 5);
        assert!(!config.http_status_as_error());
        assert_eq!(config.timeouts().connect, Some(Duration::from_secs(10)));
        assert_eq!(config.timeouts().global, Some(Duration::from_secs(300)));
        assert!(!config.tls_config().disable_verification());

        let capped = HttpClientOptions::direct(Duration::from_secs(120)).build();
        assert_eq!(capped.config().timeouts().connect, Some(DEFAULT_CONNECT_TIMEOUT));

        let redirects_capped = HttpClientOptions::direct(Duration::from_secs(30)).max_redirects(100).build();
        assert_eq!(redirects_capped.config().max_redirects(), MAX_REDIRECTS);
    }

    #[test]
    fn bounded_body_readers_enforce_their_byte_cap() {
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
