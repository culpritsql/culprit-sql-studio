//! One outstanding native request per source. Losing its HTTP response leaves settlement unconfirmed.
use culprit_clickhouse_knowledge::reads::{Parameters, Session, invalid_response};
use culprit_model::{
    Engine, Error, ErrorCode, Result, Secret,
    error::{DatabaseCode, DatabaseFailure},
    limits, message,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, SourceShutdown,
    connection::{ConnectionSpec, expand_home, resolve_ca_option, resolve_raw_mode, validate_certificate_options},
};
use culprit_read::{ReadApproval, StatementObserver};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    net::{IpAddr, Ipv6Addr},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

const STATEMENT_TIMEOUT: Duration = Duration::from_secs(8);
/// Applied to every statement and bound into scheduled read grants.
pub(crate) const READ_SETTINGS: &[(&str, &str)] = &[
    ("wait_end_of_query", "1"),
    ("timeout_overflow_mode", "throw"),
    ("max_threads", "1"),
    ("max_rows_to_read", "2000000"),
    ("max_bytes_to_read", "134217728"),
    ("max_memory_usage", "134217728"),
    ("max_result_bytes", "7340032"),
    ("result_overflow_mode", "throw"),
    ("read_overflow_mode", "throw"),
    ("cancel_http_readonly_queries_on_client_close", "1"),
    ("output_format_json_quote_64bit_integers", "0"),
    ("readonly", "1"),
];
const MAX_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Clone)]
pub struct Client {
    endpoint: Arc<Endpoint>,
    timeout: Duration,
    deadline: Option<std::time::Instant>,
    session: Option<Arc<HttpSession>>,
    approval: Option<ReadApproval>,
}
struct HttpSession {
    id: String,
    established: AtomicBool,
}
// Parameter binding can make ClickHouse rewrite the query text and discard its leading comment.
const OWN_QUERY_ID_PATTERN: &str = "^culprit-[0-9a-f]{32}$";

fn request_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    SystemRandom::new().fill(&mut bytes).map_err(|_| invalid_response())?;
    Ok(format!("culprit-{:032x}", u128::from_be_bytes(bytes)))
}
struct Endpoint {
    url: String,
    endpoint_labels: String,
    user: String,
    password: Secret,
    database: String,
    agent: ureq::Agent,
    outstanding: AtomicBool,
    server_version: OnceLock<String>,
    observer: Option<Arc<dyn StatementObserver>>,
    engine: Engine,
    port: u16,
}

#[derive(Clone, Copy)]
pub(crate) enum QueryOutput {
    Native,
    Display { rows: usize },
    PruningPlan,
}

impl Client {
    pub(crate) fn new(
        spec: &ConnectionSpec,
        engine: Engine,
        observer: Option<Arc<dyn StatementObserver>>,
    ) -> Result<Self> {
        if spec.auth.uses_token_provider() {
            return Err(Error::invalid(message!("provider.clickhouse.auth")));
        }
        let invalid = || Error::invalid(message!("provider.clickhouse.endpoint"));
        if spec.transport.is_some() || spec.ssh.is_some() || spec.engine != Some(culprit_clickhouse_portable::ID) {
            return Err(invalid());
        }
        if engine.id() != culprit_clickhouse_portable::ID {
            return Err(invalid());
        }
        let host = authority(&spec.host).ok_or_else(invalid)?;
        culprit_protocol::connection::validate_declared_options(engine.spec(), spec)?;
        let security = engine.spec().connection_security().ok_or_else(invalid)?;
        let mode = resolve_raw_mode(&security, spec)?;
        let scheme = match mode.value.as_str() {
            "verify-full" => "https",
            "disable" => "http",
            _ => return Err(invalid()),
        };
        let ca = resolve_ca_option(&security, spec)?.map(|(_, path)| path);
        validate_certificate_options(&security, Some(mode), ca, None, false)?;
        let user = spec.user.as_deref().unwrap_or("default");
        let password = spec.password.as_ref().map(Secret::expose_secret).unwrap_or("");
        if [user, password].iter().any(|v| ureq::http::HeaderValue::from_str(v).is_err()) {
            return Err(invalid());
        }
        let port = spec.port.or_else(|| engine.spec().default_port()).ok_or_else(invalid)?;
        let mut options = culprit_http::HttpClientOptions::direct(limits::OBSERVE_TIMEOUT + Duration::from_secs(2))
            .https_only(scheme == "https")
            .marks_unsent();
        if let Some(path) = ca {
            let certs = load_ca_certificates(&expand_home(path))?;
            options = options.root_certs(Arc::new(certs));
        }
        let agent = options.build();
        let endpoint_labels = spec.options.get("culprit_endpoints").cloned().unwrap_or_default();
        if !endpoint_labels.is_empty()
            && (endpoint_labels.split(',').count() > 32
                || !endpoint_labels.split(',').all(culprit_clickhouse_knowledge::evidence::valid_clickhouse_endpoint))
        {
            return Err(Error::invalid(message!("provider.clickhouse.endpoint_labels")));
        }
        Ok(Self {
            endpoint: Arc::new(Endpoint {
                endpoint_labels,
                url: format!("{scheme}://{host}:{port}/"),
                user: user.into(),
                password: password.into(),
                database: spec.database.clone().unwrap_or_else(|| "default".into()),
                agent,
                outstanding: AtomicBool::new(false),
                server_version: OnceLock::new(),
                observer,
                engine,
                port,
            }),
            timeout: STATEMENT_TIMEOUT,
            deadline: None,
            session: None,
            approval: None,
        })
    }

    pub(crate) fn engine(&self) -> Engine {
        self.endpoint.engine
    }

    pub(crate) fn port(&self) -> u16 {
        self.endpoint.port
    }

    pub(crate) fn with_timeout(&self, timeout: Duration) -> Self {
        Self { timeout: self.timeout.min(timeout), ..self.clone() }
    }

    pub(crate) fn cached_version(&self) -> Option<&str> {
        self.endpoint.server_version.get().map(String::as_str)
    }

    pub(crate) fn session(&self) -> Result<Self> {
        Ok(Self {
            session: Some(Arc::new(HttpSession { id: request_id()?, established: AtomicBool::new(false) })),
            ..self.clone()
        })
    }
    pub(crate) fn with_budget(&self, budget: &CollectionBudget, approval: Option<ReadApproval>) -> Result<Self> {
        Ok(Self {
            timeout: self.timeout.min(Duration::from_millis(u64::from(budget.statement_timeout_ms))),
            approval,
            deadline: Some(std::time::Instant::now() + Duration::from_millis(u64::from(budget.total_timeout_ms))),
            ..self.session()?
        })
    }
    pub(crate) fn check_admission(&self) -> Result<()> {
        if self.deadline.is_some_and(|end| std::time::Instant::now() >= end) {
            return Err(CollectionStop::TimedOut.error());
        }
        if self.approval.as_ref().is_some_and(|active| !active()) {
            Err(CollectionStop::SourceChanged.error())
        } else {
            Ok(())
        }
    }

    /// The caller and the native operation have separate clocks. Queueing and request construction
    /// consume both. A zero ClickHouse execution limit would disable the server timeout.
    fn remaining(&self, operation: &limits::OperationHandle) -> Result<Duration> {
        operation.check()?;
        let statement = operation.remaining();
        let allowance = self
            .deadline
            .map_or(statement, |end| statement.min(end.saturating_duration_since(std::time::Instant::now())));
        if allowance < Duration::from_micros(1) {
            return Err(CollectionStop::TimedOut.error());
        }
        Ok(allowance)
    }

    pub(crate) async fn dispatch(&self, sql: String, params: Parameters, output: QueryOutput) -> Result<Vec<u8>> {
        self.check_admission()?;
        let id = request_id()?;
        let client = self.clone();
        let guard = limits::OperationGuard::new(self.timeout)?;
        let operation = guard.handle();
        let remaining = self.remaining(&operation)?;
        // Reserve synchronously. Dropping the future between spawning and first dispatch cannot hide native work.
        if self.endpoint.outstanding.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return Err(CollectionStop::CancellationUnconfirmed.error());
        }
        let sent = Arc::new(AtomicBool::new(false));
        let sending = sent.clone();
        let task = tokio::task::spawn_blocking(move || {
            if let Err(error) = operation.check().and_then(|()| client.check_admission()) {
                client.endpoint.outstanding.store(false, Ordering::Release);
                return Err(error);
            }
            sending.store(true, Ordering::Release);
            let settle = client.endpoint.observer.as_ref().map(|observer| observer.statement_started(client.engine()));
            let (settled, reply) = client.request(&sql, params, &id, output, &operation);
            if settled {
                client.endpoint.outstanding.store(false, Ordering::Release);
            }
            if let Some(settle) = settle {
                settle(if settled { SourceShutdown::Quiescent } else { SourceShutdown::Unconfirmed });
            }
            reply
        });
        // A caller timeout cancels admission. The worker alone can release the reservation on settlement.
        tokio::pin!(task);
        let mut reply = tokio::time::timeout(remaining, &mut task).await;
        if reply.is_err() && sent.load(Ordering::Acquire) {
            // ClickHouse stops the statement at that same moment. Its answer is the proof that it did.
            reply = tokio::time::timeout(limits::STOP_CONFIRMATION_TIMEOUT, &mut task).await;
        }
        let reply = reply.map_err(|_| CollectionStop::TimedOut.error())?.map_err(|_| invalid_response())?;
        self.check_admission()?;
        // The worker has ended, and the reservation says whether the statement did.
        guard.handle().check().map_err(|_| CollectionStop::TimedOut.error())?;
        reply
    }
}

impl Session for Client {
    fn shutdown(&self) -> SourceShutdown {
        if self.endpoint.outstanding.load(Ordering::Acquire) {
            SourceShutdown::Unconfirmed
        } else {
            SourceShutdown::Quiescent
        }
    }

    fn profiled(&self) -> bool {
        self.approval.is_some()
    }

    fn endpoint_labels(&self) -> &str {
        &self.endpoint.endpoint_labels
    }

    fn remember_version(&self, version: &str) {
        if !version.is_empty() {
            let _ = self.endpoint.server_version.set(version.into());
        }
    }

    async fn query(&self, sql: &'static str, parameters: Parameters) -> Result<Vec<u8>> {
        self.dispatch(format!("{sql}\nFORMAT JSON"), parameters, QueryOutput::Native).await
    }
}

/// Report whether the native client would use HTTP or HTTPS without making a request.
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub fn parsed_tls_mode(spec: &ConnectionSpec) -> Result<&'static str> {
    let client = Client::new(spec, crate::DRIVER.owner(), None)?;
    Ok(if client.endpoint.url.starts_with("https://") { "verify-full" } else { "disable" })
}

/// Plaintext permitted, chain verified, and server identity verified.
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub fn parsed_tls_verification(spec: &ConnectionSpec) -> Result<(bool, bool, bool)> {
    let client = Client::new(spec, crate::DRIVER.owner(), None)?;
    let plaintext = !client.endpoint.url.starts_with("https://");
    let verifies = !plaintext && !client.endpoint.agent.config().tls_config().disable_verification();
    Ok((plaintext, verifies, verifies))
}

#[cfg(all(feature = "native-test-support", debug_assertions))]
pub fn parsed_tls_uses_configured_ca(spec: &ConnectionSpec) -> Result<bool> {
    let client = Client::new(spec, crate::DRIVER.owner(), None)?;
    Ok(matches!(client.endpoint.agent.config().tls_config().root_certs(), ureq::tls::RootCerts::Specific(_)))
}

#[cfg(test)]
#[test]
fn configured_ca_replaces_bundled_roots_in_clickhouse_tls_options() {
    use ureq::tls::RootCerts;

    let mut spec = ConnectionSpec {
        host: "db.example".into(),
        engine: Some(culprit_clickhouse_portable::ID),
        ..Default::default()
    };
    let default = Client::new(&spec, crate::DRIVER.owner(), None).unwrap();
    assert!(matches!(default.endpoint.agent.config().tls_config().root_certs(), RootCerts::WebPki));

    let path =
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../../authentication/culprit-auth-aws/certs/rds-global-bundle.pem");
    spec.options.insert("sslrootcert".into(), path.into());
    let configured = Client::new(&spec, crate::DRIVER.owner(), None).unwrap();
    let RootCerts::Specific(certs) = configured.endpoint.agent.config().tls_config().root_certs() else {
        panic!("a configured CA must select specific roots");
    };
    let expected = load_ca_certificates(std::path::Path::new(path)).unwrap();
    assert!(!expected.is_empty());
    assert_eq!(
        certs.iter().map(|cert| cert.der()).collect::<Vec<_>>(),
        expected.iter().map(|cert| cert.der()).collect::<Vec<_>>()
    );
}

fn authority(host: &str) -> Option<String> {
    let unwrapped = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host);
    if let Ok(ip) = unwrapped.parse::<Ipv6Addr>() {
        return Some(format!("[{ip}]"));
    }
    if host.parse::<IpAddr>().is_ok()
        || (host.len() <= 253
            && host.trim_end_matches('.').split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
    {
        return Some(host.into());
    }
    None
}
#[async_trait::async_trait]
impl culprit_protocol::SettledSession for Client {
    async fn settle_session(&mut self) -> culprit_protocol::SourceShutdown {
        self.shutdown()
    }
}

fn load_ca_certificates(path: &std::path::Path) -> Result<Vec<ureq::tls::Certificate<'static>>> {
    use std::io::Read;
    const MAX_CA_BUNDLE_BYTES: u64 = 4 * 1024 * 1024;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // System CA bundles are frequently symlinks (e.g. /etc/ssl/certs); allow symlinks while refusing FIFOs.
        options.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(|_| Error::invalid(message!("provider.clickhouse.endpoint")))?;
    if !file.metadata().is_ok_and(|meta| meta.is_file()) {
        return Err(Error::invalid(message!("provider.clickhouse.endpoint")));
    }
    let mut bytes = Vec::new();
    file.take(MAX_CA_BUNDLE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::invalid(message!("provider.clickhouse.endpoint")))?;
    if bytes.len() as u64 > MAX_CA_BUNDLE_BYTES {
        return Err(Error::invalid(message!("provider.clickhouse.endpoint")));
    }
    let pem = String::from_utf8(bytes).map_err(|_| Error::invalid(message!("provider.clickhouse.endpoint")))?;
    let mut certs = Vec::new();
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut rest = pem.as_str();
    while let Some(start) = rest.find(BEGIN) {
        let block_start = &rest[start..];
        let Some(end_idx) = block_start.find(END) else {
            return Err(Error::invalid(message!("provider.clickhouse.endpoint")));
        };
        let block = &block_start[..end_idx + END.len()];
        let cert = ureq::tls::Certificate::from_pem(block.as_bytes())
            .map_err(|_| Error::invalid(message!("provider.clickhouse.endpoint")))?
            .to_owned();
        certs.push(cert);
        rest = &block_start[end_idx + END.len()..];
    }
    if certs.is_empty() {
        return Err(Error::invalid(message!("provider.clickhouse.endpoint")));
    }
    Ok(certs)
}

pub(crate) fn escaped(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            ch => out.push(ch),
        }
    }
    out
}

impl Client {
    fn request(
        &self,
        sql: &str,
        params: Parameters,
        id: &str,
        output: QueryOutput,
        operation: &limits::OperationHandle,
    ) -> (bool, Result<Vec<u8>>) {
        let mut request = self
            .endpoint
            .agent
            .post(&self.endpoint.url)
            .header("X-ClickHouse-User", &self.endpoint.user)
            .header("X-ClickHouse-Key", self.endpoint.password.expose_secret())
            .query("database", &self.endpoint.database)
            .query("query_id", id);
        for &(name, value) in READ_SETTINGS {
            request = request.query(name, value);
        }
        if let Some(session) = &self.session {
            request = request.query("session_id", &session.id).query("session_timeout", "60");
            if session.established.load(Ordering::Acquire) {
                request = request.query("session_check", "1");
            }
        }
        request = match output {
            QueryOutput::Display { rows } => request.query("limit", rows.to_string()),
            QueryOutput::PruningPlan => {
                request.query("use_query_condition_cache", "0").query("use_skip_indexes_on_data_read", "0")
            }
            QueryOutput::Native => request.query("param_culprit_id_pattern", OWN_QUERY_ID_PATTERN),
        };
        for (key, value) in params {
            request = request.query(format!("param_{key}"), escaped(&value));
        }
        let timeout = match self.check_admission().and_then(|()| self.remaining(operation)) {
            Ok(remaining) => remaining,
            Err(error) => return (true, Err(error)),
        };
        let request = request
            .query("max_execution_time", format!("{}.{:06}", timeout.as_secs(), timeout.subsec_micros()))
            .config()
            .timeout_global(Some(timeout + limits::STOP_CONFIRMATION_TIMEOUT))
            .build();
        let mut reply = match request.send(sql) {
            Ok(reply) => reply,
            Err(error) => {
                let (unsent, error) = culprit_http::take_unsent(error);
                let class = match error {
                    ureq::Error::Timeout(_) => DatabaseFailure::Timeout,
                    ureq::Error::Io(io) if io.kind() == std::io::ErrorKind::TimedOut => DatabaseFailure::Timeout,
                    ureq::Error::HostNotFound
                    | ureq::Error::ConnectionFailed
                    | ureq::Error::Tls(_)
                    | ureq::Error::Io(_) => DatabaseFailure::Unavailable,
                    _ => DatabaseFailure::Other,
                };
                return (
                    unsent,
                    Err(Error::database(ErrorCode::ConnectionFailed, class, None)
                        .with_message(message!("provider.clickhouse.connect"))),
                );
            }
        };
        let status = reply.status();
        let code = reply
            .headers()
            .get("X-ClickHouse-Exception-Code")
            .and_then(|v| v.to_str().ok())
            .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|v| v.parse::<u32>().ok());
        if !status.is_success() || code.is_some() {
            let failure = clickhouse_failure(status.as_u16(), code);
            let consistent = reply.headers().get("X-ClickHouse-Query-Id").is_none_or(|v| v.as_bytes() == id.as_bytes());
            return (code.is_some() && consistent, Err(failure));
        }
        let matching_id = reply.headers().get("X-ClickHouse-Query-Id").is_some_and(|v| v.as_bytes() == id.as_bytes());
        let bytes =
            reply.body_mut().with_config().limit(MAX_RESPONSE_BYTES).read_to_vec().map_err(|_| invalid_response());
        if matching_id
            && bytes.is_ok()
            && let Some(session) = &self.session
        {
            session.established.store(true, Ordering::Release);
        }
        (matching_id && bytes.is_ok(), if matching_id { bytes } else { Err(invalid_response()) })
    }
}

fn clickhouse_failure(status: u16, code: Option<u32>) -> Error {
    let (business_code, class, hint) = match code {
        Some(516) => {
            (ErrorCode::AuthFailed, DatabaseFailure::Permission, Some(message!("provider.clickhouse.credentials")))
        }
        Some(164) => {
            (ErrorCode::PermissionDenied, DatabaseFailure::Permission, Some(message!("provider.clickhouse.profile")))
        }
        Some(452) => {
            (ErrorCode::PermissionDenied, DatabaseFailure::Other, Some(message!("provider.clickhouse.profile")))
        }
        Some(497) => {
            (ErrorCode::PermissionDenied, DatabaseFailure::Permission, Some(message!("provider.clickhouse.permission")))
        }
        Some(159) => (ErrorCode::Timeout, DatabaseFailure::Timeout, Some(message!("provider.clickhouse.timeout"))),
        Some(394) => (ErrorCode::QueryFailed, DatabaseFailure::Cancelled, None),
        Some(47 | 60 | 81) => (ErrorCode::QueryFailed, DatabaseFailure::MissingObject, None),
        Some(62) => (ErrorCode::QueryFailed, DatabaseFailure::Syntax, None),
        Some(_) => (ErrorCode::QueryFailed, DatabaseFailure::Other, None),
        None if matches!(status, 401 | 403) => (ErrorCode::ConnectionFailed, DatabaseFailure::Permission, None),
        None => (ErrorCode::ConnectionFailed, DatabaseFailure::Other, None),
    };
    let failure = Error::database(business_code, class, code.map(DatabaseCode::Number));
    let message = match code {
        Some(_) => message!("provider.clickhouse.native", status = status, failure = failure.message_source()),
        None => message!("provider.clickhouse.gateway", status = status),
    };
    let failure = failure.with_message(message);
    match hint {
        Some(hint) => failure.with_hint(hint),
        None => failure,
    }
}

#[cfg(test)]
mod failure_tests {
    use super::*;

    #[test]
    fn parameter_escaping_protects_delimiters_and_control_bytes() {
        assert_eq!(escaped("a\\b\nc\rd\t\0"), r"a\\b\nc\rd\t\0");
    }

    #[tokio::test]
    async fn revoked_capture_does_not_reserve_or_dispatch_an_http_request() {
        let spec = ConnectionSpec {
            host: "db.example.test".into(),
            engine: Some(culprit_clickhouse_portable::ID),
            ..Default::default()
        };
        let approved = Arc::new(AtomicBool::new(true));
        let active = approved.clone();
        let client = Client::new(&spec, crate::DRIVER.owner(), None)
            .unwrap()
            .with_budget(&CollectionBudget::default(), Some(Arc::new(move || active.load(Ordering::Acquire))))
            .unwrap();
        assert!(client.check_admission().is_ok());
        approved.store(false, Ordering::Release);
        let error = client.dispatch("SELECT 1".into(), vec![], QueryOutput::Native).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert_eq!(client.shutdown(), SourceShutdown::Quiescent);
    }

    fn local_client(port: u16) -> Client {
        let mut spec = ConnectionSpec {
            host: "127.0.0.1".into(),
            port: Some(port),
            engine: Some(culprit_clickhouse_portable::ID),
            ..Default::default()
        };
        spec.options.insert("sslmode".into(), "disable".into());
        Client::new(&spec, crate::DRIVER.owner(), None).unwrap()
    }

    #[tokio::test]
    async fn a_host_that_was_never_asked_leaves_the_connection_usable() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let plaintext = std::thread::spawn(move || {
            use std::io::{Read, Write};
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().unwrap();
                let _ = socket.read(&mut [0; 4096]);
                let _ = socket.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            }
        });
        for (host, port, sslmode) in
            [("culprit-fixture.invalid", 1, "disable"), ("127.0.0.1", 1, "disable"), ("127.0.0.1", port, "verify-full")]
        {
            let spec = ConnectionSpec {
                host: host.into(),
                port: Some(port),
                engine: Some(culprit_clickhouse_portable::ID),
                options: [("sslmode".to_owned(), sslmode.to_owned())].into(),
                ..Default::default()
            };
            let client = Client::new(&spec, crate::DRIVER.owner(), None).unwrap();
            for _ in 0..2 {
                let error = client.dispatch("SELECT 1".into(), vec![], QueryOutput::Native).await.unwrap_err();
                assert_eq!(error.message, culprit_model::t!("provider.clickhouse.connect"), "{host} {sslmode}");
                assert_eq!(client.shutdown(), SourceShutdown::Quiescent, "{host} {sslmode}");
            }
        }
        plaintext.join().unwrap();
    }

    #[test]
    fn queued_work_expires_before_dispatch_and_releases_only_after_worker_exit() {
        let runtime =
            tokio::runtime::Builder::new_current_thread().enable_time().max_blocking_threads(1).build().unwrap();
        runtime.block_on(async {
            let client = local_client(1);
            let budget = CollectionBudget { total_timeout_ms: 50, statement_timeout_ms: 5000, ..Default::default() };
            let (release, queued) = std::sync::mpsc::channel();
            let (start, started) = tokio::sync::oneshot::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                start.send(()).unwrap();
                queued.recv_timeout(Duration::from_secs(3)).unwrap();
            });
            started.await.unwrap();
            let limited = client.with_budget(&budget, None).unwrap();
            let error = limited.dispatch("SELECT 1".into(), vec![], QueryOutput::Native).await.unwrap_err();
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
            assert_eq!(client.shutdown(), SourceShutdown::Unconfirmed);
            let refused = client.dispatch("SELECT 2".into(), vec![], QueryOutput::Native).await.unwrap_err();
            assert_eq!(CollectionStop::from_error(&refused), CollectionStop::CancellationUnconfirmed);
            release.send(()).unwrap();
            blocker.await.unwrap();
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert_eq!(client.shutdown(), SourceShutdown::Quiescent);
        });
    }

    #[tokio::test]
    async fn dispatch_limits_native_execution_and_an_unanswered_request_keeps_the_fence() {
        use std::{
            io::{BufRead, BufReader},
            net::TcpListener,
        };
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let client = local_client(listener.local_addr().unwrap().port());
        let budget = CollectionBudget { total_timeout_ms: 400, statement_timeout_ms: 5000, ..Default::default() };
        let limited = client.with_budget(&budget, None).unwrap();
        let operation = limits::OperationGuard::new(Duration::from_secs(5)).unwrap();
        let initial = limited.remaining(&operation.handle()).unwrap();
        let received = tokio::task::spawn_blocking(move || {
            listener.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            let stream = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("missing local request: {error}"),
                }
            };
            // The listener polls for an accept deadline. Its socket can inherit nonblocking
            // mode on Windows, but the buffered request read needs a blocking timeout.
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            (line, reader)
        });
        let dispatched =
            tokio::spawn(async move { limited.dispatch("SELECT 1".into(), vec![], QueryOutput::Native).await });
        // The connection stays open without an answer.
        let (line, _open) = received.await.expect("local server failed to read the request");
        tokio::time::pause();
        while !dispatched.is_finished() {
            tokio::time::advance(Duration::from_millis(500)).await;
        }
        tokio::time::resume();
        let result = dispatched.await.unwrap();
        let seconds =
            line.split("max_execution_time=").nth(1).unwrap().split(['&', ' ']).next().unwrap().parse::<f64>().unwrap();
        assert!(seconds > 0.0 && seconds <= initial.as_secs_f64());
        assert_eq!(CollectionStop::from_error(&result.unwrap_err()), CollectionStop::TimedOut);
        assert_eq!(client.shutdown(), SourceShutdown::Unconfirmed);
        let refused = client.dispatch("SELECT 2".into(), vec![], QueryOutput::Native).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&refused), CollectionStop::CancellationUnconfirmed);
    }

    #[test]
    fn settings_constraints_and_unclassified_http_failures_are_neutral() {
        for (status, code) in [(500, Some(452)), (500, None), (400, None), (429, None)] {
            let error = clickhouse_failure(status, code);
            assert_eq!(
                error.diagnostic().unwrap().class,
                Some(culprit_model::error::FailureClass::Database {
                    kind: DatabaseFailure::Other,
                    code: code.map(DatabaseCode::Number),
                })
            );
        }
    }

    #[test]
    fn exception_codes_survive_classification_and_there_is_no_native_body_detail() {
        let error = clickhouse_failure(403, Some(497));
        assert_eq!(error.code, ErrorCode::PermissionDenied);
        assert_eq!(error.diagnostic().unwrap().native_code(), Some(DatabaseCode::Number(497)));
        assert_eq!(
            error.message,
            "ClickHouse returned HTTP 403. Database operation failed: Permission denied (code 497)"
        );
        assert!(culprit_model::error::local_operation_error_detail(&error).is_none());
    }

    #[test]
    fn client_validates_ca_conflicts_disable_with_ca_and_mode_aliases() {
        let base = || ConnectionSpec {
            host: "db.example.test".into(),
            engine: Some(culprit_clickhouse_portable::ID),
            ..Default::default()
        };

        // Conflicting CA aliases must be refused.
        let mut ca_conflict = base();
        ca_conflict.options.insert("sslmode".into(), "verify-full".into());
        ca_conflict.options.insert("sslrootcert".into(), "/test/a.pem".into());
        ca_conflict.options.insert("sslca".into(), "/test/b.pem".into());
        let err =
            Client::new(&ca_conflict, crate::DRIVER.owner(), None).err().expect("conflicting CAs must be refused");
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert_eq!(err.message, culprit_model::t!("core.connection_security.unsupported_certificate_options"));

        // Plaintext mode with a CA file must be refused.
        let mut disable_with_ca = base();
        disable_with_ca.options.insert("sslmode".into(), "disable".into());
        disable_with_ca.options.insert("sslrootcert".into(), "/test/a.pem".into());
        let err = Client::new(&disable_with_ca, crate::DRIVER.owner(), None)
            .err()
            .expect("sslmode=disable with sslrootcert must be refused");
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert_eq!(err.message, culprit_model::t!("core.connection_security.unsupported_certificate_options"));

        // Conflicting mode aliases (sslmode vs ssl-mode) must be refused.
        let mut mode_conflict = base();
        mode_conflict.options.insert("sslmode".into(), "verify-full".into());
        mode_conflict.options.insert("ssl-mode".into(), "disable".into());
        let err =
            Client::new(&mode_conflict, crate::DRIVER.owner(), None).err().expect("conflicting modes must be refused");
        assert_eq!(err.code, ErrorCode::InvalidInput);

        // Agreeing mode aliases succeed.
        let mut mode_agree = base();
        mode_agree.options.insert("sslmode".into(), "verify-full".into());
        mode_agree.options.insert("ssl-mode".into(), "VERIFY-FULL".into());
        assert!(Client::new(&mode_agree, crate::DRIVER.owner(), None).is_ok());

        // Undeclared option keys are refused naming the key and never the value.
        let mut undeclared = base();
        undeclared.options.insert("sslcert".into(), "/secret/CANARY_CH_CERT.pem".into());
        let err = Client::new(&undeclared, crate::DRIVER.owner(), None)
            .err()
            .expect("ClickHouse client must refuse undeclared option sslcert");
        assert_eq!(err.code, ErrorCode::InvalidInput);
        let serialized = serde_json::to_string(&err).unwrap();
        assert!(serialized.contains("sslcert"), "{serialized}");
        assert!(!serialized.contains("CANARY_CH_CERT"), "{serialized}");
    }

    #[cfg(unix)]
    #[test]
    fn load_ca_certificates_refuses_fifo_without_blocking_and_caps_size() {
        use std::os::unix::ffi::OsStrExt;

        let dir = std::env::temp_dir().join(format!("culprit-ch-ca-hardening-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let fifo = dir.join("ca.fifo");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let fifo_clone = fifo.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let _ = tx.send(load_ca_certificates(&fifo_clone));
        });
        let outcome = match rx.recv_timeout(std::time::Duration::from_secs(2)) {
            Ok(res) => {
                let _ = handle.join();
                res
            }
            Err(_) => {
                let _ = std::fs::OpenOptions::new().read(true).write(true).open(&fifo);
                let _ = handle.join();
                let _ = std::fs::remove_dir_all(&dir);
                panic!("load_ca_certificates blocked on FIFO");
            }
        };
        assert!(outcome.is_err(), "load_ca_certificates must refuse FIFO");

        let huge = dir.join("huge-ca.pem");
        std::fs::write(&huge, vec![b'A'; 4 * 1024 * 1024 + 64]).unwrap();
        assert!(load_ca_certificates(&huge).is_err(), "load_ca_certificates must refuse oversized PEM");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
