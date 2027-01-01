//! Statements over HTTP. Only a statement's own answer proves that it ended, not a request to stop it. Without that
//! proof the source starts no more. Statements may overlap, except in one HTTP session.
use culprit_clickhouse_knowledge::{
    lost_read,
    reads::{Parameters, Reach, ScanSession, Session, can_give_up_a_lock, invalid_response},
};
use culprit_model::{
    Engine, Error, ErrorCode, Result, Secret,
    error::{DatabaseCode, DatabaseFailure},
    i18n::{LanguageContext, MessageValue},
    limits, message,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, SourceShutdown, confirm_shutdown,
    connection::{ConnectionSpec, expand_home, resolve_ca_option, resolve_raw_mode, validate_certificate_options},
    lost_read::{ReadCheck, RecordedSessions, SessionJournal},
};
use culprit_read::{
    Connecting, ConnectionStep, Ended, QuestionSessions, ReadApproval, ReadFence, ReadTime, SessionRecord,
    StatementObserver, until_ended,
};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    net::{IpAddr, Ipv6Addr},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{sync::oneshot, task::JoinHandle};
use ureq::{RequestBuilder, typestate::WithBody};

const STATEMENT_TIMEOUT: Duration = Duration::from_secs(8);
/// How long to wait before asking again to stop a statement.
const STOP_INTERVAL: Duration = Duration::from_secs(1);
/// A setting that the login's profile doesn't let a statement change.
const READONLY: u32 = 164;
const SETTING_CONSTRAINT_VIOLATION: u32 = 452;
pub(crate) const TIMEOUT_EXCEEDED: u32 = 159;
pub(crate) const QUERY_WAS_CANCELLED: u32 = 394;
/// The result passed a limit, Culprit's own or one of the login's profile.
const RESULT_TOO_LARGE: u32 = 396;
type Settings = &'static [(&'static str, &'static str)];
/// Applied to every read of Culprit's own and bound into scheduled read grants, together with how much of a table each
/// one goes over.
pub(crate) const READ_SETTINGS: Settings = &[
    ("wait_end_of_query", "1"),
    ("timeout_overflow_mode", "throw"),
    ("max_threads", "1"),
    ("max_memory_usage", "134217728"),
    ("max_result_bytes", "7340032"),
    ("result_overflow_mode", "throw"),
    ("read_overflow_mode", "throw"),
    ("cancel_http_readonly_queries_on_client_close", "1"),
    ("output_format_json_quote_64bit_integers", "0"),
    ("readonly", "1"),
];
/// Applied to a statement that a person started. As with every other engine, it can only read, and Culprit limits its
/// time and its result. How much it may read, its memory and its threads are up to the login's own settings profile:
/// a value from here would replace the one that an administrator chose.
const PERSON_SETTINGS: Settings = &[
    ("wait_end_of_query", "1"),
    ("timeout_overflow_mode", "throw"),
    ("max_result_bytes", "7340032"),
    ("result_overflow_mode", "throw"),
    // Where the profile limits what a statement reads, an error is better than half an answer.
    ("read_overflow_mode", "throw"),
    ("cancel_http_readonly_queries_on_client_close", "1"),
    ("output_format_json_quote_64bit_integers", "0"),
    ("readonly", "1"),
];
const MAX_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;
/// ClickHouse names the statement in each of its answers. Something else at this address doesn't.
const ANSWERED_ID: &str = "X-ClickHouse-Query-Id";
const EXCEPTION_CODE: &str = "X-ClickHouse-Exception-Code";
const ENDPOINTS_OPTION: &str = "culprit_endpoints";

#[derive(Clone)]
pub struct Client {
    endpoint: Arc<Endpoint>,
    timeout: Duration,
    settings: Settings,
    /// None for a statement of a person, where the login's profile decides.
    reach: Option<Reach>,
    time: Option<ReadTime>,
    session: Option<Arc<HttpSession>>,
    sessions: SessionRecord,
    approval: Option<ReadApproval>,
}
/// ClickHouse refuses a statement while another one runs in the same session, so its reads come one after another.
struct HttpSession {
    id: String,
    established: AtomicBool,
    statements: AtomicU32,
    /// The record of the running operation names this session.
    named: tokio::sync::Mutex<bool>,
}
impl HttpSession {
    fn new() -> Result<Self> {
        let (id, established) = (request_id()?, AtomicBool::new(false));
        Ok(Self { id, established, statements: AtomicU32::new(0), named: tokio::sync::Mutex::new(false) })
    }
    /// How the ID of each of its statements begins. The other eight digits count them.
    fn statements(&self) -> &str {
        &self.id[..self.id.len() - 8]
    }
    fn next_statement(&self) -> String {
        format!("{}{:08x}", self.statements(), self.statements.fetch_add(1, Ordering::Relaxed))
    }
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
    address: String,
    endpoint_labels: String,
    user: String,
    password: Secret,
    database: String,
    agent: ureq::Agent,
    fence: ReadFence,
    server_version: OnceLock<String>,
    /// The login's settings profile fixes how long a statement waits for a locked table, or caps it lower.
    lock_limit_refused: AtomicBool,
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

struct Statement {
    sql: String,
    parameters: Parameters,
    output: QueryOutput,
    /// Never used again, so a request to stop it can't reach another statement.
    id: String,
    until: Instant,
}

/// Whether the statement is known to have ended, and ClickHouse's answer.
type Reply = (bool, Result<Vec<u8>>);

fn shutdown_of(ended: bool) -> SourceShutdown {
    if ended { SourceShutdown::Quiescent } else { SourceShutdown::Unconfirmed }
}

/// A zero ClickHouse execution limit would disable the server timeout.
fn remaining(until: Instant) -> Result<Duration> {
    let left = until.saturating_duration_since(Instant::now());
    if left < Duration::from_micros(1) { Err(CollectionStop::TimedOut.error()) } else { Ok(left) }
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
            .marks_unserved();
        if let Some(path) = ca {
            let certs = load_ca_certificates(&expand_home(path))?;
            options = options.root_certs(Arc::new(certs));
        }
        let agent = options.build();
        let endpoint_labels = spec.options.get(ENDPOINTS_OPTION).cloned().unwrap_or_default();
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
                address: format!("{host}:{port}"),
                user: user.into(),
                password: password.into(),
                database: spec.database.clone().unwrap_or_else(|| "default".into()),
                agent,
                fence: ReadFence::default(),
                server_version: OnceLock::new(),
                lock_limit_refused: AtomicBool::new(false),
                observer,
                engine,
                port,
            }),
            timeout: STATEMENT_TIMEOUT,
            settings: READ_SETTINGS,
            reach: Some(Reach::STATE),
            time: None,
            session: None,
            sessions: SessionRecord::default(),
            approval: None,
        })
    }

    pub(crate) fn engine(&self) -> Engine {
        self.endpoint.engine
    }

    pub(crate) fn port(&self) -> u16 {
        self.endpoint.port
    }

    /// For a statement that a person started, which may take `limit`.
    pub(crate) fn for_person(&self, limit: Duration) -> Self {
        Self { timeout: limit, settings: PERSON_SETTINGS, reach: None, ..self.clone() }
    }

    pub(crate) fn cached_version(&self) -> Option<&str> {
        self.endpoint.server_version.get().map(String::as_str)
    }

    pub(crate) fn session(&self) -> Result<Self> {
        Ok(Self { session: Some(Arc::new(HttpSession::new()?)), ..self.clone() })
    }
    pub(crate) fn with_budget(&self, budget: &CollectionBudget, approval: Option<ReadApproval>) -> Result<Self> {
        Ok(Self {
            timeout: self.timeout.min(Duration::from_millis(u64::from(budget.statement_timeout_ms))),
            approval,
            time: Some(ReadTime::new(budget, self.sessions.clone())),
            ..self.session()?
        })
    }
    pub(crate) fn check_admission(&self) -> Result<()> {
        if self.time.as_ref().is_some_and(|time| time.remaining().is_zero()) {
            return Err(CollectionStop::TimedOut.error());
        }
        if self.approval.as_ref().is_some_and(|active| !active()) {
            Err(CollectionStop::SourceChanged.error())
        } else {
            Ok(())
        }
    }

    /// Name every session in this journal before its first read.
    pub(crate) fn journal_sessions(&self, journal: Arc<dyn SessionJournal>) {
        self.sessions.keep_in(journal);
    }

    pub(crate) async fn dispatch(&self, sql: String, parameters: Parameters, output: QueryOutput) -> Result<Vec<u8>> {
        match self.sessions.journal() {
            Some(journal) => self.recorded(&*journal).await?.run(sql, parameters, output).await,
            None => self.run(sql, parameters, output).await,
        }
    }

    /// While a record is kept, every statement runs in an HTTP session, and that ties it to one server. Ask the server
    /// who it is, and write the session down.
    async fn recorded(&self, journal: &dyn SessionJournal) -> Result<Self> {
        let client = if self.session.is_some() { self.clone() } else { self.session()? };
        let Some(session) = client.session.clone() else { return Err(CollectionStop::SourceUnavailable.error()) };
        let mut named = session.named.lock().await;
        if !*named {
            journal.opening().await?;
            let sql = lost_read::IDENTIFY.to_owned();
            let connecting = client.connecting();
            let name = match client.run_on(&connecting, sql, vec![], QueryOutput::Native).await {
                Ok(answer) => lost_read::session(&answer, session.statements())?,
                // It can still be read on, but nobody can ask about it later.
                Err(error) if error.diagnostic().is_some_and(|diagnostic| diagnostic.native_code().is_some()) => None,
                Err(error) => {
                    if !connecting.may_run() {
                        journal.nothing_sent().await;
                    }
                    return Err(error);
                }
            };
            journal.opened(name).await?;
            *named = true;
        }
        Ok(client)
    }

    /// Ask the server about these sessions, in an HTTP session of its own.
    pub(crate) async fn check_lost_read(&self, lost: &RecordedSessions) -> ReadCheck {
        let question = match lost_read::Question::new(lost) {
            Ok(question) => question,
            Err(reason) => return ReadCheck::unknown(reason),
        };
        let own = Arc::new(QuestionSessions::default());
        let asked = async {
            let client = Self { sessions: own.record(), ..self.with_budget(&QuestionSessions::budget(), None)? };
            let running = question.read(&client).await?;
            Ok(question.answer(own.sessions().known.last(), &running))
        };
        let asked = asked.await;
        own.check(self.shutdown(), asked)
    }

    async fn run(&self, sql: String, parameters: Parameters, output: QueryOutput) -> Result<Vec<u8>> {
        self.run_on(&self.connecting(), sql, parameters, output).await
    }

    /// For one statement. It can wait for a free thread before it begins, and an open connection may be used again.
    fn connecting(&self) -> Connecting {
        Connecting::waiting(&*self.endpoint.address)
    }

    async fn run_on(
        &self,
        connecting: &Connecting,
        sql: String,
        parameters: Parameters,
        output: QueryOutput,
    ) -> Result<Vec<u8>> {
        self.check_admission()?;
        let own = Instant::now() + self.timeout;
        let until = self.time.as_ref().map_or(own, |time| own.min(time.end().into_std()));
        let limit = remaining(until)?;
        let id = self.session.as_ref().map_or_else(request_id, |session| Ok(session.next_statement()))?;
        let statement = Statement { sql, parameters, output, id, until };
        // Nobody waits for the proof of a caller that leaves, so its own work stays unconfirmed once it was sent.
        let caller = self.endpoint.fence.start_connecting(connecting)?;
        let worker = self.endpoint.fence.start_work()?;
        let (owner, cancelled) = oneshot::channel();
        let (client, language, attempt) = (self.clone(), LanguageContext::current(), connecting.clone());
        // Dropping the caller stops the statement on the server, and so does a caller who asks for that and waits for the
        // answer. This task stays until ClickHouse has answered.
        let task = tokio::spawn(async move {
            let (ended, reply) = language.run_async(client.settle(statement, limit, attempt, cancelled)).await;
            worker.complete(shutdown_of(ended));
            (ended, reply)
        });
        let (ended, reply) = culprit_read::until_settled(task, owner)
            .await
            .map_err(|_| CollectionStop::CancellationUnconfirmed.error())?;
        caller.complete(shutdown_of(ended));
        // Without a request there is an error that says why.
        if ended && connecting.may_run() {
            self.check_admission()?;
        }
        reply
    }

    /// Send a statement and wait for its answer. Stop it when `limit` is over or its caller has gone.
    async fn settle(
        &self,
        statement: Statement,
        limit: Duration,
        connecting: Connecting,
        mut cancelled: oneshot::Receiver<()>,
    ) -> Reply {
        let id = statement.id.clone();
        let mut unsent = false;
        let mut worker = None;
        let answer = async {
            let (client, attempt, language) = (self.clone(), connecting.clone(), LanguageContext::current());
            let send = move || language.run(|| client.send(&statement, &attempt));
            worker.insert(tokio::task::spawn_blocking(send)).await
        };
        let stopping = || {
            // From here on, the worker sends nothing that it hasn't begun to send. It closes the connection instead.
            unsent = !connecting.leave().may_run();
            // ClickHouse answers when the statement has ended, so no rows are on their way.
            false
        };
        let (reason, ended) = match until_ended(answer, limit, &mut cancelled, stopping).await {
            Ended::Itself(Ok(reply)) => return reply,
            Ended::Itself(Err(_)) => return (false, Err(CollectionStop::CancellationUnconfirmed.error())),
            Ended::Unsent(reason) => (reason, true),
            Ended::Stopped(reason, _) if unsent => return (true, Err(connecting.given_up(reason))),
            Ended::Stopped(reason, Some(reply)) => (reason, reply.is_ok_and(|(ended, _)| ended)),
            Ended::Stopped(reason, None) => match worker {
                Some(worker) => (reason, self.stop(&id, worker).await),
                None => (reason, true),
            },
        };
        (ended, confirm_shutdown(shutdown_of(ended), Err(reason.error())))
    }

    /// Ask ClickHouse to stop exactly this statement until its answer arrives. It may not know the statement yet when
    /// the first request comes, or run on another node behind the same address. Then nothing proves that it ended.
    async fn stop(&self, id: &str, mut worker: JoinHandle<Reply>) -> bool {
        let given_up = tokio::time::sleep(limits::STOP_CONFIRMATION_TIMEOUT);
        tokio::pin!(given_up);
        let mut again = tokio::time::interval(STOP_INTERVAL);
        loop {
            tokio::select! {
                biased;
                reply = &mut worker => return reply.is_ok_and(|(ended, _)| ended),
                () = &mut given_up => return false,
                _ = again.tick() => {
                    let (client, id) = (self.clone(), id.to_owned());
                    tokio::task::spawn_blocking(move || client.ask_to_stop(&id));
                }
            }
        }
    }

    /// What ClickHouse says to this proves nothing: neither that the statement has ended, nor, after a refusal, that it
    /// still runs. A login may stop its own statements if it can read `system.processes`.
    fn ask_to_stop(&self, id: &str) {
        let Ok(own) = request_id() else { return };
        let statement = format!("/* culprit */ KILL QUERY WHERE query_id = '{id}'");
        let own_read = Self { settings: READ_SETTINGS, reach: Some(Reach::STATE), ..self.clone() };
        let _ = own_read.post(&own, limits::STOP_CONFIRMATION_TIMEOUT).send(statement);
    }

    fn send(&self, statement: &Statement, connecting: &Connecting) -> Reply {
        if let Err(error) = self.check_admission().and_then(|()| remaining(statement.until)) {
            return (true, Err(error));
        }
        if !connecting.reached(ConnectionStep::Connecting) {
            return (true, Err(CollectionStop::Cancelled.error()));
        }
        let settle = self.endpoint.observer.as_ref().map(|observer| observer.statement_started(self.engine()));
        let (ended, reply) = self.request(statement, connecting);
        if let Some(settle) = settle {
            settle(shutdown_of(ended));
        }
        (ended, reply)
    }
}

impl Session for Client {
    fn shutdown(&self) -> SourceShutdown {
        self.endpoint.fence.shutdown()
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

    async fn query(&self, sql: &'static str, parameters: Parameters, reach: Reach) -> Result<Vec<u8>> {
        let client = Self { reach: Some(reach), ..self.clone() };
        client.dispatch(sql.into(), parameters, QueryOutput::Native).await
    }
}

impl ScanSession for Client {
    fn within(&self, time: Duration) -> Self {
        let budget = CollectionBudget {
            total_timeout_ms: u32::try_from(time.as_millis()).unwrap_or(u32::MAX),
            ..Default::default()
        };
        Self { time: Some(ReadTime::new(&budget, self.sessions.clone())), ..self.clone() }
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

fn seconds(limit: Duration) -> String {
    format!("{}.{:06}", limit.as_secs(), limit.subsec_micros())
}

impl Client {
    fn post(&self, id: &str, limit: Duration) -> RequestBuilder<WithBody> {
        let mut request = self
            .endpoint
            .agent
            .post(&self.endpoint.url)
            .header("X-ClickHouse-User", &self.endpoint.user)
            .header("X-ClickHouse-Key", self.endpoint.password.expose_secret())
            .query("database", &self.endpoint.database)
            .query("query_id", id)
            .query("max_execution_time", seconds(limit));
        for &(name, value) in self.settings {
            request = request.query(name, value);
        }
        if let Some(Reach { rows, bytes, .. }) = self.reach {
            request = request.query("max_rows_to_read", rows.to_string()).query("max_bytes_to_read", bytes.to_string());
        }
        // A server that answers no connection doesn't get the additional time, which is for the end of a statement.
        let connect = Some(limit.min(culprit_http::DEFAULT_CONNECT_TIMEOUT));
        let config = request.config().timeout_global(Some(limit + limits::STOP_CONFIRMATION_TIMEOUT));
        config.timeout_resolve(connect).timeout_connect(connect).build()
    }

    /// Whether a statement gets a limit for its wait for the lock of a table. Such a wait looks neither at
    /// `max_execution_time` nor at KILL QUERY, and takes up to two minutes unless a profile changes it.
    fn gives_up_locks(&self) -> bool {
        !self.endpoint.lock_limit_refused.load(Ordering::Acquire)
            && self.cached_version().is_some_and(can_give_up_a_lock)
    }

    /// ClickHouse refuses a setting before it starts the statement, so the same one can be sent again without it. Only
    /// if ClickHouse then takes the statement was it this setting. Another one, or a statement that writes, is refused
    /// again.
    fn request(&self, statement: &Statement, connecting: &Connecting) -> Reply {
        let refused = |(_, reply): &Reply| {
            let code = reply.as_ref().err().and_then(Error::diagnostic).and_then(|diagnostic| diagnostic.native_code());
            matches!(code, Some(DatabaseCode::Number(READONLY | SETTING_CONSTRAINT_VIOLATION)))
        };
        let gives_up_locks = self.gives_up_locks();
        let reply = self.request_once(statement, connecting, gives_up_locks);
        if !gives_up_locks || !refused(&reply) {
            return reply;
        }
        let reply = self.request_once(statement, connecting, false);
        if !refused(&reply) {
            self.endpoint.lock_limit_refused.store(true, Ordering::Release);
        }
        reply
    }

    fn request_once(&self, statement: &Statement, connecting: &Connecting, gives_up_locks: bool) -> Reply {
        let Statement { sql, parameters, output, id, until } = statement;
        let limit = match self.check_admission().and_then(|()| remaining(*until)) {
            Ok(limit) => limit,
            Err(error) => return (true, Err(error)),
        };
        if !connecting.reached(ConnectionStep::Connecting) {
            return (true, Err(CollectionStop::Cancelled.error()));
        }
        let mut request = self.post(id, limit);
        // Half of the time leaves the other half for the work, and lets ClickHouse say what the statement waited for
        // before Culprit gives up.
        if gives_up_locks {
            request = request.query("lock_acquire_timeout", seconds(limit / 2));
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
            // Not every statement takes a `FORMAT` of its own.
            QueryOutput::Native => {
                request.query("default_format", "JSON").query("param_culprit_id_pattern", OWN_QUERY_ID_PATTERN)
            }
        };
        for (key, value) in parameters {
            request = request.query(format!("param_{key}"), escaped(value));
        }
        // The TLS handshake belongs to the connection. The login comes with the statement itself.
        let attempt = connecting.clone();
        let may_send = move || attempt.reached(ConnectionStep::SettingUp);
        let mut reply = match culprit_http::send_if(may_send, || request.send(sql)) {
            Ok(reply) => reply,
            Err(error) => {
                // ClickHouse's ports for other protocols count too: none of them runs a statement that comes as HTTP.
                let (unserved, error) = culprit_http::take_unserved(error);
                let class = match error {
                    ureq::Error::Timeout(_) => DatabaseFailure::Timeout,
                    ureq::Error::Io(io) if io.kind() == std::io::ErrorKind::TimedOut => DatabaseFailure::Timeout,
                    ureq::Error::HostNotFound
                    | ureq::Error::ConnectionFailed
                    | ureq::Error::Tls(_)
                    | ureq::Error::Io(_) => DatabaseFailure::Unavailable,
                    _ => DatabaseFailure::Other,
                };
                if class == DatabaseFailure::Timeout && !connecting.may_run() {
                    return (true, Err(connecting.given_up(CollectionStop::TimedOut)));
                }
                return (
                    unserved,
                    Err(Error::database(ErrorCode::ConnectionFailed, class, None)
                        .with_message(message!("provider.clickhouse.connect"))),
                );
            }
        };
        let status = reply.status();
        let code = reply
            .headers()
            .get(EXCEPTION_CODE)
            .and_then(|v| v.to_str().ok())
            .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|v| v.parse::<u32>().ok());
        let same_id = reply.headers().get(ANSWERED_ID).map(|answered| answered.as_bytes() == id.as_bytes());
        // Only the person who wrote a statement can ask for less.
        let ask_for_less = |failure: Error| match output {
            QueryOutput::Display { .. } => failure.with_hint(message!("provider.clickhouse.ask_for_less")),
            QueryOutput::Native | QueryOutput::PruningPlan => failure,
        };
        if !status.is_success() || code.is_some() {
            let failure = clickhouse_failure(status.as_u16(), code);
            let failure = if code == Some(RESULT_TOO_LARGE) { ask_for_less(failure) } else { failure };
            let ended = match code {
                Some(_) => same_id != Some(false),
                None => same_id.is_none() && turned_away(status),
            };
            return (ended, Err(failure));
        }
        let body = reply.body_mut().with_config().limit(MAX_RESPONSE_BYTES).read_to_vec();
        match (same_id, body) {
            (Some(true), Ok(body)) => {
                if let Some(session) = &self.session {
                    session.established.store(true, Ordering::Release);
                }
                (true, Ok(body))
            }
            // Because of `wait_end_of_query`, the answer begins when the statement has ended.
            (Some(true), Err(ureq::Error::BodyExceedsLimit(_))) => {
                let size = MessageValue::Bytes(MAX_RESPONSE_BYTES as f64);
                let failure =
                    Error::new(ErrorCode::QueryFailed, message!("provider.clickhouse.too_large", size = size));
                (true, Err(ask_for_less(failure)))
            }
            // A complete answer that isn't ClickHouse's: nothing there runs a statement.
            (None, Ok(_)) if status.as_u16() == 200 => {
                let failure = Error::database(ErrorCode::ConnectionFailed, DatabaseFailure::Other, None);
                (true, Err(failure.with_message(message!("provider.clickhouse.other_server"))))
            }
            _ => (false, Err(invalid_response())),
        }
    }
}

/// Whether the request went no further than whoever gave this answer. After a 5xx, a proxy may have passed it on to
/// ClickHouse, and also after a 408 or a 499, which speak of the time that passed.
fn turned_away(status: ureq::http::StatusCode) -> bool {
    status.is_redirection() || status.is_client_error() && !matches!(status.as_u16(), 408 | 499)
}

fn clickhouse_failure(status: u16, code: Option<u32>) -> Error {
    let (business_code, class, hint) = match code {
        Some(516) => {
            (ErrorCode::AuthFailed, DatabaseFailure::Permission, Some(message!("provider.clickhouse.credentials")))
        }
        // The settings of the user's profile forbid it, whatever rights the login has.
        Some(READONLY | SETTING_CONSTRAINT_VIOLATION) => {
            (ErrorCode::PermissionDenied, DatabaseFailure::Other, Some(message!("provider.clickhouse.profile")))
        }
        Some(497) => {
            (ErrorCode::PermissionDenied, DatabaseFailure::Permission, Some(message!("provider.clickhouse.permission")))
        }
        Some(TIMEOUT_EXCEEDED) => {
            (ErrorCode::Timeout, DatabaseFailure::Timeout, Some(message!("provider.clickhouse.timeout")))
        }
        Some(473) => (ErrorCode::Timeout, DatabaseFailure::Timeout, Some(message!("provider.clickhouse.table_lock"))),
        Some(QUERY_WAS_CANCELLED) => (ErrorCode::QueryFailed, DatabaseFailure::Cancelled, None),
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
    fn a_statement_that_waits_for_a_free_worker_until_its_limit_is_never_sent() {
        let runtime =
            tokio::runtime::Builder::new_current_thread().enable_time().max_blocking_threads(1).build().unwrap();
        runtime.block_on(async {
            let server = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            server.set_nonblocking(true).unwrap();
            let client = local_client(server.local_addr().unwrap().port());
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
            assert_eq!(client.shutdown(), SourceShutdown::Quiescent, "nothing was sent, so nothing can run");
            release.send(()).unwrap();
            blocker.await.unwrap();
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert_eq!(server.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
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
        // A busy machine can need seconds before the request arrives. The time after that only passes on the clock of the test.
        let budget = CollectionBudget { total_timeout_ms: 30_000, statement_timeout_ms: 60_000, ..Default::default() };
        let limited = client.with_budget(&budget, None).unwrap();
        let received = tokio::task::spawn_blocking(move || {
            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + Duration::from_secs(20);
            let stream = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("missing local request: {error}"),
                }
            };
            // The listener polls for an accept deadline. Its socket can inherit nonblocking
            // mode on Windows, but the buffered request read needs a blocking timeout.
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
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
        assert!(seconds > 0.0 && seconds <= 30.0, "{seconds}");
        assert_eq!(CollectionStop::from_error(&result.unwrap_err()), CollectionStop::CancellationUnconfirmed);
        assert_eq!(client.shutdown(), SourceShutdown::Unconfirmed);
        let refused = client.dispatch("SELECT 2".into(), vec![], QueryOutput::Native).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&refused), CollectionStop::CancellationUnconfirmed);
    }

    /// The server's side of a connection whose TLS handshake gets no answer. Nothing else may arrive here.
    async fn silent_server() -> (std::net::TcpListener, Client, Arc<QuestionSessions>) {
        let server = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let spec = ConnectionSpec {
            host: "127.0.0.1".into(),
            port: Some(server.local_addr().unwrap().port()),
            engine: Some(culprit_clickhouse_portable::ID),
            options: [("sslmode".to_owned(), "verify-full".to_owned())].into(),
            ..Default::default()
        };
        let client = Client::new(&spec, crate::DRIVER.owner(), None).unwrap();
        // The first statement of a process loads the messages in every language, and the first one of a client prepares TLS.
        // Either can take longer than these tests wait for a connection, so a statement that ends at once does both.
        let first = server.try_clone().unwrap();
        let closed = tokio::task::spawn_blocking(move || drop(first.accept().unwrap()));
        client.dispatch("SELECT 1".into(), vec![], QueryOutput::Native).await.unwrap_err();
        closed.await.unwrap();
        assert_eq!(client.shutdown(), SourceShutdown::Quiescent);
        let journal = Arc::new(QuestionSessions::default());
        client.journal_sessions(journal.clone());
        (server, client, journal)
    }

    /// Culprit closed this many connections, and none of them carried more than the beginning of a handshake.
    fn closed_without_a_request(server: &std::net::TcpListener, connections: usize) {
        use std::io::Read;
        const HANDSHAKE: u8 = 22;
        for _ in 0..connections {
            let (mut socket, _) = server.accept().unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            let mut received = vec![];
            socket.read_to_end(&mut received).unwrap();
            assert_eq!(received.first(), Some(&HANDSHAKE));
            let length = usize::from(u16::from_be_bytes([received[3], received[4]]));
            assert!(received.len() <= 5 + length + 7, "a request came after the handshake");
        }
        server.set_nonblocking(true).unwrap();
        assert_eq!(server.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock, "nobody was asked to stop it");
    }

    #[tokio::test]
    async fn a_server_that_opens_no_connection_was_sent_nothing() {
        let (server, client, journal) = silent_server().await;
        let budget = CollectionBudget { total_timeout_ms: 300, statement_timeout_ms: 5000, ..Default::default() };
        for _ in 0..2 {
            let limited = client.with_budget(&budget, None).unwrap();
            let error = limited.dispatch("SELECT 1".into(), vec![], QueryOutput::Native).await.unwrap_err();
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::NoConnection);
            assert!(error.message.contains(&*client.endpoint.address), "{}", error.message);
            assert_eq!(client.shutdown(), SourceShutdown::Quiescent);
            let sessions = journal.sessions();
            assert_eq!((sessions.opening, sessions.known.len()), (0, 0));
        }
        tokio::task::spawn_blocking(move || closed_without_a_request(&server, 2)).await.unwrap();
    }

    /// The reads that a scan asks for its checks have one limit together, and none of them starts after it.
    #[tokio::test]
    async fn statements_with_one_time_together_end_with_it() {
        let (_server, client, _) = silent_server().await;
        let began = std::time::Instant::now();
        let limited = client.within(Duration::from_millis(300));
        let mut stops = vec![];
        for _ in 0..3 {
            let error = limited.dispatch("SELECT 1".into(), vec![], QueryOutput::Native).await.unwrap_err();
            stops.push(CollectionStop::from_error(&error));
        }
        assert_eq!(stops, [CollectionStop::NoConnection, CollectionStop::TimedOut, CollectionStop::TimedOut]);
        assert!(began.elapsed() < STATEMENT_TIMEOUT, "each of them alone may take longer");
        assert_eq!(client.shutdown(), SourceShutdown::Quiescent);
    }

    #[tokio::test]
    async fn a_caller_that_leaves_before_the_connection_is_open_leaves_nothing_behind() {
        let (server, client, _) = silent_server().await;
        let person = client.for_person(Duration::from_secs(1));
        let left = person.dispatch("SELECT 1".into(), vec![], QueryOutput::Display { rows: 1 });
        assert!(tokio::time::timeout(Duration::from_millis(200), left).await.is_err());
        assert_eq!(client.shutdown(), SourceShutdown::Quiescent, "the next statement may run");
        let read = person.dispatch("SELECT 1".into(), vec![], QueryOutput::Display { rows: 1 });
        let stopped = culprit_read::stoppable(tokio::time::sleep(Duration::from_millis(200)), read);
        let answer = tokio::time::timeout(Duration::from_secs(5), stopped).await.unwrap();
        let error = answer.expect("the read says itself how it ended").unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
        assert_eq!(client.shutdown(), SourceShutdown::Quiescent, "the next statement may run");
        tokio::task::spawn_blocking(move || closed_without_a_request(&server, 2)).await.unwrap();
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
    fn a_read_that_waited_too_long_for_a_table_lock_has_timed_out_and_says_so() {
        let error = clickhouse_failure(500, Some(473));
        assert_eq!(error.code, ErrorCode::Timeout);
        assert_eq!(error.diagnostic().unwrap().native_code(), Some(DatabaseCode::Number(473)));
        assert_eq!(error.hint, Some(culprit_model::t!("provider.clickhouse.table_lock")));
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
