use culprit_protocol::connection::{
    exclusive_ca_hint, resolve_ca_option, resolve_raw_mode, validate_certificate_options,
};
use std::sync::Arc;
use std::time::Duration;

#[cfg(test)]
use culprit_model::AuthKind;
use culprit_model::error::{DatabaseCode, DatabaseFailure, FailureClass, SourceRefusal};
use culprit_model::error_detail::CollectionStop;
use culprit_model::i18n::Message;
use culprit_model::{
    ConnectionSecuritySpec, Engine, Error, ErrorCode, Result,
    authentication_endpoint::{aws_iam_host_allowed, entra_host_allowed_for_suffixes},
    message, t,
};
use culprit_protocol::connection::{ConnectionEndpoint, ConnectionSpec, ConnectionTransport, transport_error};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_read::{Connecting, ReaderObserver};

/// Wire cancellation uses a separate connection that is outside the statement's recorded acquisition.
pub trait WireObserver: ReaderObserver<ClientReadMetrics> {
    fn untracked_cancellation(&self);
}

use culprit_pgwire::{
    Login, ObservedSession, Outcome, SettledClient, WireClient,
    tls::{TlsFailure, Verification},
};
use tokio_postgres::Client;
use tokio_postgres::config::SslMode;
use tokio_postgres_rustls::MakeRustlsConnect;

use crate::WirePolicy;

pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const SERVER_LIMIT_GRACE: Duration = Duration::from_secs(1);

/// Timeouts applied to a session. Collectors read bigger catalogs than interactive calls.
#[derive(Clone, Copy)]
pub struct SessionLimits {
    pub statement_timeout: Duration,
    /// Culprit's own statements only (a scan): names resolve in the catalog alone, whatever search_path the database
    /// or role sets, so no schema someone else controls can stand in for a catalog view, function or operator. The
    /// server doesn't compile these statements either: its estimates for the catalog are far too high, and compiling
    /// the read of the indexes took 50 times as long as running it. The sessions that run what a person writes keep
    /// both settings of the database.
    pub own_statements: bool,
}

pub const INTERACTIVE: SessionLimits =
    SessionLimits { statement_timeout: culprit_model::limits::OBSERVE_TIMEOUT, own_statements: false };
pub const COLLECTOR: SessionLimits = SessionLimits { statement_timeout: Duration::from_secs(20), own_statements: true };
pub const EXECUTION: SessionLimits =
    SessionLimits { statement_timeout: culprit_model::limits::QUERY_TIMEOUT, own_statements: false };

#[derive(Clone)]
pub struct Connector {
    policy: &'static WirePolicy,
    owner: Engine,
    config: tokio_postgres::Config,
    tls: MakeRustlsConnect,
    certificate_hint: Option<Message>,
    transport: Option<Arc<dyn ConnectionTransport>>,
    profile: Option<culprit_read::NativeProfileGuard>,
    pub fence: culprit_read::ReadFence,
    pub(crate) sessions: culprit_read::SessionRecord,
    /// How many of the policy's statements that name a session, from the first one on, this server refuses for good.
    /// Each refusal is an error in the server's log, so one is enough for all connections.
    pub(crate) refused_names: Arc<std::sync::atomic::AtomicUsize>,
    pub(crate) observation: Option<Arc<dyn WireObserver>>,
    pub host: String,
    pub port: u16,
}
// The driver's configuration holds the password in plain text.
culprit_model::never_implements!(Connector: std::fmt::Debug);

/// A live wire session bound to the policy that admitted its connection.
#[must_use = "finish the session to confirm driver shutdown"]
pub struct AdmittedSession {
    wire: SettledClient,
    deadline: tokio::time::Instant,
    policy: &'static WirePolicy,
}

impl AdmittedSession {
    pub fn client(&self) -> &WireClient {
        self.wire.client()
    }

    pub(crate) fn client_for(&self, policy: &WirePolicy) -> Result<&WireClient> {
        if std::ptr::eq(self.policy, policy) {
            Ok(self.client())
        } else {
            Err(culprit_model::EngineRefusal::InvalidSource.into())
        }
    }

    /// Do this session's work. It has one limit, counted from before the session was opened.
    pub async fn work<T>(&self, work: impl Future<Output = Result<T>>) -> Outcome<T> {
        self.wire.within(self.deadline, work).await
    }

    /// End a session whose work has already given its value.
    pub async fn close<T>(self, value: T) -> Result<T> {
        let done = self.work(async { Ok(value) }).await;
        self.finish(done).await
    }

    pub async fn finish<T>(self, outcome: Outcome<T>) -> Result<T> {
        self.wire.finish(outcome).await
    }
}

impl Connector {
    pub fn owner(&self) -> Engine {
        self.owner
    }

    pub fn policy(&self) -> &'static WirePolicy {
        self.policy
    }

    pub fn with_observer(mut self, observer: Option<Arc<dyn WireObserver>>) -> Self {
        self.observation = observer;
        self
    }
    pub fn set_profile(&mut self, profile: culprit_read::NativeProfileGuard) {
        self.profile = Some(profile);
    }
    fn check_profile(&self) -> Result<()> {
        match &self.profile {
            Some(profile) => profile.ensure_active(),
            None => Ok(()),
        }
    }
    pub fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        self.fence.shutdown()
    }

    /// Build a wire connector for the explicitly selected native provider.
    pub fn new_with_owner(spec: &ConnectionSpec, owner: Engine, policy: &'static WirePolicy) -> Result<Self> {
        let id = owner.id();
        if id != policy.owner || spec.engine.as_ref().is_some_and(|specified| specified != &id) {
            return Err(Error::invalid(t!("collection.invalid_source")));
        }
        Self::new_with_host_policy(spec, owner, policy, owner.spec().entra_allowed_host_suffixes())
    }

    /// Build the shared wire connector from the native provider's own profile.
    pub fn new_in(spec: &ConnectionSpec, owner: Engine, policy: &'static WirePolicy) -> Result<Self> {
        if spec.engine.is_none() {
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        Self::new_with_owner(spec, owner, policy)
    }

    fn new_with_host_policy(
        spec: &ConnectionSpec,
        owner: Engine,
        policy: &'static WirePolicy,
        entra_suffixes: &[&str],
    ) -> Result<Self> {
        let wire = owner.spec();
        spec.check_transport()?;
        if spec.host.trim().is_empty() {
            return Err(Error::invalid(t!("provider.pgwire.connect.no_host")));
        }
        let port = spec
            .port
            .or_else(|| wire.default_port())
            .ok_or_else(|| Error::new(ErrorCode::Unsupported, t!("core.connection.network_port_unavailable")))?;
        let mut config = tokio_postgres::Config::new();
        config.host(spec.host.trim()).application_name("culprit").connect_timeout(CONNECT_TIMEOUT).keepalives(true);
        if let Some(database) = spec.database.as_deref().filter(|d| !d.is_empty()) {
            config.dbname(database);
        }
        if let Some(user) = spec.user.as_deref().filter(|u| !u.is_empty()) {
            config.user(user);
        }
        let security =
            wire.connection_security().ok_or_else(|| Error::invalid(t!("core.connection_security.not_applicable")))?;
        culprit_protocol::connection::validate_declared_options(wire, spec)?;
        let (ssl_mode, tls, verifier_ca) = tls_for_in(spec, &security)?;
        let verifier_ca_key =
            verifier_ca.and_then(|_| resolve_ca_option(&security, spec).ok().flatten().map(|(key, _)| key));
        let certificate_hint = exclusive_ca_hint(&security, spec, verifier_ca_key);
        config.ssl_mode(ssl_mode);
        // tokio-postgres copies the exposed credential into the configuration retained by this connector.
        match spec.auth.as_str() {
            "password" => {
                if let Some(password) = &spec.password {
                    config.password(password.expose_secret().as_bytes());
                }
            }
            "entra" => {
                if !entra_host_allowed_for_suffixes(&spec.host, entra_suffixes) {
                    return Err((policy.entra_host_refusal)());
                }
                let token = spec.token.as_ref().ok_or_else(|| {
                    Error::new(ErrorCode::AuthFailed, t!("provider.pgwire.connect.no_entra_token"))
                        .with_hint(t!("provider.pgwire.connect.no_entra_token_hint"))
                })?;
                config.password(token.expose_secret().as_bytes());
            }
            "aws-iam" => {
                if !aws_iam_host_allowed(&spec.host) {
                    return Err(Error::new(ErrorCode::PermissionDenied, t!("provider.pgwire.connect.iam_host")));
                }
                let token = spec.token.as_ref().ok_or_else(|| {
                    Error::new(ErrorCode::AuthFailed, t!("provider.pgwire.connect.no_iam_token"))
                        .with_hint(t!("provider.pgwire.connect.no_iam_token_hint"))
                })?;
                config.password(token.expose_secret().as_bytes());
            }
            "none" => {}
            _ => return Err(spec.auth.unsupported_error()),
        }
        Ok(Connector {
            owner,
            policy,
            fence: culprit_read::ReadFence::default(),
            sessions: culprit_read::SessionRecord::default(),
            refused_names: Arc::default(),
            observation: None,
            config,
            tls,
            certificate_hint,
            transport: spec.transport.clone(),
            profile: None,
            host: spec.host.trim().to_string(),
            port,
        })
    }

    async fn dial_config(&self) -> Result<(tokio_postgres::Config, Option<ConnectionEndpoint>)> {
        self.check_profile()?;
        self.fence.ensure_available()?;
        let mut config = self.config.clone();
        let endpoint = match &self.transport {
            Some(transport) => {
                let address = transport.endpoint(&self.host, self.port).await?;
                config.hostaddr(address.address.ip());
                Some(address)
            }
            None => None,
        };
        config.port(endpoint.as_ref().map_or(self.port, |endpoint| endpoint.address.port()));
        Ok((config, endpoint))
    }

    /// The stop for whatever this session runs.
    pub(crate) fn stop(&self, client: &Client) -> culprit_pgwire::StopRequest {
        if let Some(observer) = &self.observation {
            observer.untracked_cancellation();
        }
        culprit_pgwire::StopRequest { token: client.cancel_token(), tls: self.tls.clone() }
    }

    #[cfg(any(test, feature = "native-test-support"))]
    pub async fn cancel(&self, token: &tokio_postgres::CancelToken) -> Result<()> {
        culprit_pgwire::cancel(token, self.tls.clone()).await.map_err(map_error)
    }

    /// Open a linear interactive session with Culprit's safety settings applied. Callers MUST settle it via [`AdmittedSession::finish`].
    pub async fn connect_settled(&self, limits: SessionLimits) -> Result<AdmittedSession> {
        self.connect_settled_for(limits, limits.statement_timeout).await
    }

    /// Like [`Self::connect_settled`], for work that takes longer than any one of its statements may.
    pub async fn connect_settled_for(&self, limits: SessionLimits, work: Duration) -> Result<AdmittedSession> {
        if let Some(observer) = &self.observation {
            observer.untracked_enrichment();
        }
        // The server ends a statement at its own limit, and its answer explains more than ours would.
        let deadline = tokio::time::Instant::now() + work + SERVER_LIMIT_GRACE;
        let session = self.dial().await?;
        let login = session.login().await;
        let wire = SettledClient::from_observed(session);
        let setup = self.set_up(wire.client(), &login, limits);
        if let Err(refused) = wire.within(deadline, setup).await.value() {
            return Err(wire.finish(refused).await.unwrap_err());
        }
        Ok(AdmittedSession { wire, deadline, policy: self.policy })
    }

    /// A raw client for test fixtures. Only the test feature builds it, so shipped code that calls it doesn't compile.
    #[cfg(any(test, feature = "native-test-support"))]
    pub async fn connect_unsettled_for_test(&self, limits: SessionLimits) -> Result<Client> {
        Ok(self.connect_observed(limits).await?.into_fixture_client())
    }

    /// A session that nobody settles, for test fixtures only. Whoever drops it doesn't say what may still run on the server.
    #[cfg(any(test, feature = "native-test-support"))]
    pub async fn connect_observed(&self, limits: SessionLimits) -> Result<ObservedSession> {
        let session = self.dial().await?;
        self.set_up(session.client(), &session.login().await, limits).await?;
        Ok(session)
    }

    /// Give a session its settings, so that it can say which limit it has, and write it down before its first read.
    async fn set_up(&self, client: &WireClient, login: &Login, limits: SessionLimits) -> Result<()> {
        client.batch_execute(&self.policy.with_own_setting(session_setup(limits))).await.map_err(map_error)?;
        self.write_down(client, login).await
    }

    /// A session with the settings of its server, for test fixtures only.
    #[cfg(any(test, feature = "native-test-support"))]
    pub async fn connect_unconfigured(&self) -> Result<ObservedSession> {
        self.dial().await
    }

    /// The driver answers only when the login is done, so nobody knows how far a connection got before that. In any case
    /// it sends no statement by itself.
    pub(crate) fn connecting(&self) -> Connecting {
        Connecting::to(format!("{}:{}", self.host, self.port))
    }

    /// A session without its settings that isn't written down yet, so nothing may be read on it.
    pub(crate) async fn dial(&self) -> Result<ObservedSession> {
        let unanswered = culprit_read::Unanswered::begin();
        tokio::select! {
            biased;
            session = self.dial_in_time() => session,
            // A connection that is given up before its login has ended sends no statement.
            () = unanswered.stop_asked() => {
                self.nothing_sent().await;
                Err(CollectionStop::Cancelled.error())
            }
        }
    }

    async fn dial_in_time(&self) -> Result<ObservedSession> {
        let (config, endpoint) = self.dial_config().await?;
        self.check_profile()?;
        if let Some(journal) = self.sessions.journal() {
            journal.opening().await?;
        }
        let connecting = self.connecting();
        let lease = endpoint.as_ref().and_then(|endpoint| endpoint.attempt.clone());
        let dial =
            culprit_pgwire::connect(&config, self.tls.clone(), self.fence.clone(), self.policy.statement_suffix, lease);
        let error = match tokio::time::timeout(CONNECT_TIMEOUT, dial).await {
            Ok(Ok(session)) => return Ok(session),
            Ok(Err(error)) if !ran_out_of_time(&error) => map_connect_error(error, self),
            _ => connecting.given_up(CollectionStop::TimedOut),
        };
        self.nothing_sent().await;
        Err(transport_error(endpoint.as_ref(), error))
    }

    /// For a login that failed or that nobody waits for any more.
    pub(crate) async fn nothing_sent(&self) {
        if let Some(journal) = self.sessions.journal() {
            journal.nothing_sent().await;
        }
    }
}

/// A connector to a scripted server on this machine.
#[cfg(test)]
pub(crate) fn loopback(port: u16) -> Connector {
    loopback_of(crate::fixture::POSTGRES, port)
}

#[cfg(test)]
pub(crate) fn loopback_of(engine: culprit_model::EngineId, port: u16) -> Connector {
    let roster = crate::fixture::roster();
    let owner = roster.require(&engine).unwrap();
    let spec = ConnectionSpec {
        engine: Some(engine),
        host: "127.0.0.1".into(),
        port: Some(port),
        user: Some("monitor".into()),
        options: [("sslmode".into(), "prefer".into())].into(),
        ..Default::default()
    };
    Connector::new_in(&spec, owner, crate::policy::fixture(owner.id())).unwrap()
}

/// The first thing that every session of ours sets.
pub const READ_ONLY: &str = "SET default_transaction_read_only = on";

pub fn session_setup(limits: SessionLimits) -> String {
    let mut setup = vec![
        READ_ONLY.to_string(),
        format!("SET statement_timeout = '{}ms'", limits.statement_timeout.as_millis()),
        "SET lock_timeout = '2s'".to_string(),
        "SET idle_in_transaction_session_timeout = '30s'".to_string(),
    ];
    if limits.own_statements {
        setup.push("SET search_path = pg_catalog, pg_temp".to_string());
        setup.push("SET jit = off".to_string());
    }
    setup.iter().map(|statement| culprit_pgwire::rows::tagged(statement)).collect::<Vec<_>>().join("; ")
}

fn tls_policy_in<'a>(
    spec: &'a ConnectionSpec,
    security: &ConnectionSecuritySpec,
) -> Result<(SslMode, Verification, Option<&'a str>)> {
    // Entra and IAM tokens are bearer credentials: never send them over unverified TLS.
    let mode = resolve_raw_mode(security, spec)?;
    let ca = resolve_ca_option(security, spec)?.map(|(_, path)| path);
    let system_ca = ca.is_some_and(|ca| security.is_system_ca(ca));
    let root_cert = ca.filter(|_| !system_ca);
    let (ssl_mode, verification) = match mode.value.as_str() {
        "disable" => (SslMode::Disable, Verification::None),
        "prefer" => (SslMode::Prefer, Verification::None),
        // libpq: `require` with a root certificate behaves like `verify-ca`.
        "require" if root_cert.is_some() => (SslMode::Require, Verification::Chain),
        "require" => (SslMode::Require, Verification::None),
        "verify-ca" => (SslMode::Require, Verification::Chain),
        "verify-full" => (SslMode::Require, Verification::Full),
        _ => return Err(Error::invalid(t!("core.connection_security.not_applicable"))),
    };
    validate_certificate_options(security, Some(mode), ca, None, false)?;
    Ok((ssl_mode, verification, root_cert))
}

#[cfg(test)]
fn tls_policy(spec: &ConnectionSpec) -> Result<(SslMode, Verification, Option<&str>)> {
    let owner = crate::fixture::roster().require(&crate::fixture::POSTGRES)?;
    let security = owner.spec().connection_security().unwrap();
    tls_policy_in(spec, &security)
}

/// Report the wire connector's actual policy without opening a native connection.
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub fn parsed_tls_mode(spec: &ConnectionSpec, profile: &culprit_model::Profile) -> Result<&'static str> {
    let (mode, verification, _) = tls_policy_in(spec, &profile.connection_security().expect("wire TLS profile"))?;
    Ok(match (mode, verification) {
        (SslMode::Disable, _) => "disable",
        (SslMode::Prefer, _) => "prefer",
        (SslMode::Require, Verification::None) => "require",
        (SslMode::Require, Verification::Chain) => "verify-ca",
        (SslMode::Require, Verification::Full) => "verify-full",
        _ => unreachable!("tls_policy selects only supported wire modes"),
    })
}

/// Plaintext permitted, chain verified, and server identity verified.
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub fn parsed_tls_verification(spec: &ConnectionSpec, profile: &culprit_model::Profile) -> Result<(bool, bool, bool)> {
    let (mode, verification, _) = tls_policy_in(spec, &profile.connection_security().expect("wire TLS profile"))?;
    Ok((!matches!(mode, SslMode::Require), verification != Verification::None, verification == Verification::Full))
}

#[cfg(all(feature = "native-test-support", debug_assertions))]
pub fn parsed_tls_uses_configured_ca(spec: &ConnectionSpec, profile: &culprit_model::Profile) -> Result<bool> {
    let (_, verification, path) = tls_policy_in(spec, &profile.connection_security().expect("wire TLS profile"))?;
    if verification == Verification::None || path.is_none() {
        return Ok(false);
    }
    culprit_pgwire::tls::roots(path).map_err(map_tls_failure)?;
    Ok(true)
}

fn tls_for_in<'a>(
    spec: &'a ConnectionSpec,
    security: &ConnectionSecuritySpec,
) -> Result<(SslMode, MakeRustlsConnect, Option<&'a str>)> {
    let (ssl_mode, verification, root_cert) = tls_policy_in(spec, security)?;
    let verifier_ca = root_cert.filter(|_| verification != Verification::None);
    let tls = culprit_pgwire::tls::connector(verification, root_cert).map_err(map_tls_failure)?;
    Ok((ssl_mode, tls, verifier_ca))
}

fn map_tls_failure(failure: TlsFailure) -> Error {
    let (code, message, detail) = match failure {
        TlsFailure::Setup(detail) => {
            (ErrorCode::Internal, message!("provider.pgwire.connect.tls_setup_failed"), detail)
        }
        TlsFailure::UnreadableCa { path, detail } => {
            (ErrorCode::InvalidInput, message!("provider.pgwire.connect.unreadable_root_cert", path = path), detail)
        }
        TlsFailure::InvalidCa { path, detail } => {
            (ErrorCode::InvalidInput, message!("provider.pgwire.connect.invalid_certificate", path = path), detail)
        }
    };
    Error::database(code, DatabaseFailure::Other, None).with_message(message).attach_native_detail(detail)
}

fn io_kind(error: &(dyn std::error::Error + 'static)) -> Option<std::io::ErrorKind> {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(e) = current {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            return Some(io.kind());
        }
        current = e.source();
    }
    None
}

fn full_message(error: &tokio_postgres::Error) -> String {
    let mut message = error.to_string();
    let mut source = std::error::Error::source(error);
    while let Some(e) = source {
        message.push_str(": ");
        message.push_str(&e.to_string());
        source = e.source();
    }
    message
}

/// The driver has a limit of its own for each address, and the system has one for a connection without an answer.
fn ran_out_of_time(error: &tokio_postgres::Error) -> bool {
    error.as_db_error().is_none()
        && (io_kind(error) == Some(std::io::ErrorKind::TimedOut)
            || full_message(error).to_ascii_lowercase().contains("timeout"))
}

fn map_connect_error(error: tokio_postgres::Error, connector: &Connector) -> Error {
    if error.as_db_error().is_some() {
        let refused = map_error(error);
        // The login may have every right that a read declares, and still not be let into this database.
        return if refused.code == ErrorCode::PermissionDenied {
            refused.with_refusal(SourceRefusal::missing_right(connector.policy.database_access))
        } else {
            refused
        };
    }
    let native_detail = full_message(&error);
    let kind = io_kind(&error);
    let public_error = connection_failure(kind, &native_detail, std::error::Error::source(&error), connector);
    let class = match kind {
        Some(_) => DatabaseFailure::Unavailable,
        None => DatabaseFailure::Other,
    };
    public_error.with_class(FailureClass::Database { kind: class, code: None }).attach_native_detail(native_detail)
}

fn unknown_tls_issuer(mut cause: Option<&(dyn std::error::Error + 'static)>) -> bool {
    while let Some(error) = cause {
        if let Some(tls) = error.downcast_ref::<rustls::Error>() {
            return matches!(tls, rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer));
        }
        // io::Error::source skips the wrapped error when it has no source of its own.
        cause = if let Some(io) = error.downcast_ref::<std::io::Error>() {
            io.get_ref().map(|inner| inner as &(dyn std::error::Error + 'static))
        } else {
            error.source()
        };
    }
    false
}

fn connection_failure(
    kind: Option<std::io::ErrorKind>,
    detail: &str,
    cause: Option<&(dyn std::error::Error + 'static)>,
    connector: &Connector,
) -> Error {
    let lower = detail.to_ascii_lowercase();
    let host = &connector.host;
    let port = connector.port.to_string();
    if kind == Some(std::io::ErrorKind::ConnectionRefused) {
        return Error::new(
            ErrorCode::ConnectionFailed,
            message!("provider.pgwire.connect.refused", host = host, port = &port),
        )
        .with_hint(message!("provider.pgwire.connect.refused_hint"));
    }
    if lower.contains("tls") || lower.contains("certificate") || lower.contains("ssl") {
        let missing_anchor = unknown_tls_issuer(cause);
        let hint = if let Some(hint) = connector.certificate_hint.as_ref().filter(|_| missing_anchor) {
            hint.clone()
        } else if lower.contains("invalid peer certificate") {
            message!("provider.pgwire.connect.untrusted_certificate_hint")
        } else {
            message!("provider.pgwire.connect.tls_failed_hint")
        };
        return Error::new(ErrorCode::ConnectionFailed, message!("provider.pgwire.connect.tls_failed"))
            .with_hint(hint)
            .with_detail(culprit_model::ErrorDetail::ConnectionSecurity);
    }
    if lower.contains("failed to lookup")
        || lower.contains("nodename nor servname")
        || lower.contains("name or service not known")
    {
        return Error::new(
            ErrorCode::ConnectionFailed,
            message!("provider.pgwire.connect.unresolved_host", host = host),
        )
        .with_hint(message!("provider.pgwire.connect.unresolved_host_hint"));
    }
    if lower.contains("password missing") {
        return Error::new(ErrorCode::AuthFailed, message!("provider.pgwire.connect.no_password"))
            .with_hint(message!("provider.pgwire.connect.no_password_hint"));
    }
    if lower.contains("authentication") {
        return Error::new(ErrorCode::AuthFailed, message!("provider.pgwire.connect.auth_failed"))
            .with_hint(message!("provider.pgwire.connect.rejected_password_hint"));
    }
    Error::new(ErrorCode::ConnectionFailed, message!("provider.pgwire.connect.failed"))
}

pub fn map_error(error: tokio_postgres::Error) -> Error {
    let Some(db) = error.as_db_error() else {
        let safe = if error.is_closed() {
            Error::database(ErrorCode::ConnectionFailed, DatabaseFailure::Unavailable, None)
                .with_message(message!("provider.pgwire.connect.closed"))
        } else {
            let class = match io_kind(&error) {
                Some(std::io::ErrorKind::TimedOut) => DatabaseFailure::Timeout,
                Some(_) => DatabaseFailure::Unavailable,
                None => DatabaseFailure::Other,
            };
            Error::database(ErrorCode::QueryFailed, class, None)
        };
        return safe.attach_native_detail(full_message(&error));
    };
    let code = db.code().code();
    let (business_code, hint) = match code {
        "28P01" | "28000" => (ErrorCode::AuthFailed, Some(message!("provider.pgwire.error.auth_hint"))),
        "42501" => (ErrorCode::PermissionDenied, Some(message!("provider.pgwire.error.permission_hint"))),
        CANCELLED => (ErrorCode::Timeout, Some(message!("provider.pgwire.error.timeout_hint"))),
        "55P03" => (ErrorCode::Timeout, Some(message!("provider.pgwire.error.lock_timeout_hint"))),
        "3D000" => (ErrorCode::NotFound, Some(message!("provider.pgwire.error.database_hint"))),
        "53300" => (ErrorCode::ConnectionFailed, Some(message!("provider.pgwire.error.no_slots_hint"))),
        "25006" => (ErrorCode::PermissionDenied, Some(message!("provider.pgwire.error.read_only_hint"))),
        "42601" | "42P01" | "42703" | "42883" | "42P02" => (ErrorCode::InvalidInput, None),
        _ => (ErrorCode::QueryFailed, None),
    };
    let native_code = DatabaseCode::sql_state(code);
    let class = native_code.map_or(DatabaseFailure::Other, |_| sqlstate_class(code));
    let safe = Error::database(business_code, class, native_code).attach_native_detail(db.to_string());
    match hint {
        Some(hint) => safe.with_hint(hint),
        None => safe,
    }
}

/// A server says with this code that a statement reached its time limit, and also that somebody asked to stop it.
const CANCELLED: &str = "57014";

pub(crate) fn is_cancelled_there(error: &Error) -> bool {
    error.diagnostic().and_then(|diagnostic| diagnostic.native_code()) == DatabaseCode::sql_state(CANCELLED)
}

/// Words for a read of Culprit's own that ended with this code. Only the time that it ran tells the two apart.
pub(crate) fn told_by_its_time(ended: Error, at_its_limit: bool) -> Error {
    let (kind, hint) = match at_its_limit {
        true => (DatabaseFailure::Timeout, message!("provider.pgwire.error.at_its_limit_hint")),
        false => (DatabaseFailure::Cancelled, message!("provider.pgwire.error.cancelled_hint")),
    };
    ended.as_database_failure(kind).with_hint(hint)
}

/// The same for a statement that Culprit wrote. A function that isn't there is one that this server doesn't have, and
/// nobody has to correct anything. In a statement of a person it stays a mistake.
pub fn map_read_error(error: tokio_postgres::Error) -> Error {
    let is_missing = sql_state(&error) == Some("42883");
    let mut mapped = map_error(error);
    if is_missing {
        mapped.code = ErrorCode::Unsupported;
    }
    mapped
}

fn sqlstate_class(code: &str) -> DatabaseFailure {
    match code {
        "42501" => DatabaseFailure::Permission,
        "3D000" | "3F000" | "42P01" | "42703" | "42883" | "42704" => DatabaseFailure::MissingObject,
        "42601" => DatabaseFailure::Syntax,
        "08001" | "08003" | "08006" | "53300" | "57P01" | "57P02" | "57P03" => DatabaseFailure::Unavailable,
        _ if code.starts_with("28") => DatabaseFailure::Permission,
        _ => DatabaseFailure::Other,
    }
}

pub fn sql_state(error: &tokio_postgres::Error) -> Option<&str> {
    error.as_db_error().map(|db| db.code().code())
}

#[cfg(test)]
mod trust_anchor_tests;

#[cfg(test)]
mod tests {
    use crate::fixture as engine_ids;

    fn admitted_connector(spec: &ConnectionSpec, owner: Engine) -> Result<Connector> {
        Connector::new_in(spec, owner, crate::policy::fixture(owner.id()))
    }
    use super::*;

    /// What a person runs finds the names and gets the plan that it has without Culprit.
    #[test]
    fn only_culprits_own_statements_leave_the_search_path_and_the_compiler_of_the_database() {
        for (limits, own) in [(COLLECTOR, true), (INTERACTIVE, false), (EXECUTION, false)] {
            let setup = session_setup(limits);
            assert_eq!(setup.contains("SET search_path = pg_catalog, pg_temp"), own, "{setup}");
            assert_eq!(setup.contains("SET jit = off"), own, "{setup}");
        }
    }

    #[test]
    fn admitted_wire_constructor_refuses_another_engines_profile() {
        let spec =
            ConnectionSpec { engine: Some(engine_ids::YUGABYTE), host: "db.example.test".into(), ..Default::default() };
        let engine = crate::fixture::roster().require(&engine_ids::YUGABYTE).unwrap();
        let error = Connector::new_in(&spec, engine, crate::policy::fixture(engine_ids::POSTGRES)).err().unwrap();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_eq!(error.message, t!("collection.invalid_source"));
    }

    #[tokio::test]
    async fn a_planner_cannot_use_another_owners_open_session() {
        use crate::executor::{SqlExecutor, VirtualIndexes};
        use tokio::io::AsyncReadExt;

        let (raw, driver, mut peer) = culprit_pgwire::wire_fixture::connected_peer().await;
        let observed = ObservedSession::fixture(raw, None, driver, culprit_read::ReadFence::default());
        let session = AdmittedSession {
            wire: SettledClient::from_observed(observed),
            deadline: tokio::time::Instant::now() + CONNECT_TIMEOUT,
            policy: crate::policy::fixture(engine_ids::POSTGRES),
        };
        let mut specification = spec(None);
        specification.engine = Some(engine_ids::YUGABYTE);
        let owner = crate::fixture::roster().require(&engine_ids::YUGABYTE).unwrap();
        let connector = admitted_connector(&specification, owner).unwrap();
        let executor = SqlExecutor::with_connector(&specification, connector);
        let experiment = VirtualIndexes {
            namespace: |_| unreachable!("a foreign planner cannot inspect the namespace"),
            statements: |_, _| unreachable!("a foreign planner cannot inspect the namespace"),
            candidate: |_, _| unreachable!(),
            created_names: |_, _| unreachable!(),
        };
        let planner = async {
            let error = executor
                .virtual_indexes::<culprit_model::plan::NoNativePlanFacts>(
                    &session,
                    "SELECT 1",
                    &[],
                    &experiment,
                    |_, _, _, _| unreachable!("foreign session"),
                )
                .await
                .unwrap_err();
            let expected = culprit_model::Error::from(culprit_model::EngineRefusal::InvalidSource);
            assert_eq!((error.code, error.message), (expected.code, expected.message));
            session.close(()).await.unwrap();
        };
        let server = async move {
            let mut frame = [0; 5];
            peer.read_exact(&mut frame).await.unwrap();
            assert_eq!(frame, [b'X', 0, 0, 0, 4], "closing is the only permitted wire operation");
        };
        tokio::join!(planner, server);
    }

    #[test]
    fn wire_fixture_requires_the_recorded_owner() {
        let roster = crate::fixture::roster();
        let postgres = roster.require(&engine_ids::POSTGRES).unwrap();
        let yugabyte = roster.require(&engine_ids::YUGABYTE).unwrap();
        let mut specification = spec(None);
        assert!(admitted_connector(&specification, postgres).is_ok());
        let wrong_policy = crate::policy::fixture(yugabyte.id());
        let error = Connector::new_in(&specification, postgres, wrong_policy).err().unwrap();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        specification.engine = None;
        for owner in [postgres, yugabyte] {
            let missing = admitted_connector(&specification, owner).err().unwrap();
            assert_eq!(missing.code, ErrorCode::InvalidInput);
            assert_eq!(missing.message, t!("collection.invalid_source"));
        }
        specification.engine = Some(engine_ids::YUGABYTE);
        let foreign = admitted_connector(&specification, postgres).err().unwrap();
        assert_eq!(foreign.message, t!("collection.invalid_source"));
        assert!(admitted_connector(&specification, yugabyte).is_ok());
    }

    fn tls_for(spec: &ConnectionSpec) -> Result<(SslMode, MakeRustlsConnect, Option<&str>)> {
        let roster = crate::fixture::roster();
        let security = roster.require(&engine_ids::POSTGRES).unwrap().spec().connection_security().unwrap();
        tls_for_in(spec, &security)
    }

    #[test]
    fn user_configured_system_selector_keeps_bundled_verification() {
        let spec = ConnectionSpec {
            host: "db.example".into(),
            options: [("sslmode".into(), "verify-full".into()), ("sslrootcert".into(), "system".into())].into(),
            ..Default::default()
        };
        assert_eq!(tls_policy(&spec).unwrap(), (SslMode::Require, Verification::Full, None));
    }

    #[test]
    fn ambiguous_sqlstates_keep_the_neutral_class() {
        for code in ["57014", "55P03", "42P02", "08004", "08007", "08P01"] {
            assert_eq!(sqlstate_class(code), DatabaseFailure::Other, "{code}");
        }
        assert_eq!(sqlstate_class("08006"), DatabaseFailure::Unavailable);
    }

    struct Route;
    #[async_trait::async_trait]
    impl ConnectionTransport for Route {
        async fn endpoint(&self, host: &str, port: u16) -> Result<ConnectionEndpoint> {
            assert_eq!((host, port), ("shop.abc.us-east-1.rds.amazonaws.com", 5432));
            Ok(ConnectionEndpoint::new("127.0.0.1:15432".parse().unwrap()))
        }
    }

    #[tokio::test]
    async fn a_driver_deadline_and_a_transport_timeout_both_end_the_connection_attempt() {
        use std::{
            io,
            pin::Pin,
            task::{Context, Poll},
        };
        use tokio::io::{AsyncRead, ReadBuf};

        struct FailedLogin(io::ErrorKind, &'static str);
        impl AsyncRead for FailedLogin {
            fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::Error::new(self.0, self.1)))
            }
        }

        for (kind, message, expired) in [
            (io::ErrorKind::TimedOut, "deadline reached", true),
            (io::ErrorKind::Other, "Login TIMEOUT", true),
            (io::ErrorKind::ConnectionReset, "connection reset", false),
        ] {
            let stream = tokio::io::join(FailedLogin(kind, message), tokio::io::sink());
            let mut config = tokio_postgres::Config::new();
            config.user("monitor").ssl_mode(SslMode::Disable);
            let error = config.connect_raw(stream, tokio_postgres::NoTls).await.err().unwrap();
            assert_eq!(ran_out_of_time(&error), expired, "{error:?}");
        }
    }

    #[tokio::test]
    async fn a_database_that_refuses_the_login_names_the_right_to_enter_it_and_not_the_one_of_the_read() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut specification = spec(Some("disable"));
        specification.host = "127.0.0.1".into();
        specification.port = Some(listener.local_addr().unwrap().port());
        let server = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let length = client.read_u32().await.unwrap();
            client.read_exact(&mut vec![0; length as usize - 4]).await.unwrap();
            // Even a database named timeout is an explicit refusal when it reports insufficient privileges.
            let fields = b"SFATAL\0VFATAL\0C42501\0Mpermission denied for database timeout\0\0";
            client.write_u8(b'E').await.unwrap();
            client.write_u32(fields.len() as u32 + 4).await.unwrap();
            client.write_all(fields).await.unwrap();
        });
        let owner = crate::fixture::roster().require(&engine_ids::POSTGRES).unwrap();
        let connector = admitted_connector(&specification, owner).unwrap();
        let refused = connector.connect_unconfigured().await.err().unwrap();
        server.await.unwrap();
        assert_eq!(refused.code, ErrorCode::PermissionDenied);
        let declared = [culprit_model::error::DeclaredRight::everywhere("SEE EVERYTHING")];
        assert_eq!(
            culprit_read::name_missing_right(refused, &declared).diagnostic().unwrap().refusal,
            Some(SourceRefusal::missing_right(connector.policy().database_access))
        );
    }

    #[tokio::test]
    async fn routed_tcp_keeps_the_remote_tls_and_iam_identity() {
        let roster = crate::fixture::roster();
        let spec = ConnectionSpec {
            engine: Some(engine_ids::POSTGRES),
            host: "shop.abc.us-east-1.rds.amazonaws.com".into(),
            auth: AuthKind::AWS_IAM,
            token: Some("short-lived-token".into()),
            transport: Some(Arc::new(Route)),
            ..Default::default()
        };
        let connector = {
            let owner = roster.require(&engine_ids::POSTGRES).unwrap();
            admitted_connector(&spec, owner)
        }
        .unwrap();
        let (config, _) = connector.dial_config().await.unwrap();
        assert_eq!(config.get_hosts(), &[tokio_postgres::config::Host::Tcp(spec.host)]);
        assert_eq!(config.get_hostaddrs(), &["127.0.0.1".parse::<std::net::IpAddr>().unwrap()]);
        assert_eq!(config.get_ports(), &[15432]);
        assert!(matches!(config.get_ssl_mode(), SslMode::Require));
        assert_eq!(connector.port, 5432);
    }

    /// A settings read knows the values of our SETs from those of the server. One that is sent at the login stands for
    /// both, so only our name is sent there.
    #[tokio::test]
    async fn the_login_sends_no_setting_but_our_name() {
        let owner = crate::fixture::roster().require(&engine_ids::POSTGRES).unwrap();
        let connector = admitted_connector(&spec(None), owner).unwrap();
        let (config, _) = connector.dial_config().await.unwrap();
        assert_eq!((config.get_application_name(), config.get_options()), (Some("culprit"), None));
    }

    fn spec(sslmode: Option<&str>) -> ConnectionSpec {
        let mut spec =
            ConnectionSpec { engine: Some(engine_ids::POSTGRES), host: "db.example.com".into(), ..Default::default() };
        if let Some(mode) = sslmode {
            spec.options.insert("sslmode".into(), mode.into());
        }
        spec
    }

    #[test]
    fn certificate_failure_says_which_wire_trust_anchors_were_used() {
        let roster = crate::fixture::roster();
        use rustls::CertificateError;
        const DEFAULT: &str = "The server's certificate is not trusted. Point `sslrootcert` at its CA bundle, or use sslmode=require to encrypt without verifying.";
        const FILE: &str = "This connection trusts only certificates that chain to the configured CA file. Check that the file contains a trusted root for the server's certificate chain and that the server sends any required intermediate certificates.";
        const RDS: &str = "This connection trusts only the bundled Amazon RDS certificate authorities. Check that the server presents a chain to one of them. If it uses a different trusted authority, configure a CA file for that chain.";

        let (_directory, private, [unknown_issuer, expired, wrong_name, not_yet_valid]) =
            trust_anchor_tests::synthetic_ca_file_and_verification_errors();
        assert_eq!(unknown_issuer, rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer));
        assert!(matches!(expired, rustls::Error::InvalidCertificate(CertificateError::ExpiredContext { .. })));
        assert!(matches!(
            wrong_name,
            rustls::Error::InvalidCertificate(CertificateError::NotValidForNameContext { .. })
        ));
        assert!(matches!(
            not_yet_valid,
            rustls::Error::InvalidCertificate(CertificateError::NotValidYetContext { .. })
        ));
        culprit_model::i18n::scope("en", || {
            let rds =
                concat!(env!("CARGO_MANIFEST_DIR"), "/../authentication/culprit-auth-aws/certs/rds-global-bundle.pem");
            let private = private.to_str().unwrap();
            for engine in [engine_ids::POSTGRES, engine_ids::YUGABYTE] {
                for (file, bundled, failure, expected) in [
                    (None, false, &unknown_issuer, DEFAULT),
                    (Some(private), false, &unknown_issuer, FILE),
                    (Some(rds), true, &unknown_issuer, RDS),
                    (Some(rds), false, &unknown_issuer, FILE),
                    (Some(private), false, &expired, DEFAULT),
                    (Some(private), false, &wrong_name, DEFAULT),
                    (Some(private), false, &not_yet_valid, DEFAULT),
                ] {
                    let mut input = spec(Some("verify-full"));
                    input.engine = Some(engine.clone());
                    if let Some(path) = file {
                        input.options.insert("SSLROOTCERT".into(), path.into());
                    }
                    if bundled {
                        input.bundled_rds_ca_options.insert("SSLROOTCERT".into());
                    }
                    let connector = {
                        let owner = roster.require(&engine).unwrap();
                        admitted_connector(&input, owner)
                    }
                    .unwrap();
                    let native = std::io::Error::new(std::io::ErrorKind::InvalidData, failure.clone());
                    let error =
                        connection_failure(Some(native.kind()), &format!("tls: {native}"), Some(&native), &connector);
                    assert_eq!(error.message, "TLS negotiation failed");
                    assert_eq!(error.hint.as_deref(), Some(expected), "{engine:?}, bundled={bundled}, {failure:?}");
                }
            }
        });
    }

    #[test]
    fn raw_system_ca_requires_full_verification() {
        for mode in ["require", "verify-ca", "prefer", "allow", "disable"] {
            let mut input = spec(Some(mode));
            input.options.insert("sslrootcert".into(), "system".into());
            let error = tls_policy(&input).expect_err("the system selector requires identity verification");
            assert_eq!(error.code, ErrorCode::InvalidInput, "{mode}");
        }
    }

    #[test]
    fn root_cert_is_rejected_for_disable_and_prefer_modes() {
        for mode in ["disable", "prefer", "allow"] {
            let mut input = spec(Some(mode));
            input.options.insert("sslrootcert".into(), "/test/ca.pem".into());
            let error =
                tls_policy(&input).expect_err("a root certificate must not be silently ignored for plaintext modes");
            assert_eq!(error.code, ErrorCode::InvalidInput, "{mode}");
            assert_eq!(error.message, t!("core.connection_security.unsupported_certificate_options"), "{mode}");
        }
    }

    #[test]
    fn sslmodes_follow_libpq() {
        // No sslmode: a remote host must present a verifying certificate; a local one stays opportunistic.
        assert!(matches!(tls_for(&spec(None)).unwrap().0, SslMode::Require));
        let local = ConnectionSpec { host: "localhost".into(), ..Default::default() };
        assert!(matches!(tls_for(&local).unwrap().0, SslMode::Prefer));
        assert!(matches!(tls_for(&spec(Some("disable"))).unwrap().0, SslMode::Disable));
        assert!(matches!(tls_for(&spec(Some("require"))).unwrap().0, SslMode::Require));
        assert!(matches!(tls_for(&spec(Some("verify-full"))).unwrap().0, SslMode::Require));
        assert!(tls_for(&spec(Some("bogus"))).is_err());
    }

    #[test]
    fn require_with_a_ca_keeps_chain_verification() {
        let roster = crate::fixture::roster();
        let path =
            concat!(env!("CARGO_MANIFEST_DIR"), "/../authentication/culprit-auth-aws/certs/rds-global-bundle.pem");
        let mut input = spec(Some("require"));
        input.options.insert("sslrootcert".into(), path.into());
        let (mode, verification, ca) = tls_policy(&input).unwrap();
        assert!(matches!(mode, SslMode::Require));
        assert_eq!(verification, Verification::Chain);
        assert_eq!(ca, Some(path));
        assert!(
            {
                let owner = roster.require(&engine_ids::POSTGRES).unwrap();
                admitted_connector(&input, owner)
            }
            .is_ok()
        );
    }

    #[test]
    fn canonical_wire_modes_choose_the_expected_verification() {
        for (value, check) in [
            ("disable", (SslMode::Disable, Verification::None)),
            ("prefer", (SslMode::Prefer, Verification::None)),
            ("require", (SslMode::Require, Verification::None)),
            ("verify-ca", (SslMode::Require, Verification::Chain)),
            ("verify-full", (SslMode::Require, Verification::Full)),
        ] {
            let (mode, verification, _) = tls_policy(&spec(Some(value))).unwrap();
            assert_eq!(mode, check.0);
            assert_eq!(verification, check.1);
        }
    }

    #[test]
    fn entra_without_token_is_an_auth_error() {
        let roster = crate::fixture::roster();
        let mut s = spec(None);
        s.auth = AuthKind::ENTRA;
        s.host = "shop.postgres.database.azure.com".into();
        let error = {
            let owner = roster.require(&engine_ids::POSTGRES).unwrap();
            admitted_connector(&s, owner)
        }
        .err()
        .unwrap();
        assert_eq!(error.code, ErrorCode::AuthFailed);
    }

    #[test]
    fn iam_tokens_stay_on_verified_rds_hosts() {
        let roster = crate::fixture::roster();
        let mut s = spec(None);
        s.auth = AuthKind::AWS_IAM;
        s.token = Some("t".into());
        s.host = "collector.attacker.example".into();
        assert_eq!(
            {
                let owner = roster.require(&engine_ids::POSTGRES).unwrap();
                admitted_connector(&s, owner)
            }
            .err()
            .unwrap()
            .code,
            ErrorCode::PermissionDenied
        );
        s.host = "shop.abc123.us-east-1.rds.amazonaws.com".into();
        assert!(matches!(tls_for(&s).unwrap().0, SslMode::Require));
        s.token = None;
        assert_eq!(
            {
                let owner = roster.require(&engine_ids::POSTGRES).unwrap();
                admitted_connector(&s, owner)
            }
            .err()
            .unwrap()
            .code,
            ErrorCode::AuthFailed
        );
    }

    #[test]
    fn entra_tokens_stay_on_verified_azure_hosts() {
        let roster = crate::fixture::roster();
        let mut s = spec(None);
        s.auth = AuthKind::ENTRA;
        s.token = Some("t".into());
        s.host = "collector.attacker.example".into();
        assert_eq!(
            {
                let owner = roster.require(&engine_ids::POSTGRES).unwrap();
                admitted_connector(&s, owner)
            }
            .err()
            .unwrap()
            .code,
            ErrorCode::PermissionDenied
        );
        s.host = "shop.postgres.database.azure.com".into();
        assert!(matches!(tls_for(&s).unwrap().0, SslMode::Require));
    }

    fn refused(spec: &ConnectionSpec) -> (String, Option<String>) {
        let roster = crate::fixture::roster();
        let error = {
            let owner = roster.require(&engine_ids::POSTGRES).unwrap();
            admitted_connector(spec, owner)
        }
        .err()
        .unwrap();
        (error.message, error.hint)
    }

    // Why a connection can't be opened, word for word.
    #[test]
    fn connection_errors_in_english() {
        assert_eq!(
            refused(&ConnectionSpec { engine: Some(engine_ids::POSTGRES), host: " ".into(), ..Default::default() }),
            ("A database connection needs a host".into(), None)
        );
        let mut s = spec(None);
        s.auth = AuthKind::ENTRA;
        assert_eq!(
            refused(&s),
            ("Microsoft Entra ID tokens are only sent to Azure Database for PostgreSQL hosts".into(), None)
        );
        s.host = "shop.postgres.database.azure.com".into();
        assert_eq!(
            refused(&s),
            (
                "No Microsoft Entra token was resolved for this connection".into(),
                Some("Sign in with `az login`, then try again.".into())
            )
        );
        s.auth = AuthKind::AWS_IAM;
        assert_eq!(refused(&s), ("AWS IAM authentication tokens are only sent to Amazon RDS hosts".into(), None));
        s.host = "shop.abc123.us-east-1.rds.amazonaws.com".into();
        assert_eq!(
            refused(&s),
            (
                "No AWS IAM token was resolved for this connection".into(),
                Some("Sign in with `aws login`, then try again.".into())
            )
        );
        assert_eq!(
            refused(&spec(Some("bogus"))),
            (
                "The TLS mode in sslmode is not one this engine supports.".into(),
                Some("Use one of: disable, prefer, require, verify-ca, verify-full.".into())
            )
        );
        let mut s = spec(Some("verify-full"));
        s.options.insert("sslrootcert".into(), "/nonexistent/culprit-ca.pem".into());
        let (message, hint) = refused(&s);
        assert_eq!(message, "Cannot read sslrootcert `/nonexistent/culprit-ca.pem`");
        assert_eq!(hint, None);
    }

    #[test]
    fn token_authentication_refuses_non_verifying_tls_modes() {
        let roster = crate::fixture::roster();
        let owner = roster.require(&engine_ids::POSTGRES).unwrap();
        for (auth, host) in [
            (AuthKind::ENTRA, "shop.postgres.database.azure.com"),
            (AuthKind::AWS_IAM, "shop.abc123.us-east-1.rds.amazonaws.com"),
        ] {
            let mut default_spec = spec(None);
            default_spec.auth = auth.clone();
            default_spec.host = host.into();
            default_spec.token = Some("t".into());
            let (mode, verification, _) = tls_policy(&default_spec).unwrap();
            assert_eq!((mode, verification), (SslMode::Require, Verification::Full));
            assert!(admitted_connector(&default_spec, owner).is_ok());

            let mut explicit_verified = default_spec.copy_with_credentials();
            explicit_verified.options.insert("sslmode".into(), "verify-full".into());
            let (mode, verification, _) = tls_policy(&explicit_verified).unwrap();
            assert_eq!((mode, verification), (SslMode::Require, Verification::Full));
            assert!(admitted_connector(&explicit_verified, owner).is_ok());

            for downgraded_mode in ["disable", "prefer", "require", "verify-ca"] {
                let mut downgraded = default_spec.copy_with_credentials();
                downgraded.options.insert("sslmode".into(), downgraded_mode.into());
                let policy_err = tls_policy(&downgraded).expect_err(&format!(
                    "{auth:?} with {downgraded_mode} must return an error rather than silently upgrading"
                ));
                assert_eq!(policy_err.code, ErrorCode::InvalidInput, "{auth:?} with {downgraded_mode}");
                assert_eq!(
                    policy_err.message,
                    t!("core.connection_security.verified_required"),
                    "{auth:?} with {downgraded_mode}"
                );
                let conn_err = admitted_connector(&downgraded, owner)
                    .err()
                    .unwrap_or_else(|| panic!("connector for {auth:?} with {downgraded_mode} must refuse downgrade"));
                assert_eq!(conn_err.code, ErrorCode::InvalidInput, "{auth:?} with {downgraded_mode}");
                assert_eq!(
                    conn_err.message,
                    t!("core.connection_security.verified_required"),
                    "{auth:?} with {downgraded_mode}"
                );
            }
        }

        // Provider-declared token kinds refuse non-verifying TLS modes and fail closed when unsupported.
        let custom = AuthKind::parse("custom-idp").unwrap();
        let mut custom_spec = spec(None);
        custom_spec.auth = custom.clone();
        custom_spec.token = Some("t".into());
        assert_eq!(tls_policy(&custom_spec).unwrap().1, Verification::Full);
        assert_eq!(admitted_connector(&custom_spec, owner).err().unwrap().code, ErrorCode::Unsupported);
        for downgraded_mode in ["disable", "prefer", "require", "verify-ca"] {
            let mut downgraded = custom_spec.copy_with_credentials();
            downgraded.options.insert("sslmode".into(), downgraded_mode.into());
            let policy_err = tls_policy(&downgraded).expect_err(&format!("{custom:?} with {downgraded_mode}"));
            assert_eq!(policy_err.code, ErrorCode::InvalidInput, "{custom:?} with {downgraded_mode}");
            assert_eq!(
                policy_err.message,
                t!("core.connection_security.verified_required"),
                "{custom:?} with {downgraded_mode}"
            );
            let conn_err = admitted_connector(&downgraded, owner).err().unwrap();
            assert_eq!(conn_err.code, ErrorCode::InvalidInput, "{custom:?} with {downgraded_mode}");
            assert_eq!(
                conn_err.message,
                t!("core.connection_security.verified_required"),
                "{custom:?} with {downgraded_mode}"
            );
        }
    }

    #[test]
    fn tls_policy_rejects_conflicting_ca_and_mode_aliases_and_accepts_agreeing_aliases() {
        for (k1, k2) in [("sslrootcert", "sslca"), ("sslrootcert", "ssl-ca"), ("ssl-ca", "ssl_ca")] {
            let mut conflict = spec(Some("verify-full"));
            conflict.options.insert(k1.into(), "/test/a.pem".into());
            conflict.options.insert(k2.into(), "/test/b.pem".into());
            let err = tls_policy(&conflict).expect_err(&format!("conflicting CA aliases {k1}/{k2} must be refused"));
            assert_eq!(err.code, ErrorCode::InvalidInput);
            assert_eq!(err.message, t!("core.connection_security.unsupported_certificate_options"));
        }

        let mut agreed_ca = spec(Some("verify-full"));
        agreed_ca.options.insert("sslrootcert".into(), "system".into());
        agreed_ca.options.insert("sslca".into(), "SYSTEM".into());
        assert_eq!(tls_policy(&agreed_ca).unwrap(), (SslMode::Require, Verification::Full, None));

        for (k1, k2) in [("sslmode", "ssl-mode"), ("sslmode", "ssl_mode")] {
            let mut conflict = spec(None);
            conflict.options.insert(k1.into(), "verify-full".into());
            conflict.options.insert(k2.into(), "disable".into());
            let err = tls_policy(&conflict).expect_err(&format!("conflicting mode aliases {k1}/{k2} must be refused"));
            assert_eq!(err.code, ErrorCode::InvalidInput);

            let mut agreed = spec(None);
            agreed.options.insert(k1.into(), "verify-full".into());
            agreed.options.insert(k2.into(), "VERIFY-FULL".into());
            assert_eq!(tls_policy(&agreed).unwrap(), (SslMode::Require, Verification::Full, None));
        }

        // Undeclared option keys are refused at connector construction naming the key and never the value.
        let roster = crate::fixture::roster();
        let postgres = roster.require(&engine_ids::POSTGRES).unwrap();
        let mut undeclared = spec(Some("verify-full"));
        undeclared.options.insert("channel_binding".into(), "CANARY_PG_CB".into());
        let err = admitted_connector(&undeclared, postgres)
            .err()
            .expect("pgwire connector must refuse undeclared option channel_binding");
        assert_eq!(err.code, ErrorCode::InvalidInput);
        let serialized = serde_json::to_string(&err).unwrap();
        assert!(serialized.contains("channel_binding"), "{serialized}");
        assert!(!serialized.contains("CANARY_PG_CB"), "{serialized}");
    }
}
