use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, Once, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use culprit_model::{
    ConnectionSecurityMode, ConnectionSecuritySpec, Engine, Error, ErrorCode, Result,
    authentication_endpoint::{aws_iam_host_allowed, entra_host_allowed_for_suffixes},
    error::SourceRefusal,
    i18n::Message,
    t,
};
use culprit_mysql_knowledge::activity::ACCESS_DENIED;
use culprit_mysql_knowledge::reads::capture::recipes::rights;
#[cfg(test)]
use culprit_protocol::connection::AuthKind;
use culprit_protocol::{
    CollectionStop, SourceShutdown,
    connection::{
        ConnectionEndpoint, ConnectionSpec, ConnectionTransport, exclusive_ca_hint, resolve_ca_option,
        resolve_raw_mode, transport_error, validate_certificate_options,
    },
};
use culprit_read::Connecting;
use mysql_async::{Conn, DriverError, IoError, OptsBuilder, SslOpts};

/// Marks Culprit's own statements so workload collection leaves them out of the application's history.
use crate::native_profile::NativeProfile;

pub use culprit_mysql_knowledge::reads::session::TAG;
pub(crate) const DEFAULT_STATEMENT_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const NATIVE_PACKET_BYTES: usize = 16 * 1024 * 1024;
/// The protocol's own ceiling, so the server decides which of a person's values are too large.
const LARGEST_PACKET_BYTES: usize = 1024 * 1024 * 1024;
const NATIVE_CLIENT_IDLE_SECONDS: usize = 60;

#[derive(Clone, Copy)]
pub(crate) enum Session {
    /// Culprit's own bounded reads.
    Read,
    /// A statement a person started: its values can be as large as the server allows.
    Person,
    /// Stops the work of another session. It still opens once the provider is closed, or that work could never be stopped.
    Control,
}

#[derive(Clone, Copy)]
enum Bootstrap {
    #[cfg(test)]
    DriverManaged,
    Owned,
    PersonStarted,
}
impl Bootstrap {
    fn options(self, base: OptsBuilder) -> OptsBuilder {
        match self {
            #[cfg(test)]
            Self::DriverManaged => base,
            // mysql_async otherwise sends untagged SELECTs from Conn::new. These are client-side limits, not
            // changes to server variables; the owned reader performs its own bounded, accounted SQL setup.
            Self::Owned => {
                base.max_allowed_packet(Some(NATIVE_PACKET_BYTES)).wait_timeout(Some(NATIVE_CLIENT_IDLE_SECONDS))
            }
            Self::PersonStarted => {
                base.max_allowed_packet(Some(LARGEST_PACKET_BYTES)).wait_timeout(Some(NATIVE_CLIENT_IDLE_SECONDS))
            }
        }
    }
}

/// One line of what a session sends first.
pub(crate) struct SetupLine {
    pub sql: &'static str,
    /// Without it, a session that a person started doesn't go on either.
    pub required: bool,
    /// What goes out if the server refuses the line because of the last part of it. Culprit can do without that part, and the
    /// rest of the line protects the server.
    pub otherwise: Option<&'static str>,
}

impl SetupLine {
    const fn required(sql: &'static str) -> Self {
        Self { sql, required: true, otherwise: None }
    }
    const fn wanted(sql: &'static str, otherwise: &'static str) -> Self {
        Self { sql, required: false, otherwise: Some(otherwise) }
    }
}

/// Every session is read-only, runs in UTC with standard backslash escaping, gives up on locks after two seconds,
/// and never runs a statement for more than ten seconds. Settings a server refuses are skipped; read-only, UTC,
/// and clearing `NO_BACKSLASH_ESCAPES` are required. The mark says that the session is Culprit's own, see `OWN_SESSION`.
///
/// MySQL 8 keeps the sizes and next numbers of its tables for a day as soon as any session with default settings has asked
/// for them. With an expiry of 0 a session gets what they are now, and keeps nothing for others. Any login may set it.
///
/// MySQL 9.7 writes a plan as JSON in a new form, and has none in it for an `UPDATE`. The session that asks for the plan
/// chooses the form, also for the statement of another session. Any login may set that as well.
/// Older servers and MariaDB take these parts for comments.
pub(crate) const SESSION_SETUP: [SetupLine; 4] = [
    SetupLine::required("SET SESSION TRANSACTION READ ONLY"),
    SetupLine::required(
        "SET SESSION time_zone = '+00:00', sql_mode = TRIM(BOTH ',' FROM REPLACE(CONCAT(',', @@SESSION.sql_mode, ','), ',NO_BACKSLASH_ESCAPES,', ','))",
    ),
    SetupLine::wanted("SET SESSION lock_wait_timeout = 2, @culprit_session = 1", "SET SESSION lock_wait_timeout = 2"),
    SetupLine::wanted(
        "SET SESSION innodb_lock_wait_timeout = 2 /*!80000 , information_schema_stats_expiry = 0 */ /*!80300 , explain_json_format_version = 1 */",
        "SET SESSION innodb_lock_wait_timeout = 2 /*!80000 , information_schema_stats_expiry = 0 */",
    ),
];

pub use culprit_mysql_knowledge::reads::Flavor;

pub(crate) fn session_timeout_sql(flavor: Flavor, timeout: Duration) -> String {
    match flavor {
        Flavor::Mysql => format!("SET SESSION max_execution_time = {}", timeout.as_millis().max(1)),
        Flavor::Mariadb => format!("SET SESSION max_statement_time = {}", timeout.as_secs_f64().max(0.001)),
    }
}

/// Lifts the timeout for a statement the person chose to run as a change: MySQL never limited it.
pub(crate) fn lift_session_timeout_sql(flavor: Flavor) -> Option<&'static str> {
    match flavor {
        Flavor::Mysql => None,
        Flavor::Mariadb => Some("SET SESSION max_statement_time = 0"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tls {
    Disabled,
    /// Encrypt when the server offers TLS, without verifying its certificate; fall back to plaintext otherwise.
    Preferred,
    /// Encrypt, without verifying the certificate.
    Required,
    /// Encrypt and verify the certificate chain, not the host name.
    VerifyCa,
    /// Encrypt and verify both the chain and the host name.
    VerifyIdentity,
}

fn configured_tls_mode<'a>(
    spec: &ConnectionSpec,
    security: &'a ConnectionSecuritySpec,
) -> Result<(Tls, &'a ConnectionSecurityMode)> {
    let mode = resolve_raw_mode(security, spec)?;
    let tls = match mode.value.as_str() {
        "DISABLED" => Tls::Disabled,
        "PREFERRED" => Tls::Preferred,
        "REQUIRED" => Tls::Required,
        "VERIFY_CA" => Tls::VerifyCa,
        "VERIFY_IDENTITY" => Tls::VerifyIdentity,
        _ => unreachable!("MySQL profile returned an unsupported TLS mode"),
    };
    Ok((tls, mode))
}

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
fn configured_tls(spec: &ConnectionSpec, security: &ConnectionSecuritySpec) -> Result<Tls> {
    Ok(configured_tls_mode(spec, security)?.0)
}

/// Report the native parser's policy without connecting to a server.
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub fn parsed_tls_mode(spec: &ConnectionSpec) -> Result<&'static str> {
    let security = crate::DRIVER.owner().spec().connection_security().expect("MySQL has network security settings");
    Ok(match configured_tls(spec, &security)? {
        Tls::Disabled => "DISABLED",
        Tls::Preferred => "PREFERRED",
        Tls::Required => "REQUIRED",
        Tls::VerifyCa => "VERIFY_CA",
        Tls::VerifyIdentity => "VERIFY_IDENTITY",
    })
}

/// Plaintext permitted, chain verified, and server identity verified.
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub fn parsed_tls_verification(spec: &ConnectionSpec) -> Result<(bool, bool, bool)> {
    let connector = Connector::new(spec)?;
    let plaintext = matches!(connector.tls, Tls::Disabled | Tls::Preferred);
    let Some(ssl) = connector.ssl_opts(connector.tls) else { return Ok((plaintext, false, false)) };
    let chain = !ssl.accept_invalid_certs();
    Ok((plaintext, chain, chain && !ssl.skip_domain_validation()))
}

/// Which database a session starts in. Collectors start in none, so their own statements are never attributed to the
/// application's schema in performance_schema; EXPLAIN of captured statements needs the application's schema.
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub fn parsed_tls_uses_configured_ca(spec: &ConnectionSpec) -> Result<bool> {
    let connector = Connector::new(spec)?;
    Ok(connector
        .ssl_opts(connector.tls)
        .is_some_and(|options| options.disable_built_in_roots() && !options.root_certs().is_empty()))
}

pub use culprit_mysql_knowledge::reads::session::Scope;

/// With `PREFERRED`, that the server has said it has no TLS. The other modes never write or read this.
///
/// An attempt to encrypt ends there before the login. The server counts it as a failed connection and can write a warning
/// into its log, so it isn't tried again for each read. Each connector learns it for itself.
#[derive(Clone, Default)]
struct WithoutTls(Arc<Mutex<Option<Said>>>);

#[derive(Clone, Copy)]
struct Said {
    at: Instant,
    /// The number of the last session. A server that restarts begins to count again.
    session: u32,
}

/// A server can also get its certificate while it runs.
const TRY_TLS_AGAIN_AFTER: Duration = Duration::from_secs(60 * 60);

impl WithoutTls {
    fn said(&self) -> MutexGuard<'_, Option<Said>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn remember(&self, at: Instant, session: u32) {
        *self.said() = Some(Said { at, session });
    }

    fn holds(&self, now: Instant) -> bool {
        self.said().is_some_and(|said| now.saturating_duration_since(said.at) < TRY_TLS_AGAIN_AFTER)
    }

    /// Whether the server that said it still runs, judging by the number of a new session.
    fn is_from_the_same_run(&self, session: u32) -> bool {
        let mut said = self.said();
        let same = said.filter(|said| said.session < session);
        *said = same.map(|said| Said { session, ..said });
        same.is_some()
    }

    fn forget(&self) {
        *self.said() = None;
    }
}

pub struct Connector {
    pub(crate) owner: Engine,
    base: OptsBuilder,
    transport: Option<Arc<dyn ConnectionTransport>>,
    flavor: OnceLock<Flavor>,
    /// `VERSION()` as the server reports it, read with the flavor on the first session.
    version: OnceLock<String>,
    tls: Tls,
    without_tls: WithoutTls,
    root_cert: Option<PathBuf>,
    certificate_hint: Option<Message>,
    pub host: String,
    pub port: u16,
    pub database: Option<String>,
    pub(crate) fence: culprit_read::ReadFence,
    pub(crate) innodb_copy: crate::read::CopyReads,
    pub(crate) sessions: culprit_read::SessionRecord,
    pub(crate) observation: Option<Arc<dyn culprit_read::ReaderObserver>>,
    profile: Option<NativeProfile>,
}
// The driver's configuration holds the password in plain text.
culprit_model::never_implements!(Connector: std::fmt::Debug);

impl culprit_mysql_knowledge::reads::session::SessionHost for Connector {
    type Reader = crate::read::ReadSession;

    fn target(&self) -> culprit_mysql_knowledge::reads::session::Target<'_> {
        self.target()
    }
    fn owner(&self) -> Engine {
        self.owner
    }
    fn flavor(&self) -> Flavor {
        self.flavor()
    }
    fn version(&self) -> Option<&str> {
        self.version()
    }
    fn source_shutdown(&self) -> SourceShutdown {
        Connector::source_shutdown(self)
    }
    fn application(self: &Arc<Self>, scope: Scope) -> Self::Reader {
        Self::Reader::application(self.clone(), scope)
    }
    fn bounded(self: &Arc<Self>, budget: culprit_protocol::CollectionBudget) -> Self::Reader {
        Self::Reader::new(self.clone(), budget, Scope::Server)
    }
}

impl Connector {
    pub(crate) fn target(&self) -> culprit_mysql_knowledge::reads::session::Target<'_> {
        culprit_mysql_knowledge::reads::session::Target {
            host: &self.host,
            port: self.port,
            database: self.database.as_deref(),
        }
    }

    #[cfg(any(test, feature = "native-test-support"))]
    pub fn new(spec: &ConnectionSpec) -> Result<Connector> {
        Self::new_in(spec, crate::DRIVER.owner())
    }

    pub(crate) fn new_in(spec: &ConnectionSpec, owner: Engine) -> Result<Connector> {
        if owner.id() != culprit_mysql_portable::ID {
            return Err(Error::invalid(t!("collection.invalid_source")));
        }
        let profile = owner.spec();
        spec.check_transport()?;
        install_crypto_provider();
        let host = spec.host.trim().to_string();
        if host.is_empty() {
            return Err(Error::invalid(t!("provider.mysql.connect.host_required")));
        }
        let port = spec
            .port
            .or_else(|| profile.default_port())
            .ok_or_else(|| Error::new(ErrorCode::Unsupported, t!("core.connection.network_port_unavailable")))?;
        let user = spec.user.clone().filter(|u| !u.is_empty()).ok_or_else(|| {
            Error::invalid(t!("provider.mysql.connect.user_required"))
                .with_hint(t!("provider.mysql.connect.user_required_hint"))
        })?;
        culprit_protocol::connection::validate_declared_options(profile, spec)?;
        let security = profile.connection_security().expect("MySQL has network security settings");
        let (tls, mode) = configured_tls_mode(spec, &security)?;
        let root_cert = resolve_ca_option(&security, spec)?;
        let ca_path = root_cert.map(|(_, path)| path);
        let system_ca = ca_path.is_some_and(|path| security.is_system_ca(path));
        validate_certificate_options(&security, Some(mode), ca_path, None, false)?;
        let file_ca = root_cert.filter(|_| !system_ca);
        let verifier_ca_key =
            file_ca.filter(|_| matches!(tls, Tls::VerifyCa | Tls::VerifyIdentity)).map(|(key, _)| key);
        let certificate_hint = exclusive_ca_hint(&security, spec, verifier_ca_key);
        let mut base = OptsBuilder::default()
            .ip_or_hostname(host.clone())
            .tcp_port(port)
            .user(Some(user))
            .prefer_socket(false)
            .tcp_nodelay(true)
            .stmt_cache_size(0)
            // Names Culprit's sessions to whoever looks at the server. Over an encrypted connection the name is lost, so
            // Culprit counts its own by `OWN_SESSION`.
            .connect_attribute("program_name", "culprit");
        // mysql_async owns the exposed credential in the options retained by this connector.
        match spec.auth.as_str() {
            "password" => base = base.pass(spec.password.as_ref().map(|value| value.expose_secret().to_owned())),
            "none" => {}
            "entra" => {
                if !entra_host_allowed_for_suffixes(&host, profile.entra_allowed_host_suffixes()) {
                    return Err(Error::new(ErrorCode::PermissionDenied, t!("provider.mysql.connect.entra_hosts_only")));
                }
                let token = spec.token.as_ref().ok_or_else(|| {
                    Error::new(ErrorCode::AuthFailed, t!("provider.mysql.connect.no_entra_token"))
                        .with_hint(t!("provider.mysql.connect.no_entra_token_hint"))
                })?;
                base = base.pass(Some(token.expose_secret().to_owned())).enable_cleartext_plugin(true);
            }
            "aws-iam" => {
                if !aws_iam_host_allowed(&host) {
                    return Err(Error::new(ErrorCode::PermissionDenied, t!("provider.mysql.connect.iam_hosts_only")));
                }
                let token = spec.token.as_ref().ok_or_else(|| {
                    Error::new(ErrorCode::AuthFailed, t!("provider.mysql.connect.no_iam_token"))
                        .with_hint(t!("provider.mysql.connect.no_iam_token_hint"))
                })?;
                base = base.pass(Some(token.expose_secret().to_owned())).enable_cleartext_plugin(true);
            }
            _ => return Err(spec.auth.unsupported_error()),
        }
        let innodb_copy = crate::read::CopyReads::of_server(&host, port);
        Ok(Connector {
            owner,
            base,
            transport: spec.transport.clone(),
            flavor: OnceLock::new(),
            version: OnceLock::new(),
            tls,
            without_tls: WithoutTls::default(),
            root_cert: file_ca.map(|(_, path)| PathBuf::from(path)),
            certificate_hint,
            host,
            port,
            database: spec.database.clone().filter(|d| !d.is_empty()),
            fence: culprit_read::ReadFence::default(),
            innodb_copy,
            sessions: culprit_read::SessionRecord::default(),
            observation: None,
            profile: None,
        })
    }

    pub(crate) fn with_profile(&self, profile: NativeProfile) -> Self {
        Self { profile: Some(profile), ..self.with_sessions(self.sessions.clone()) }
    }

    /// The same server and login, with a record of its own for the sessions that it opens.
    pub(crate) fn with_sessions(&self, sessions: culprit_read::SessionRecord) -> Self {
        Self {
            owner: self.owner,
            base: self.base.clone(),
            transport: self.transport.clone(),
            flavor: OnceLock::new(),
            version: OnceLock::new(),
            tls: self.tls,
            without_tls: self.without_tls.clone(),
            root_cert: self.root_cert.clone(),
            certificate_hint: self.certificate_hint.clone(),
            host: self.host.clone(),
            port: self.port,
            database: self.database.clone(),
            fence: self.fence.clone(),
            innodb_copy: self.innodb_copy.clone(),
            sessions,
            observation: self.observation.clone(),
            profile: None,
        }
    }
    pub(crate) fn profile(&self) -> Option<&NativeProfile> {
        self.profile.as_ref()
    }
    pub(crate) fn check_profile(&self) -> Result<()> {
        check_admission(self.profile())
    }
    fn ssl_opts(&self, tls: Tls) -> Option<SslOpts> {
        let roots = |opts: SslOpts| match &self.root_cert {
            Some(path) => opts.with_root_certs(vec![path.clone().into()]).with_disable_built_in_roots(true),
            None => opts,
        };
        match tls {
            Tls::Disabled => None,
            Tls::Preferred | Tls::Required => {
                Some(SslOpts::default().with_danger_accept_invalid_certs(true).with_danger_skip_domain_validation(true))
            }
            Tls::VerifyCa => Some(roots(SslOpts::default().with_danger_skip_domain_validation(true))),
            Tls::VerifyIdentity => Some(roots(SslOpts::default())),
        }
    }

    /// Open a test's own session in `scope`, prepared with the read-only settings.
    #[cfg(test)]
    pub async fn connect(&self, scope: Scope) -> Result<Conn> {
        use culprit_mysql_knowledge::reads::session::{VERSION_SQL, require_version};
        use mysql_async::prelude::Queryable;
        if let Some(observer) = &self.observation {
            observer.untracked_enrichment();
        }
        self.fence.ensure_available()?;
        let mut conn = self.open_connection(Bootstrap::DriverManaged, self.profile()).await?;
        let flavor = match self.flavor.get() {
            Some(flavor) => *flavor,
            None => {
                let version: Option<String> =
                    conn.query_first(format!("{VERSION_SQL} {TAG}")).await.map_err(map_error)?;
                self.record_version(require_version(version)?)
            }
        };
        let timeout = session_timeout_sql(flavor, DEFAULT_STATEMENT_TIMEOUT);
        let setup = SESSION_SETUP.map(|line| (line.sql, line.required));
        for (statement, required) in setup.into_iter().chain([(timeout.as_str(), false)]) {
            let result = conn.query_drop(format!("{statement} {TAG}")).await;
            if required {
                result.map_err(map_error)?;
            }
        }
        if let (Scope::Database, Some(db)) = (scope, &self.database)
            && let Ok(quoted) = self.owner.grammar().quote_strict(db)
        {
            conn.query_drop(format!("USE {quoted} {TAG}")).await.map_err(map_error)?;
        }
        Ok(conn)
    }

    /// A session for work that `_work` has to settle.
    pub(crate) async fn open_session(&self, session: Session, _work: &culprit_read::ReadWork) -> Result<Conn> {
        self.connect_as(session).await
    }

    async fn connect_as(&self, session: Session) -> Result<Conn> {
        let bootstrap = match session {
            Session::Read => Bootstrap::Owned,
            Session::Person => Bootstrap::PersonStarted,
            Session::Control => return self.open_connection(Bootstrap::Owned, None).await,
        };
        self.fence.ensure_available()?;
        self.open_connection(bootstrap, self.profile()).await
    }

    /// A test's own session, which this provider doesn't track.
    #[cfg(any(test, feature = "native-test-support"))]
    pub(crate) async fn connect_unconfigured(&self) -> Result<Conn> {
        self.connect_as(Session::Read).await
    }

    #[cfg(any(test, feature = "native-test-support"))]
    pub(crate) async fn connect_for_cancellation(&self) -> Result<Conn> {
        self.connect_as(Session::Control).await
    }

    pub(crate) fn record_version(&self, version: String) -> Flavor {
        let flavor = *self.flavor.get_or_init(|| Flavor::of_version(&version));
        let _ = self.version.set(version);
        flavor
    }

    /// The driver answers only when the login is done, so nobody knows how far a connection got before that. In any case
    /// no statement was sent on it: [`Bootstrap`] keeps the driver from sending any, and the settings come later.
    pub(crate) fn connecting(&self) -> Connecting {
        Connecting::to(format!("{}:{}", self.host, self.port))
    }

    async fn open_connection(&self, bootstrap: Bootstrap, profile: Option<&NativeProfile>) -> Result<Conn> {
        let connecting = self.connecting();
        if self.tls == Tls::Preferred && self.without_tls.holds(Instant::now()) {
            let (attempt, endpoint) = self.attempt(Tls::Disabled, bootstrap, profile).await?;
            match attempt {
                Ok(connection) if self.without_tls.is_from_the_same_run(connection.id()) => {
                    return admitted(connection, profile).await;
                }
                Ok(connection) => {
                    let _ = connection.disconnect().await;
                }
                Err(error) => {
                    self.without_tls.forget();
                    // A server that refuses this login can be one that has TLS by now and insists on it.
                    if !matches!(error, mysql_async::Error::Server(_)) {
                        return Err(self.connect_error(endpoint.as_ref(), &connecting, error));
                    }
                }
            }
        }
        let (attempt, endpoint) = self.attempt(self.tls, bootstrap, profile).await?;
        let connection = match attempt {
            // PREFERRED: the server doesn't do TLS at all, or no encrypted session can be agreed (MySQL 5.7 builds on
            // OpenSSL 1.0 only negotiate DHE suites, which rustls doesn't offer). Continue in plaintext like the mysql
            // client does; PREFERRED never verified the certificate, so nothing that was protected is given up.
            Err(e) if self.tls == Tls::Preferred && (no_server_tls(&e) || is_tls_handshake_error(&e)) => {
                let (attempt, endpoint) = self.attempt(Tls::Disabled, bootstrap, profile).await?;
                let connection = attempt.map_err(|e| self.connect_error(endpoint.as_ref(), &connecting, e))?;
                if no_server_tls(&e) {
                    self.without_tls.remember(Instant::now(), connection.id());
                }
                connection
            }
            other => other.map_err(|e| self.connect_error(endpoint.as_ref(), &connecting, e))?,
        };
        admitted(connection, profile).await
    }

    /// One connection, on a route of its own.
    async fn attempt(
        &self,
        tls: Tls,
        bootstrap: Bootstrap,
        profile: Option<&NativeProfile>,
    ) -> Result<(std::result::Result<Conn, mysql_async::Error>, Option<ConnectionEndpoint>)> {
        let (base, endpoint) = self.dial_options(profile).await?;
        check_admission(profile)?;
        Ok((self.open(tls, &bootstrap.options(base)).await, endpoint))
    }

    pub(crate) fn source_shutdown(&self) -> SourceShutdown {
        self.fence.shutdown()
    }

    /// Which server this is, once a session has been opened (MySQL until then).
    pub fn flavor(&self) -> Flavor {
        self.flavor.get().copied().unwrap_or(Flavor::Mysql)
    }

    /// The server's `VERSION()`, once a session has been opened.
    pub fn version(&self) -> Option<&str> {
        self.version.get().map(String::as_str)
    }

    /// Whether the server can measure a run. MySQL added EXPLAIN ANALYZE in 8.0.18; MariaDB has had ANALYZE since 10.1.
    pub fn measures_runs(&self) -> bool {
        self.flavor() == Flavor::Mariadb
            || self.version().is_none_or(|v| culprit_model::version_at_least(v, [8, 0, 18]))
    }

    async fn dial_options(&self, profile: Option<&NativeProfile>) -> Result<(OptsBuilder, Option<ConnectionEndpoint>)> {
        check_admission(profile)?;
        let mut base = self.base.clone();
        let endpoint = if let Some(transport) = &self.transport {
            let address = transport.endpoint(&self.host, self.port).await?;
            check_admission(profile)?;
            // Retain ip_or_hostname for TLS SNI and certificate verification; resolved_ips changes TCP dialing only.
            base = base.resolved_ips(Some(vec![address.address.ip()])).tcp_port(address.address.port());
            Some(address)
        } else {
            None
        };
        Ok((base, endpoint))
    }

    async fn open(&self, tls: Tls, base: &OptsBuilder) -> std::result::Result<Conn, mysql_async::Error> {
        // Sessions always open without a database; `connect` enters it once the session is set up.
        let opts = base.clone().db_name(None::<String>).ssl_opts(self.ssl_opts(tls));
        match tokio::time::timeout(CONNECT_TIMEOUT, Conn::new(opts)).await {
            Ok(result) => result,
            Err(_) => Err(mysql_async::Error::Io(IoError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "connection timed out",
            )))),
        }
    }

    fn connect_error(
        &self,
        endpoint: Option<&ConnectionEndpoint>,
        connecting: &Connecting,
        error: mysql_async::Error,
    ) -> Error {
        let error = match error {
            mysql_async::Error::Io(IoError::Io(io)) if io.kind() == std::io::ErrorKind::TimedOut => {
                connecting.given_up(CollectionStop::TimedOut)
            }
            error => self.database_connect_error(error),
        };
        transport_error(endpoint, error)
    }

    fn database_connect_error(&self, error: mysql_async::Error) -> Error {
        let (host, port) = (&self.host, self.port.to_string());
        let said = match &error {
            mysql_async::Error::Io(io) => Some(io.to_string().to_ascii_lowercase()),
            _ => None,
        };
        let mapped = map_error_with_certificate_hint(error, self.certificate_hint.as_ref());
        if mapped.code != ErrorCode::ConnectionFailed && mapped.code != ErrorCode::Timeout {
            return mapped;
        }
        let Some(lower) = said else { return mapped };
        if lower.contains("refused") {
            return mapped
                .with_message(culprit_model::message!(
                    "provider.mysql.connect.nothing_listening",
                    host = host,
                    port = &port
                ))
                .with_hint(t!("provider.mysql.connect.nothing_listening_hint"));
        }
        if lower.contains("failed to lookup") || lower.contains("nodename nor servname") || lower.contains("not known")
        {
            return mapped
                .with_message(culprit_model::message!("provider.mysql.connect.unresolved_host", host = host))
                .with_hint(t!("provider.mysql.connect.unresolved_host_hint"));
        }
        // A specific TLS diagnosis (certificate, cipher suites) already carries its own advice.
        if mapped.hint.is_none() && (lower.contains("certificate") || lower.contains("tls") || lower.contains("ssl")) {
            return mapped
                .with_hint(t!("provider.mysql.connect.tls_failed_hint"))
                .with_detail(culprit_model::ErrorDetail::ConnectionSecurity);
        }
        mapped
    }
}

fn check_admission(profile: Option<&NativeProfile>) -> Result<()> {
    profile.map_or(Ok(()), |profile| profile.guard.ensure_active())
}

async fn admitted(connection: Conn, profile: Option<&NativeProfile>) -> Result<Conn> {
    match check_admission(profile) {
        Ok(()) => Ok(connection),
        Err(error) => {
            let _ = connection.disconnect().await;
            Err(error)
        }
    }
}

fn no_server_tls(error: &mysql_async::Error) -> bool {
    matches!(error, mysql_async::Error::Driver(DriverError::NoClientSslFlagFromServer))
}

/// The TLS layer failed (no shared cipher suite, protocol version, a bad record), as opposed to the network or the
/// server refusing the login.
fn is_tls_handshake_error(error: &mysql_async::Error) -> bool {
    match error {
        mysql_async::Error::Io(IoError::Tls(_)) => true,
        mysql_async::Error::Io(IoError::Io(io)) => {
            io.get_ref().is_some_and(|inner| inner.downcast_ref::<rustls::Error>().is_some())
                || io.to_string().contains("received fatal alert")
        }
        _ => false,
    }
}

fn install_crypto_provider() {
    static ONCE: Once = Once::new();
    // mysql_async builds its TLS config from the process-wide provider; pin it to aws-lc-rs, the one Culprit uses everywhere.
    ONCE.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

pub fn map_error(error: mysql_async::Error) -> Error {
    map_error_with_certificate_hint(error, None)
}

fn unknown_tls_issuer(io: &IoError) -> bool {
    let tls = match io {
        IoError::Io(error) => error.get_ref().and_then(|source| source.downcast_ref::<rustls::Error>()),
        IoError::Tls(mysql_async::TlsError::Tls(error)) => Some(error),
        IoError::Tls(_) => None,
    };
    matches!(tls, Some(rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)))
}

/// `KILL QUERY` ended it (1317), or its time limit, on MySQL (3024) or on MariaDB (1969).
pub(crate) fn is_ended_there(error: &Error) -> bool {
    use culprit_model::error::DatabaseCode::Number;
    let code = error.diagnostic().and_then(|diagnostic| diagnostic.native_code());
    matches!(code, Some(Number(1317 | 1969 | 3024)))
}

fn map_error_with_certificate_hint(error: mysql_async::Error, certificate_hint: Option<&Message>) -> Error {
    use culprit_model::error::DatabaseFailure as Class;
    match error {
        mysql_async::Error::Server(mut server) => {
            // `ER_FILSORT_ABORT`. While MySQL 5.7 sorts, only the text says that it was the time limit.
            if server.code == 1028 && server.message.contains("maximum statement execution time exceeded") {
                server.code = 3024;
            }
            let (business_code, class, hint) = match server.code {
                1045 => (ErrorCode::AuthFailed, Class::Permission, Some(t!("provider.mysql.error.auth_hint"))),
                1044 | 1142 | 1143 | 1227 | 1370 => (
                    ErrorCode::PermissionDenied,
                    Class::Permission,
                    Some(t!(
                        "provider.mysql.error.grant_hint",
                        sql = culprit_mysql_knowledge::scan::signals::PERMISSION_GRANT_HINT
                    )),
                ),
                1049 => (ErrorCode::NotFound, Class::MissingObject, Some(t!("provider.mysql.error.database_hint"))),
                // The session forbids it, whatever rights the login has.
                1792 => (ErrorCode::PermissionDenied, Class::Other, Some(t!("provider.mysql.error.read_only_hint"))),
                1205 => (ErrorCode::Timeout, Class::Timeout, Some(t!("provider.mysql.error.lock_wait_hint"))),
                3024 | 1969 => (ErrorCode::Timeout, Class::Timeout, Some(t!("provider.mysql.error.time_limit_hint"))),
                1064 => (ErrorCode::QueryFailed, Class::Syntax, Some(t!("provider.mysql.error.syntax_hint"))),
                1054 | 1146 | 1305 => (ErrorCode::QueryFailed, Class::MissingObject, None),
                1317 => (ErrorCode::QueryFailed, Class::Cancelled, Some(t!("provider.mysql.error.cancelled_hint"))),
                1040 | 1053 => (ErrorCode::QueryFailed, Class::Unavailable, None),
                _ => (ErrorCode::QueryFailed, Class::Other, None),
            };
            let error = Error::database(
                business_code,
                class,
                Some(culprit_model::error::DatabaseCode::Number(server.code.into())),
            )
            .attach_native_detail(server.message);
            // The login may have every right that a read declares, and still not be let into this database.
            let error = if server.code == 1044 {
                error.with_refusal(SourceRefusal::missing_right(rights::DATABASE_ACCESS))
            } else {
                error
            };
            match hint {
                Some(hint) => error.with_hint(hint),
                None => error,
            }
        }
        mysql_async::Error::Io(io) => {
            let text = io.to_string();
            let lower = text.to_ascii_lowercase();
            let timed_out = matches!(&io, IoError::Io(error) if error.kind() == std::io::ErrorKind::TimedOut);
            let error = if timed_out {
                Error::database(ErrorCode::Timeout, Class::Timeout, None)
            } else {
                Error::database(ErrorCode::ConnectionFailed, Class::Unavailable, None)
            };
            let error = error.attach_native_detail(text);
            let exclusive_hint = certificate_hint.filter(|_| unknown_tls_issuer(&io));
            if exclusive_hint.is_some() || lower.contains("certificate") {
                return error
                    .with_message(culprit_model::message!("provider.mysql.error.certificate"))
                    .with_hint(
                        exclusive_hint.cloned().unwrap_or_else(|| t!("provider.mysql.error.certificate_hint").into()),
                    )
                    .with_detail(culprit_model::ErrorDetail::ConnectionSecurity);
            }
            if lower.contains("handshakefailure") || lower.contains("handshake_failure") {
                return error
                    .with_message(culprit_model::message!("provider.mysql.error.no_shared_cipher"))
                    .with_hint(t!("provider.mysql.error.no_shared_cipher_hint"))
                    .with_detail(culprit_model::ErrorDetail::ConnectionSecurity);
            }
            error
        }
        mysql_async::Error::Driver(DriverError::ConnectionClosed) => {
            Error::database(ErrorCode::ConnectionFailed, Class::Unavailable, None)
                .with_message(culprit_model::message!("provider.mysql.error.connection_closed"))
        }
        mysql_async::Error::Driver(DriverError::NoClientSslFlagFromServer) => {
            Error::database(ErrorCode::ConnectionFailed, Class::Unavailable, None)
                .with_message(culprit_model::message!("provider.mysql.error.no_server_tls"))
                .with_hint(t!("provider.mysql.error.no_server_tls_hint"))
                .with_detail(culprit_model::ErrorDetail::ConnectionSecurity)
        }
        other => Error::database(ErrorCode::QueryFailed, Class::Other, None).attach_native_detail(other.to_string()),
    }
}

/// The answer to a statement on a session that the server has let in. "Access denied" isn't about the password there: MySQL
/// says it if somebody asks for the plan of another login's statement.
pub fn map_statement_error(error: mysql_async::Error) -> Error {
    let refused = matches!(&error, mysql_async::Error::Server(server) if u32::from(server.code) == ACCESS_DENIED);
    let mut error = map_error(error);
    if refused {
        error.code = ErrorCode::PermissionDenied;
        error.hint = None;
    }
    error
}

/// A prepared explain can ask for parameters before the driver dispatches it.
pub(crate) fn map_explain_error(error: mysql_async::Error) -> Error {
    if matches!(error, mysql_async::Error::Driver(DriverError::StmtParamsMismatch { .. })) {
        return Error::database(ErrorCode::InvalidInput, culprit_model::error::DatabaseFailure::Other, None)
            .with_message(culprit_model::message!("provider.mysql.explain.parameters"))
            .with_hint(culprit_model::message!("provider.mysql.explain.parameters_hint"))
            .attach_native_detail(error.to_string());
    }
    map_statement_error(error)
}

pub(crate) const READ_ONLY_TRANSACTION: u16 = 1792;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{interruptions::Behavior, scripted_server::Server};
    use culprit_mysql_knowledge::ID;

    #[test]
    fn certificate_failure_says_which_mysql_trust_anchors_were_used() {
        use rustls::CertificateError::{Expired, NotValidForName, NotValidYet, UnknownIssuer};
        const DEFAULT: &str = "Point ssl-ca at the server's CA bundle (ssl-ca=rds for Amazon RDS), or add ssl-mode=REQUIRED to encrypt without verifying the certificate.";
        const FILE: &str = "This connection trusts only certificates that chain to the configured CA file. Check that the file contains a trusted root for the server's certificate chain and that the server sends any required intermediate certificates.";
        const RDS: &str = "This connection trusts only the bundled Amazon RDS certificate authorities. Check that the server presents a chain to one of them. If it uses a different trusted authority, configure a CA file for that chain.";
        const PATH: &str = "/test/rds-global-bundle.pem";

        culprit_model::i18n::scope("en", || {
            for (file, bundled_key, failure, expected) in [
                (None, None, UnknownIssuer, DEFAULT),
                (Some(PATH), None, UnknownIssuer, FILE),
                (Some(PATH), Some("SSL_CA"), UnknownIssuer, RDS),
                (Some(PATH), Some("ssl-ca"), UnknownIssuer, RDS),
                (Some(PATH), None, Expired, DEFAULT),
                (Some(PATH), None, NotValidForName, DEFAULT),
                (Some(PATH), None, NotValidYet, DEFAULT),
            ] {
                let mut input = spec();
                input.options.insert("ssl-mode".into(), "VERIFY_IDENTITY".into());
                if let Some(path) = file {
                    let key = bundled_key.unwrap_or("ssl-ca");
                    input.options.insert(key.into(), path.into());
                }
                if let Some(key) = bundled_key {
                    input.bundled_rds_ca_options.insert(key.into());
                }
                let connector = Connector::new(&input).unwrap();
                let tls = rustls::Error::InvalidCertificate(failure.clone());
                let io = std::io::Error::new(std::io::ErrorKind::InvalidData, tls.clone());
                for native in [mysql_async::Error::from(io), mysql_async::Error::from(tls)] {
                    let error = connector.database_connect_error(native);
                    assert_eq!(error.message, "The server's TLS certificate didn't verify");
                    assert_eq!(error.hint.as_deref(), Some(expected), "{bundled_key:?}, {failure:?}");
                }
            }

            // The higher-priority explicit file wins even when both aliases resolve to the same path.
            let mut input = spec();
            input.options.extend([
                ("ssl-mode".into(), "VERIFY_IDENTITY".into()),
                ("sslrootcert".into(), PATH.into()),
                ("SSL_CA".into(), PATH.into()),
            ]);
            input.bundled_rds_ca_options.insert("SSL_CA".into());
            let connector = Connector::new(&input).unwrap();
            let tls = rustls::Error::InvalidCertificate(UnknownIssuer);
            let error = connector.database_connect_error(mysql_async::Error::from(tls));
            assert_eq!(error.hint.as_deref(), Some(FILE));
        });
    }

    #[test]
    fn configured_ca_excludes_bundled_roots_in_mysql_tls_options() {
        let mut input = spec();
        let normal = Connector::new(&input).unwrap();
        let defaults = normal.ssl_opts(Tls::VerifyIdentity).unwrap();
        assert!(!defaults.disable_built_in_roots());
        assert!(defaults.root_certs().is_empty());

        input.options.insert("ssl-ca".into(), "fixture-ca.pem".into());
        let configured = Connector::new(&input).unwrap();
        for mode in [Tls::VerifyCa, Tls::VerifyIdentity] {
            let options = configured.ssl_opts(mode).unwrap();
            assert!(options.disable_built_in_roots(), "{mode:?}");
            assert_eq!(options.root_certs(), &[PathBuf::from("fixture-ca.pem").into()]);
        }
        for mode in [Tls::Preferred, Tls::Required] {
            let options = configured.ssl_opts(mode).unwrap();
            assert!(!options.disable_built_in_roots(), "{mode:?}");
            assert!(options.root_certs().is_empty());
        }
    }

    #[test]
    fn server_error_fields_cannot_copy_a_statement_value_into_public_diagnostics() {
        const MARKER: &str = "private-mysql-value";
        let error = map_error(mysql_async::Error::Server(mysql_async::ServerError {
            code: 1064,
            message: format!("Syntax error near '{MARKER}'"),
            state: MARKER.into(),
        }));
        assert!(error.message.contains("1064"));
        assert_eq!(error.code, ErrorCode::QueryFailed);
        assert_eq!(
            error.diagnostic().and_then(|diagnostic| diagnostic.class),
            Some(culprit_model::error::FailureClass::Database {
                kind: culprit_model::error::DatabaseFailure::Syntax,
                code: Some(culprit_model::error::DatabaseCode::Number(1064)),
            })
        );
        assert!(!format!("{error:?}").contains(MARKER));
        assert!(!serde_json::to_string(&error).unwrap().contains(MARKER));
        assert!(culprit_model::error::local_operation_error_detail(&error).unwrap().contains(MARKER));
    }

    struct Route;
    #[async_trait::async_trait]
    impl ConnectionTransport for Route {
        async fn endpoint(&self, host: &str, port: u16) -> Result<ConnectionEndpoint> {
            assert_eq!((host, port), ("shop.abc.us-east-1.rds.amazonaws.com", 3306));
            Ok(ConnectionEndpoint::new("127.0.0.1:13306".parse().unwrap()))
        }
    }

    #[tokio::test]
    async fn routed_tcp_keeps_the_remote_tls_and_iam_identity() {
        let spec = ConnectionSpec {
            host: "shop.abc.us-east-1.rds.amazonaws.com".into(),
            auth: AuthKind::AWS_IAM,
            token: Some("short-lived-token".into()),
            transport: Some(Arc::new(Route)),
            ..spec()
        };
        let connector = Connector::new(&spec).unwrap();
        let opts: mysql_async::Opts = connector.dial_options(None).await.unwrap().0.into();
        assert_eq!(opts.ip_or_hostname(), spec.host);
        assert_eq!(opts.resolved_ips().as_deref(), Some(&["127.0.0.1".parse::<std::net::IpAddr>().unwrap()][..]));
        assert_eq!(opts.tcp_port(), 13306);
        assert_eq!(connector.tls, Tls::VerifyIdentity);
        assert_eq!(connector.port, 3306);
    }

    struct RetiringRoute {
        active: Arc<std::sync::atomic::AtomicBool>,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl ConnectionTransport for RetiringRoute {
        async fn endpoint(&self, _: &str, _: u16) -> Result<ConnectionEndpoint> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.active.store(false, std::sync::atomic::Ordering::SeqCst);
            Ok(ConnectionEndpoint::new("127.0.0.1:13306".parse().unwrap()))
        }
    }
    #[tokio::test]
    async fn source_profile_retirement_before_route_or_during_route_never_admits_login_or_fallback() {
        use crate::read::test_support::Approval;
        use culprit_protocol::CollectionStop;
        use culprit_read::NativeProfileGuard;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        for retired_before_route in [true, false] {
            let active = Arc::new(AtomicBool::new(true));
            let calls = Arc::new(AtomicUsize::new(0));
            let connector = Connector::new(&ConnectionSpec {
                database: Some("shop".into()),
                transport: Some(Arc::new(RetiringRoute { active: active.clone(), calls: calls.clone() })),
                ..spec()
            })
            .unwrap();
            let guard = NativeProfileGuard::new(Arc::new(Approval {
                active: active.clone(),
                allows_context: |_: &culprit_protocol::NativeReadContext| {
                    panic!("retired authority must not reach native verification")
                },
            }));
            let connector = connector.with_profile(crate::native_profile::NativeProfile::builtin(guard, || Ok(true)));
            if retired_before_route {
                active.store(false, Ordering::SeqCst);
            }
            // Endpoint would return loopback, but retirement refuses before Conn::new can make any native attempt.
            let Err(error) = connector.connect_unconfigured().await else {
                panic!("retired source policy must refuse");
            };
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
            assert_eq!(calls.load(Ordering::SeqCst), usize::from(!retired_before_route));
            assert!(connector.connect_unconfigured().await.is_err());
            assert_eq!(
                calls.load(Ordering::SeqCst),
                usize::from(!retired_before_route),
                "retirement is sticky across retries"
            );
        }
    }

    fn spec() -> ConnectionSpec {
        ConnectionSpec {
            engine: Some(ID),
            host: "db.example.com".into(),
            user: Some("reader".into()),
            password: Some("secret".into()),
            ..Default::default()
        }
    }

    fn local(server: &Server, mode: &str) -> Connector {
        let options = [("ssl-mode".to_owned(), mode.to_owned())].into();
        Connector::new(&ConnectionSpec { host: "127.0.0.1".into(), port: Some(server.port), options, ..spec() })
            .unwrap()
    }

    /// How many clients the server saw while this one opened a connection, and whether it got one.
    async fn dials(server: &Server, connector: &Connector) -> (u32, bool) {
        let before = server.connections();
        let opened = connector.connect_unconfigured().await;
        let opened = match opened {
            Ok(connection) => connection.disconnect().await.is_ok(),
            Err(_) => false,
        };
        (server.connections() - before, opened)
    }

    /// The server counts each attempt that ends before the login as a failed connection.
    #[tokio::test]
    async fn a_server_without_tls_is_asked_for_it_once_where_plain_text_is_allowed_and_never_gets_it_elsewhere() {
        let server = Server::start(Behavior::Answer).await;
        let preferred = local(&server, "PREFERRED");
        assert_eq!(dials(&server, &preferred).await, (2, true), "one that asks for TLS, and one without it");
        assert_eq!(dials(&server, &preferred.with_sessions(preferred.sessions.clone())).await, (1, true));

        let disabled = local(&server, "DISABLED");
        assert_eq!(dials(&server, &disabled).await, (1, true));
        assert!(!disabled.without_tls.holds(Instant::now()));
        for mode in ["REQUIRED", "VERIFY_CA", "VERIFY_IDENTITY"] {
            let encrypted = local(&server, mode);
            for _ in 0..2 {
                assert_eq!(dials(&server, &encrypted).await, (1, false), "{mode} never opens a plain connection");
                assert!(!encrypted.without_tls.holds(Instant::now()), "{mode} remembers nothing");
            }
            // Not even when somebody else had written it down.
            encrypted.without_tls.remember(Instant::now(), 0);
            assert_eq!(dials(&server, &encrypted).await, (1, false), "{mode} doesn't read it either");
        }
    }

    #[tokio::test]
    async fn a_server_that_restarted_and_a_new_connector_are_asked_for_tls_at_once() {
        let server = Server::start(Behavior::Answer).await;
        let connector = local(&server, "PREFERRED");
        for expected in [2, 1, 1] {
            assert_eq!(dials(&server, &connector).await, (expected, true));
        }
        server.count_sessions_from_the_start();
        assert_eq!(dials(&server, &connector).await, (3, true), "a plain one shows it, then as the first time");
        assert_eq!(dials(&server, &connector).await, (1, true));
        assert_eq!(dials(&server, &local(&server, "PREFERRED")).await, (2, true));
    }

    #[test]
    fn a_server_that_had_no_tls_is_asked_again_after_an_hour_or_a_restart() {
        let (without_tls, at) = (WithoutTls::default(), Instant::now());
        assert!(!without_tls.holds(at) && !without_tls.is_from_the_same_run(1));
        without_tls.clone().remember(at, 7);
        assert!(without_tls.holds(at + TRY_TLS_AGAIN_AFTER - Duration::from_secs(1)));
        assert!(!without_tls.holds(at + TRY_TLS_AGAIN_AFTER));
        assert!(without_tls.is_from_the_same_run(8) && without_tls.is_from_the_same_run(9));
        assert!(!without_tls.is_from_the_same_run(8), "each session has a higher number than the one before");
        assert!(!without_tls.holds(at));
        without_tls.remember(at, 7);
        without_tls.forget();
        assert!(!without_tls.holds(at));
    }

    #[test]
    fn ssl_modes_follow_mysql_names() {
        let roster = crate::DRIVER.roster();
        let security = roster.require(&ID).unwrap().spec().connection_security().unwrap();
        for (name, mode) in [
            ("DISABLED", Tls::Disabled),
            ("verify-identity", Tls::VerifyIdentity),
            ("verify_ca", Tls::VerifyCa),
            ("require", Tls::Required),
        ] {
            let mut input = spec();
            input.options.insert("ssl-mode".into(), name.into());
            assert_eq!(configured_tls(&input, &security).unwrap(), mode);
        }
        // Remote hosts verify the certificate unless the connection string asks for less; local ones stay opportunistic.
        assert_eq!(Connector::new(&spec()).unwrap().tls, Tls::VerifyIdentity);
        let local = ConnectionSpec { host: "127.0.0.1".into(), ..spec() };
        assert_eq!(Connector::new(&local).unwrap().tls, Tls::Preferred);
        let mut relaxed = spec();
        relaxed.options.insert("ssl-mode".into(), "REQUIRED".into());
        assert_eq!(Connector::new(&relaxed).unwrap().tls, Tls::Required);
    }

    #[test]
    fn entra_stays_on_verified_azure_hosts() {
        let mut s = spec();
        s.auth = AuthKind::ENTRA;
        s.token = Some("t".into());
        assert_eq!(Connector::new(&s).err().unwrap().code, ErrorCode::PermissionDenied);
        s.host = "shop.mysql.database.azure.com".into();
        assert_eq!(Connector::new(&s).unwrap().tls, Tls::VerifyIdentity);
        s.options.insert("sslmode".into(), "disabled".into());
        assert_eq!(Connector::new(&s).err().unwrap().code, ErrorCode::InvalidInput);
        s.options.clear();
        s.token = None;
        assert_eq!(Connector::new(&s).err().unwrap().code, ErrorCode::AuthFailed);
    }

    #[test]
    fn aws_iam_tokens_stay_on_verified_rds_hosts() {
        let mut s = spec();
        s.auth = AuthKind::AWS_IAM;
        s.token = Some("t".into());
        assert_eq!(Connector::new(&s).err().unwrap().code, ErrorCode::PermissionDenied);
        s.host = "shop.abc123.eu-central-1.rds.amazonaws.com".into();
        s.options.insert("ssl-ca".into(), "/tmp/rds-bundle.pem".into());
        let connector = Connector::new(&s).unwrap();
        assert_eq!(connector.tls, Tls::VerifyIdentity);
        assert_eq!(connector.root_cert.as_deref(), Some(std::path::Path::new("/tmp/rds-bundle.pem")));
        s.options.insert("ssl-mode".into(), "PREFERRED".into());
        assert_eq!(Connector::new(&s).err().unwrap().code, ErrorCode::InvalidInput);
        s.options.remove("ssl-mode");
        s.token = None;
        assert_eq!(Connector::new(&s).err().unwrap().code, ErrorCode::AuthFailed);
    }

    #[test]
    fn flavor_comes_from_the_version() {
        assert_eq!(Flavor::of_version("11.8.9-MariaDB-ubu2404"), Flavor::Mariadb);
        assert_eq!(Flavor::of_version("5.5.5-10.11.6-MariaDB-log"), Flavor::Mariadb);
        assert_eq!(Flavor::of_version("8.4.3"), Flavor::Mysql);
        assert_eq!(lift_session_timeout_sql(Flavor::Mariadb), Some("SET SESSION max_statement_time = 0"));
        assert_eq!(lift_session_timeout_sql(Flavor::Mysql), None);
    }

    #[test]
    fn a_user_is_required() {
        let mut s = spec();
        s.user = None;
        assert_eq!(Connector::new(&s).err().unwrap().code, ErrorCode::InvalidInput);
    }

    #[test]
    fn server_errors_map_to_codes() {
        let server = |code| {
            mysql_async::Error::Server(mysql_async::ServerError { code, message: "m".into(), state: "HY000".into() })
        };
        assert_eq!(map_error(server(1045)).code, ErrorCode::AuthFailed);
        let refused = map_statement_error(server(1045));
        assert_eq!((refused.code, refused.hint), (ErrorCode::PermissionDenied, None), "the login itself is fine");
        assert_eq!(map_error(server(1142)).code, ErrorCode::PermissionDenied);
        assert_eq!(map_error(server(3024)).code, ErrorCode::Timeout);
        // MySQL 5.7 while it sorts. Others stop a sort, too, for example if there's no room for it.
        let while_sorting = |message: &str| {
            let error = mysql_async::ServerError { code: 1028, message: message.into(), state: "HY000".into() };
            map_error(mysql_async::Error::Server(error))
        };
        let limit = "Sort aborted: Query execution was interrupted, maximum statement execution time exceeded";
        assert_eq!(while_sorting(limit).diagnostic(), map_error(server(3024)).diagnostic());
        assert_eq!(while_sorting("Sort aborted: Out of memory").code, ErrorCode::QueryFailed);
        assert_eq!(map_error(server(1049)).code, ErrorCode::NotFound);
    }

    /// An error's code, message and hint, as a person reads them.
    fn said(e: Error) -> (ErrorCode, String, Option<String>) {
        (e.code, e.message, e.hint)
    }

    fn io(kind: std::io::ErrorKind, text: &str) -> mysql_async::Error {
        mysql_async::Error::Io(IoError::Io(std::io::Error::new(kind, text.to_string())))
    }

    // What connecting says when it can't, word for word: its messages come from locales/en.json.
    #[test]
    fn connection_errors_say_why_in_english() {
        let roster = crate::DRIVER.roster();
        let security = roster.require(&ID).unwrap().spec().connection_security().unwrap();
        let mut unknown = spec();
        unknown.options.insert("ssl-mode".into(), "bogus".into());
        assert_eq!(
            said(configured_tls(&unknown, &security).unwrap_err()),
            (
                ErrorCode::InvalidInput,
                "The TLS mode in ssl-mode is not one this engine supports.".into(),
                Some("Use one of: DISABLED, PREFERRED, REQUIRED, VERIFY_CA, VERIFY_IDENTITY.".into())
            )
        );
        let mut s = spec();
        s.host = " ".into();
        assert_eq!(Connector::new(&s).err().unwrap().message, "A MySQL host is required");
        let mut s = spec();
        s.user = None;
        assert_eq!(
            said(Connector::new(&s).err().unwrap()),
            (
                ErrorCode::InvalidInput,
                "MySQL needs a user name".into(),
                Some("Add one to the connection string, e.g. mysql://app@host/db".into())
            )
        );
        let mut s = spec();
        s.auth = AuthKind::ENTRA;
        s.token = Some("t".into());
        assert_eq!(
            Connector::new(&s).err().unwrap().message,
            "Microsoft Entra ID tokens are only sent to Azure Database for MySQL hosts"
        );
        s.host = "shop.mysql.database.azure.com".into();
        s.token = None;
        assert_eq!(
            said(Connector::new(&s).err().unwrap()),
            (
                ErrorCode::AuthFailed,
                "No Microsoft Entra ID token is available".into(),
                Some("Sign in with `az login`, then try again.".into())
            )
        );
        let mut s = spec();
        s.auth = AuthKind::AWS_IAM;
        s.token = Some("t".into());
        assert_eq!(
            Connector::new(&s).err().unwrap().message,
            "AWS IAM authentication tokens are only sent to Amazon RDS hosts"
        );
        s.host = "shop.abc123.eu-central-1.rds.amazonaws.com".into();
        s.token = None;
        assert_eq!(
            said(Connector::new(&s).err().unwrap()),
            (
                ErrorCode::AuthFailed,
                "No AWS IAM authentication token is available".into(),
                Some("Sign in with the AWS CLI (aws sso login or aws configure), then try again.".into())
            )
        );

        let connector = Connector::new(&spec()).unwrap();
        let late = io(std::io::ErrorKind::TimedOut, "connection timed out");
        let late = connector.connect_error(None, &connector.connecting(), late);
        assert_eq!(CollectionStop::from_error(&late), CollectionStop::NoConnection);
        let (code, message, hint) = said(late);
        assert_eq!(code, ErrorCode::ConnectionFailed);
        assert!(message.starts_with("db.example.com:3306 didn't accept a connection within "), "{message}");
        assert!(hint.unwrap().contains("too busy or too full to answer"));
        assert_eq!(
            said(connector.database_connect_error(io(std::io::ErrorKind::ConnectionRefused, "Connection refused"))),
            (
                ErrorCode::ConnectionFailed,
                "Nothing is listening on db.example.com:3306".into(),
                Some("Check the host and port, and that the MySQL or MariaDB server is running.".into())
            )
        );
        assert_eq!(
            said(connector.database_connect_error(io(
                std::io::ErrorKind::Other,
                "failed to lookup address information: nodename nor servname provided, or not known"
            ))),
            (
                ErrorCode::ConnectionFailed,
                "Cannot resolve host `db.example.com`".into(),
                Some("Check the host name.".into())
            )
        );
        assert_eq!(
            said(connector.database_connect_error(io(std::io::ErrorKind::Other, "tls: unexpected message"))),
            (
                ErrorCode::ConnectionFailed,
                "Database operation failed: Unavailable".into(),
                Some(
                    "TLS failed. Check `ssl-mode` (DISABLED, PREFERRED, REQUIRED, VERIFY_CA, VERIFY_IDENTITY) and \
                     `ssl-ca`."
                        .into()
                )
            )
        );
        // Server text is reserved for immediate authorized presentation.
        let denied = mysql_async::Error::Server(mysql_async::ServerError {
            code: 1045,
            message: "Access denied for user 'reader'".into(),
            state: "28000".into(),
        });
        assert_eq!(
            connector.database_connect_error(denied).message,
            "Database operation failed: Permission denied (code 1045)"
        );
    }

    #[test]
    fn server_and_driver_errors_say_what_to_do_in_english() {
        let server = |code| {
            map_error(mysql_async::Error::Server(mysql_async::ServerError {
                code,
                message: "m".into(),
                state: "HY000".into(),
            }))
        };
        let hint = |code| server(code).hint;
        assert_eq!(hint(1045).as_deref(), Some("Check the user name and password (or token) for this connection."));
        for code in [1044, 1142, 1143, 1227, 1370] {
            assert_eq!(
                hint(code).as_deref(),
                Some(
                    "Grant the monitoring privileges: GRANT PROCESS ON *.* TO <user>; GRANT SELECT ON \
                     performance_schema.* TO <user>;"
                )
            );
        }
        let named = |code| {
            let error = culprit_read::name_missing_right(server(code), rights::EVERY_SESSION);
            error.diagnostic().unwrap().refusal.clone()
        };
        assert_eq!(named(1142), Some(SourceRefusal::missing_right(rights::EVERY_SESSION)));
        let closed = SourceRefusal::missing_right(rights::DATABASE_ACCESS);
        assert_eq!(named(1044), Some(closed), "the login isn't let into the database");
        assert_eq!(named(1792), None, "no right of the login lets a read-only session write");
        assert_eq!(hint(1049).as_deref(), Some("Check the database name."));
        assert_eq!(hint(1792).as_deref(), Some("Culprit's sessions are read-only; this statement would write."));
        let locked = "The statement waited for a lock until the server's limit for that. Find the session that holds the \
                      lock, or try again when it has ended.";
        let out_of_time = "The statement reached its time limit, and the server stopped it.";
        let cancelled = "Somebody asked the server to stop the statement.";
        for (code, expected) in [(1205, locked), (3024, out_of_time), (1969, out_of_time), (1317, cancelled)] {
            assert_eq!(hint(code).as_deref(), Some(expected), "{code}");
        }
        assert_eq!(hint(1064).as_deref(), Some("Check the statement's syntax."));
        assert_eq!(server(1045).message, "Database operation failed: Permission denied (code 1045)");
        assert_eq!(
            said(server(1146)),
            (ErrorCode::QueryFailed, "Database operation failed: Object missing (code 1146)".into(), None)
        );

        assert_eq!(
            said(map_error(io(std::io::ErrorKind::InvalidData, "invalid peer certificate: UnknownIssuer"))),
            (
                ErrorCode::ConnectionFailed,
                "The server's TLS certificate didn't verify".into(),
                Some(
                    "Point ssl-ca at the server's CA bundle (ssl-ca=rds for Amazon RDS), or add ssl-mode=REQUIRED to \
                     encrypt without verifying the certificate."
                        .into()
                )
            )
        );
        assert_eq!(
            said(map_error(io(std::io::ErrorKind::InvalidData, "received fatal alert: HandshakeFailure"))),
            (
                ErrorCode::ConnectionFailed,
                "The server and Culprit share no TLS cipher suite, so no encrypted session could be set up".into(),
                Some(
                    "Culprit needs TLS 1.2+ with ECDHE and AES-GCM or ChaCha20. MySQL 5.7 built on OpenSSL 1.0 only \
                     negotiates DHE suites: enable ECDHE on the server (OpenSSL 1.1+, ssl_cipher), or use \
                     ssl-mode=PREFERRED or DISABLED on a trusted network."
                        .into()
                )
            )
        );
        assert_eq!(
            said(map_error(mysql_async::Error::Driver(DriverError::ConnectionClosed))),
            (ErrorCode::ConnectionFailed, "The server closed the connection".into(), None)
        );
        assert_eq!(
            said(map_error(mysql_async::Error::Driver(DriverError::NoClientSslFlagFromServer))),
            (
                ErrorCode::ConnectionFailed,
                "The server does not support TLS".into(),
                Some("Use ssl-mode=PREFERRED or DISABLED for this server, or enable TLS on it.".into())
            )
        );
        // A typed timeout remains visible even without a native server code.
        assert_eq!(
            said(map_error(io(std::io::ErrorKind::TimedOut, "connection timed out"))),
            (ErrorCode::Timeout, "Database operation failed: Timed out".into(), None)
        );
    }

    #[test]
    fn a_failed_tls_handshake_is_told_apart_from_the_network() {
        // MySQL 5.7 on OpenSSL 1.0 offers only DHE suites; rustls answers with a handshake_failure alert.
        let alert = rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure);
        let tls = mysql_async::Error::Io(IoError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, alert)));
        assert!(is_tls_handshake_error(&tls));
        let mapped = map_error(tls);
        assert!(mapped.message.contains("share no TLS cipher suite"), "{}", mapped.message);
        assert!(mapped.hint.as_deref().is_some_and(|h| h.contains("ECDHE")));

        let refused = mysql_async::Error::Io(IoError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "connection refused",
        )));
        assert!(!is_tls_handshake_error(&refused));
        assert!(!no_server_tls(&refused));
    }

    #[test]
    fn ca_option_is_rejected_for_non_verifying_tls_modes() {
        for key in ["ssl-ca", "sslrootcert"] {
            for mode in ["DISABLED", "PREFERRED", "REQUIRED"] {
                let mut input = spec();
                input.options.insert("ssl-mode".into(), mode.into());
                input.options.insert(key.into(), "/test/ca.pem".into());
                let error =
                    Connector::new(&input).err().unwrap_or_else(|| panic!("{key} with {mode} must be rejected"));
                assert_eq!(error.code, ErrorCode::InvalidInput, "{key} with {mode}");
                assert_eq!(
                    error.message,
                    t!("core.connection_security.unsupported_certificate_options"),
                    "{key} with {mode}"
                );
            }
        }
    }

    #[test]
    fn system_ca_uses_built_in_roots_under_verify_identity_and_refuses_weaker_modes() {
        for key in ["sslrootcert", "ssl-ca"] {
            let mut verified = spec();
            verified.options.insert("ssl-mode".into(), "VERIFY_IDENTITY".into());
            verified.options.insert(key.into(), "system".into());
            let connector = Connector::new(&verified).unwrap();
            assert_eq!(connector.root_cert, None, "{key}=system must not become a literal file path");
            assert!(connector.certificate_hint.is_none(), "{key}=system does not use an exclusive CA file");
            let ssl = connector.ssl_opts(connector.tls).unwrap();
            assert!(!ssl.disable_built_in_roots(), "{key}=system must keep built-in roots");
            assert!(ssl.root_certs().is_empty(), "{key}=system must not add literal `system` as a PEM path");

            for mode in ["DISABLED", "PREFERRED", "REQUIRED", "VERIFY_CA"] {
                let mut weaker = spec();
                weaker.options.insert("ssl-mode".into(), mode.into());
                weaker.options.insert(key.into(), "system".into());
                let error = Connector::new(&weaker)
                    .err()
                    .unwrap_or_else(|| panic!("{key}=system with {mode} must be rejected"));
                assert_eq!(error.code, ErrorCode::InvalidInput, "{key}=system with {mode}");
                assert_eq!(
                    error.message,
                    t!("core.connection_security.unsupported_certificate_options"),
                    "{key}=system with {mode}"
                );
            }
        }
    }

    #[test]
    fn system_ca_selector_is_case_insensitive_and_rejects_conflicting_ca_aliases() {
        for value in ["SYSTEM", "System"] {
            for key in ["sslrootcert", "ssl-ca", "ssl_ca"] {
                let mut verified = spec();
                verified.options.insert("ssl-mode".into(), "VERIFY_IDENTITY".into());
                verified.options.insert(key.into(), value.into());
                let connector = Connector::new(&verified).unwrap();
                assert_eq!(connector.root_cert, None, "{key}={value} must not become a literal file path");
                let ssl = connector.ssl_opts(connector.tls).unwrap();
                assert!(!ssl.disable_built_in_roots(), "{key}={value} must keep built-in roots");
                assert!(ssl.root_certs().is_empty(), "{key}={value} must not add a literal file path");

                for mode in ["DISABLED", "PREFERRED", "REQUIRED", "VERIFY_CA"] {
                    let mut weaker = spec();
                    weaker.options.insert("ssl-mode".into(), mode.into());
                    weaker.options.insert(key.into(), value.into());
                    let error = Connector::new(&weaker)
                        .err()
                        .unwrap_or_else(|| panic!("{key}={value} with {mode} must be rejected"));
                    assert_eq!(error.code, ErrorCode::InvalidInput, "{key}={value} with {mode}");
                    assert_eq!(
                        error.message,
                        t!("core.connection_security.unsupported_certificate_options"),
                        "{key}={value} with {mode}"
                    );
                }
            }
        }

        for (first, second) in [
            (("sslrootcert", "/test/a.pem"), ("ssl-ca", "/test/b.pem")),
            (("ssl-ca", "/test/a.pem"), ("ssl_ca", "/test/b.pem")),
            (("sslrootcert", "system"), ("ssl-ca", "/test/b.pem")),
        ] {
            let mut conflict = spec();
            conflict.options.insert("ssl-mode".into(), "VERIFY_IDENTITY".into());
            conflict.options.insert(first.0.into(), first.1.into());
            conflict.options.insert(second.0.into(), second.1.into());
            let error = Connector::new(&conflict)
                .err()
                .unwrap_or_else(|| panic!("conflicting CA aliases {first:?} and {second:?} must be rejected"));
            assert_eq!(error.code, ErrorCode::InvalidInput);
            assert_eq!(error.message, t!("core.connection_security.unsupported_certificate_options"));
        }

        let mut same_system = spec();
        same_system.options.insert("ssl-mode".into(), "VERIFY_IDENTITY".into());
        same_system.options.insert("sslrootcert".into(), "system".into());
        same_system.options.insert("ssl-ca".into(), "SYSTEM".into());
        let connector = Connector::new(&same_system).unwrap();
        assert_eq!(connector.root_cert, None);
    }

    #[test]
    fn session_setup_clears_no_backslash_escapes() {
        let clears = SESSION_SETUP.iter().find(|SetupLine { sql, required, .. }| {
            *required && sql.contains("sql_mode") && sql.contains("NO_BACKSLASH_ESCAPES") && !sql.contains('\\')
        });
        assert!(
            clears.is_some(),
            "SESSION_SETUP must require clearing NO_BACKSLASH_ESCAPES without using backslash escapes"
        );
    }

    #[test]
    fn token_authentication_refuses_non_verifying_tls_modes() {
        for (auth, host) in [
            (AuthKind::ENTRA, "shop.mysql.database.azure.com"),
            (AuthKind::AWS_IAM, "shop.abc123.eu-central-1.rds.amazonaws.com"),
        ] {
            let mut default_spec = spec();
            default_spec.auth = auth.clone();
            default_spec.host = host.into();
            default_spec.token = Some("t".into());
            assert_eq!(Connector::new(&default_spec).unwrap().tls, Tls::VerifyIdentity);

            let mut explicit_verified = default_spec.copy_with_credentials();
            explicit_verified.options.insert("ssl-mode".into(), "VERIFY_IDENTITY".into());
            assert_eq!(Connector::new(&explicit_verified).unwrap().tls, Tls::VerifyIdentity);

            for mode in ["DISABLED", "PREFERRED", "REQUIRED", "VERIFY_CA"] {
                let mut downgraded = default_spec.copy_with_credentials();
                downgraded.options.insert("ssl-mode".into(), mode.into());
                let error = Connector::new(&downgraded).err().unwrap_or_else(|| {
                    panic!("{auth:?} with {mode} must return an error rather than silently upgrading")
                });
                assert_eq!(error.code, ErrorCode::InvalidInput, "{auth:?} with {mode}");
                assert_eq!(error.message, t!("core.connection_security.verified_required"), "{auth:?} with {mode}");
            }
        }

        // Provider-declared token kinds refuse non-verifying TLS modes and fail closed when unsupported.
        let custom = AuthKind::parse("custom-idp").unwrap();
        let mut custom_spec = spec();
        custom_spec.auth = custom.clone();
        custom_spec.token = Some("t".into());
        assert_eq!(Connector::new(&custom_spec).err().unwrap().code, ErrorCode::Unsupported);
        for mode in ["DISABLED", "PREFERRED", "REQUIRED", "VERIFY_CA"] {
            let mut downgraded = custom_spec.copy_with_credentials();
            downgraded.options.insert("ssl-mode".into(), mode.into());
            let error = Connector::new(&downgraded).err().unwrap();
            assert_eq!(error.code, ErrorCode::InvalidInput, "{custom:?} with {mode}");
            assert_eq!(error.message, t!("core.connection_security.verified_required"), "{custom:?} with {mode}");
        }

        let mut undeclared = spec();
        undeclared.options.insert("useSSL".into(), "CANARY_MY_USESSL".into());
        let error = Connector::new(&undeclared).err().expect("MySQL connector must refuse undeclared option useSSL");
        assert_eq!(error.code, ErrorCode::InvalidInput);
        let serialized = serde_json::to_string(&error).unwrap();
        assert!(serialized.contains("useSSL"), "{serialized}");
        assert!(!serialized.contains("CANARY_MY_USESSL"), "{serialized}");
    }
}
