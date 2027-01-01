use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use crate::read::connection_work::{native_phase, route_phase};
use culprit_model::{
    AuthKind, Engine, Error, ErrorCode, Result, authentication_endpoint::entra_host_allowed_for_suffixes, t,
};
use culprit_mssql_knowledge::{
    activity::reads::visibility::is_missing_right, lost_read::SessionIdentity, rights, session::LOCK_WAIT_MS,
};
use culprit_protocol::connection::{
    ConnectionEndpoint, ConnectionSpec, ConnectionTransport, requires_verified_tls, resolve_ca_option,
    resolve_flag_option, resolve_raw_mode, resolve_single_option, transport_error, validate_certificate_options,
};
use culprit_protocol::recipes::WhenBusy;
use culprit_protocol::{
    CollectionStop, ReadConnectionStage, ReadConnectionUse,
    lost_read::{RecordedSession, SessionJournal},
};
use culprit_read::{Connecting, ConnectionStep, ReadConnectionAttemptRecorder};
use futures_util::future::BoxFuture;
use tiberius::{AuthMethod, Client, Config, EncryptionLevel};
use tokio::net::TcpStream;
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};

#[cfg(any(test, feature = "native-test-support"))]
use crate::value::Rec;

pub(crate) struct MsClient {
    inner: Client<Compat<TcpStream>>,
    monitor: Option<Arc<std::net::TcpStream>>,
    identity: Option<SessionIdentity>,
}
impl MsClient {
    fn new(inner: Client<Compat<TcpStream>>, monitor: Option<Arc<std::net::TcpStream>>) -> Self {
        Self { inner, monitor, identity: None }
    }
    /// Who this session is on the server. The driver never resets a session, so this holds until it ends.
    pub(crate) fn identity(&self) -> Option<&SessionIdentity> {
        self.identity.as_ref()
    }
    fn recorded(&self) -> Option<RecordedSession> {
        self.identity.as_ref().and_then(SessionIdentity::record)
    }
    #[cfg(any(test, feature = "native-test-support"))]
    pub(crate) async fn close(self) -> tiberius::Result<()> {
        drop(self.monitor);
        self.inner.close().await
    }
    fn is_healthy_idle(&self) -> bool {
        let Some(monitor) = &self.monitor else {
            return false;
        };
        let mut byte = [0u8; 1];
        matches!(monitor.peek(&mut byte), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    }
}
impl std::ops::Deref for MsClient {
    type Target = Client<Compat<TcpStream>>;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}
impl std::ops::DerefMut for MsClient {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}
#[cfg(test)]
mod native_tests;

const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
const IDLE_TTL: Duration = Duration::from_secs(180);
const MAX_IDLE: usize = 4;

/// Bound lock waits and prefer this session as a deadlock victim. Read-uncommitted avoids shared data locks;
/// schema and catalog locks are still possible, and these settings do not limit CPU or logical reads.
/// The session then tells who it is, so that its end can be proven if the connection is lost.
pub(crate) static STATS_SESSION_SETUP: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SET LOCK_TIMEOUT {LOCK_WAIT_MS}; SET DEADLOCK_PRIORITY LOW; \
         SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;\n{}",
        culprit_mssql_knowledge::lost_read::IDENTIFY.as_str()
    )
});
/// Applied to sessions that run user statements: same protections, default isolation.
const USER_SESSION_SETUP: &str = "SET LOCK_TIMEOUT 2000; SET DEADLOCK_PRIORITY LOW;";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionKind {
    Stats,
    User,
}

pub(crate) fn standalone_owner() -> Engine {
    crate::DRIVER.owner()
}

pub(crate) fn invalid_port() -> Error {
    Error::new(ErrorCode::Unsupported, t!("core.connection.network_port_unavailable"))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RedirectPolicy {
    pub(crate) read_only_intent: bool,
    pub(crate) explicit_hostname_in_cert: bool,
}

#[cfg(test)]
pub(crate) fn build_config(spec: &ConnectionSpec) -> Result<Config> {
    build_config_in(spec, standalone_owner()).map(|(config, _, _)| config)
}

pub(crate) fn build_config_in(spec: &ConnectionSpec, engine: Engine) -> Result<(Config, u16, RedirectPolicy)> {
    spec.check_transport()?;
    if spec.host.trim().is_empty() {
        return Err(Error::invalid(t!("provider.mssql.connect.host_required")));
    }
    let port = spec.port.or_else(|| engine.spec().default_port()).ok_or_else(invalid_port)?;
    let mut config = Config::new();
    let (_, explicit_hostname_in_cert) = configure_tls_with_hostname(&mut config, spec, engine)?;
    let auth = auth_method(spec, engine)?;
    config.host(spec.host.trim());
    config.port(port);
    if let Some(database) = spec.database.as_deref().filter(|d| !d.is_empty()) {
        config.database(database);
    }
    config.application_name("culprit");
    config.handshake_timeout(Some(HANDSHAKE_TIMEOUT));
    config.command_timeout(Some(COMMAND_TIMEOUT));
    config.authentication(auth);
    let option_pairs: Vec<(&str, &str)> = spec.options.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let read_only_intent = culprit_mssql_portable::redirect::has_readonly_intent(&option_pairs);
    if read_only_intent {
        config.readonly(true);
    }
    Ok((config, port, RedirectPolicy { read_only_intent, explicit_hostname_in_cert }))
}

fn auth_method(spec: &ConnectionSpec, engine: Engine) -> Result<AuthMethod> {
    // Tiberius owns the exposed credential in the authentication configuration retained by the pool.
    match spec.auth.as_str() {
        "password" => {
            let user = spec
                .user
                .as_deref()
                .filter(|u| !u.is_empty())
                .ok_or_else(|| Error::invalid(t!("provider.mssql.connect.user_required")))?;
            Ok(AuthMethod::sql_server(
                user,
                spec.password.as_ref().map(culprit_model::Secret::expose_secret).unwrap_or(""),
            ))
        }
        "entra" => {
            if !entra_host_allowed_for_suffixes(&spec.host, engine.spec().entra_allowed_host_suffixes()) {
                return Err(Error::new(ErrorCode::PermissionDenied, t!("provider.mssql.connect.entra_host")));
            }
            let token = spec.token.as_ref().map(culprit_model::Secret::expose_secret).ok_or_else(|| {
                Error::new(ErrorCode::AuthFailed, t!("provider.mssql.connect.no_entra_token"))
                    .with_hint(t!("provider.mssql.connect.no_entra_token.hint"))
            })?;
            Ok(AuthMethod::aad_token(token))
        }
        "aws-iam" => Err(Error::new(ErrorCode::Unsupported, t!("provider.mssql.connect.no_iam"))
            .with_hint(t!("provider.mssql.connect.no_iam.hint"))),
        "none" => Err(Error::invalid(t!("provider.mssql.connect.no_auth"))),
        _ => Err(spec.auth.unsupported_error()),
    }
}

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
fn configure_tls(config: &mut Config, spec: &ConnectionSpec, engine: Engine) -> Result<EncryptionLevel> {
    configure_tls_with_hostname(config, spec, engine).map(|(level, _)| level)
}

fn configure_tls_with_hostname(
    config: &mut Config,
    spec: &ConnectionSpec,
    engine: Engine,
) -> Result<(EncryptionLevel, bool)> {
    culprit_protocol::connection::validate_declared_options(engine.spec(), spec)?;
    let security = engine.spec().connection_security().expect("SQL Server has network security settings");
    let (level, mode, trust_any_certificate) = encryption_policy(spec, &security)?;
    let ca = resolve_ca_option(&security, spec)?.map(|(_, path)| path);
    let hostname = security
        .hostname_option
        .as_deref()
        .map(|key| resolve_single_option(spec, &[key], true))
        .transpose()?
        .flatten()
        .map(|(_, name)| name);
    validate_certificate_options(&security, Some(mode), ca, hostname, trust_any_certificate)?;
    config.encryption(level);
    if trust_any_certificate {
        config.trust_cert();
    } else if let Some(path) = ca {
        config.trust_cert_ca(path);
    }
    if let Some(name) = hostname {
        config.hostname_in_certificate(name);
    }
    Ok((level, hostname.is_some()))
}

fn encryption_policy<'a>(
    spec: &ConnectionSpec,
    security: &'a culprit_model::ConnectionSecuritySpec,
) -> Result<(EncryptionLevel, &'a culprit_model::ConnectionSecurityMode, bool)> {
    let mode = resolve_raw_mode(security, spec)?;
    let entra = spec.auth == AuthKind::ENTRA;
    let trust_any_certificate = security
        .trust_certificate_option
        .as_deref()
        .map(|key| resolve_flag_option(spec, &[key]))
        .transpose()?
        .flatten()
        .unwrap_or(false);
    if entra && trust_any_certificate {
        return Err(Error::invalid(t!("provider.mssql.connect.entra_certificate"))
            .with_hint(t!("provider.mssql.connect.entra_certificate.hint")));
    }
    if requires_verified_tls(spec) && trust_any_certificate {
        return Err(Error::invalid(t!("core.connection_security.verified_required")));
    }
    let level = match mode.value.as_str() {
        "strict" => EncryptionLevel::Strict,
        "false" => EncryptionLevel::Off,
        "true" => EncryptionLevel::Required,
        _ => unreachable!("SQL Server profile returned an unsupported TLS mode"),
    };
    Ok((level, mode, trust_any_certificate))
}

/// Report the native encryption setting without opening a native connection.
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub fn parsed_tls_mode(spec: &ConnectionSpec) -> Result<&'static str> {
    Ok(match configure_tls(&mut Config::new(), spec, standalone_owner())? {
        EncryptionLevel::Off => "false",
        EncryptionLevel::Required => "true",
        EncryptionLevel::Strict => "strict",
        _ => unreachable!("configure_tls selects only supported TDS modes"),
    })
}

/// Plaintext permitted, chain verified, and server identity verified when TLS is used.
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub fn parsed_tls_verification(spec: &ConnectionSpec) -> Result<(bool, bool, bool)> {
    let mut config = Config::new();
    let level = configure_tls(&mut config, spec, standalone_owner())?;
    // The pinned client exposes its private trust bypass through Config's Debug output.
    let config = format!("{config:?}");
    let chain = config.contains("bypass: false");
    assert!(chain || config.contains("bypass: true"), "Tiberius trust diagnostics changed");
    Ok((matches!(level, EncryptionLevel::Off), chain, chain))
}

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub fn configured_ca_extends_system_roots(spec: &ConnectionSpec) -> Result<bool> {
    let mut config = Config::new();
    configure_tls(&mut config, spec, standalone_owner())?;
    // Tiberius exposes TrustConfig through its curated Debug representation.
    Ok(format!("{config:?}").contains("trust: TrustConfig { source: Native, extra_cas: [File("))
}

fn host_from_addr(addr: &str) -> &str {
    if let Some(rest) = addr.strip_prefix('[')
        && let Some((ipv6, _)) = rest.split_once("]:")
    {
        return ipv6;
    }
    addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr)
}

/// Azure SQL gateways redirect to worker hosts inside the same declared cloud suffix; on-premises SQL Server
/// routes only when read-only intent was requested. Anything else is refused without leaking server-supplied host text.
#[cfg(test)]
fn redirect_allowed(original_addr: &str, target_host: &str, read_only_intent: bool) -> bool {
    matches!(
        culprit_mssql_portable::redirect::evaluate_redirect_with_intent(
            host_from_addr(original_addr),
            target_host,
            1433,
            read_only_intent,
        ),
        culprit_mssql_portable::redirect::RedirectDecision::Allowed
    )
}

fn build_routed_config(config: &Config, host: &str, port: u16, policy: RedirectPolicy) -> Result<Config> {
    let original_addr = config.get_addr();
    let origin_host = host_from_addr(&original_addr);
    match culprit_mssql_portable::redirect::evaluate_redirect_with_intent(
        origin_host,
        host,
        port,
        policy.read_only_intent,
    ) {
        culprit_mssql_portable::redirect::RedirectDecision::Allowed => {
            let normalized = culprit_mssql_portable::redirect::normalize_redirect_target_host(host)
                .ok_or_else(redirect_invalid_target)?;
            let mut routed = config.clone();
            routed.host(normalized);
            routed.port(port);
            if policy.explicit_hostname_in_cert {
                routed.hostname_in_certificate(normalized);
            }
            Ok(routed)
        }
        culprit_mssql_portable::redirect::RedirectDecision::InvalidPort => Err(redirect_invalid_port()),
        culprit_mssql_portable::redirect::RedirectDecision::InvalidTarget => Err(redirect_invalid_target()),
        culprit_mssql_portable::redirect::RedirectDecision::CloudOutsideOrigin => Err(redirect_refused()),
        culprit_mssql_portable::redirect::RedirectDecision::RequiresReadOnlyIntent => Err(redirect_requires_readonly()),
    }
}

async fn endpoint_for(
    config: &Config,
    transport: Option<&dyn ConnectionTransport>,
) -> Result<Option<ConnectionEndpoint>> {
    let Some(transport) = transport else {
        return Ok(None);
    };
    let addr = config.get_addr();
    let (host, port) =
        addr.rsplit_once(':').ok_or_else(|| Error::invalid(t!("provider.mssql.connect.invalid_endpoint")))?;
    let port = port.parse().map_err(|_| Error::invalid(t!("provider.mssql.connect.invalid_port")))?;
    transport.endpoint(host, port).await.map(Some)
}

/// The settings of a session are a statement, so without their answer nobody knows whether they still run. A login is
/// none. SQL Server can run logon triggers for it, as it does for every application, and the closed socket lets it end
/// them.
/// <https://learn.microsoft.com/en-us/sql/relational-databases/triggers/logon-triggers>
struct ConnectionWork<'a> {
    pool: &'a Pool,
    connecting: &'a Connecting,
    answered: bool,
}
impl ConnectionWork<'_> {
    /// Refused once its caller has left, so nothing is sent for nobody.
    fn begin(&mut self, step: ConnectionStep) -> Result<()> {
        if !self.connecting.reached(step) {
            return Err(CollectionStop::Cancelled.error());
        }
        self.answered = false;
        Ok(())
    }
    /// The driver returns a server error only after the whole answer, so the batch has ended. A lost or incomplete
    /// answer proves nothing and closes the pool.
    fn answered(&mut self, error: &tiberius::error::Error) {
        self.answered |= matches!(error, tiberius::error::Error::Server(_));
    }
    /// The system has a limit of its own for a server that doesn't answer.
    fn unanswered(&self, endpoint: Option<&ConnectionEndpoint>) -> Error {
        transport_error(endpoint, self.connecting.given_up(CollectionStop::TimedOut))
    }
}
impl Drop for ConnectionWork<'_> {
    fn drop(&mut self) {
        if self.connecting.may_run() && !self.answered {
            self.pool.mark_uncertain();
        }
    }
}

fn ran_out_of_time(error: &tiberius::error::Error) -> bool {
    matches!(error, tiberius::error::Error::Io { kind: std::io::ErrorKind::TimedOut, .. })
}

async fn connect_tcp_stream(
    dial: &str,
    #[cfg(any(test, feature = "native-test-support"))] recv_buffer_bytes: Option<u32>,
) -> std::io::Result<TcpStream> {
    #[cfg(any(test, feature = "native-test-support"))]
    if let Some(bytes) = recv_buffer_bytes {
        let mut last_error = None;
        for addr in tokio::net::lookup_host(dial).await? {
            let socket =
                if addr.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
            socket.set_recv_buffer_size(bytes)?;
            match socket.connect(addr).await {
                Ok(stream) => return Ok(stream),
                Err(error) => last_error = Some(error),
            }
        }
        return Err(last_error.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no socket addresses resolved")
        }));
    }
    TcpStream::connect(dial).await
}

async fn open_tcp(
    config: Config,
    endpoint: Option<&ConnectionEndpoint>,
    work: &mut ConnectionWork<'_>,
    attempt: Option<&ReadConnectionAttemptRecorder>,
    accounting: Option<&crate::read::qualification::SetupWork>,
) -> Result<tiberius::Result<MsClient>> {
    if let Some(accounting) = accounting {
        accounting.check_profile()?;
    }
    work.begin(ConnectionStep::Connecting)?;
    let dial = endpoint.map_or_else(|| config.get_addr(), |endpoint| endpoint.address.to_string());
    #[cfg(any(test, feature = "native-test-support"))]
    let recv_buffer_bytes = work.pool.recv_buffer_bytes;
    let tcp = native_phase(attempt, ReadConnectionStage::Transport, async {
        tokio::time::timeout(
            TCP_CONNECT_TIMEOUT,
            connect_tcp_stream(
                &dial,
                #[cfg(any(test, feature = "native-test-support"))]
                recv_buffer_bytes,
            ),
        )
        .await
        .map_err(|_| tiberius::error::Error::Io {
            kind: std::io::ErrorKind::TimedOut,
            message: std::io::ErrorKind::TimedOut.to_string(),
        })?
        .map_err(tiberius::error::Error::from)
    })
    .await;
    let tcp = match tcp {
        Ok(tcp) => tcp,
        Err(error) if ran_out_of_time(&error) => return Err(work.unanswered(endpoint)),
        Err(error) => return Ok(Err(error)),
    };
    if let Err(error) = tcp.set_nodelay(true) {
        return Ok(Err(error.into()));
    }
    let (tcp, monitor) = match tcp.into_std() {
        Ok(std_tcp) => {
            let monitor = std_tcp
                .try_clone()
                .ok()
                .and_then(|cloned| cloned.set_nonblocking(true).ok().map(|()| Arc::new(cloned)));
            match TcpStream::from_std(std_tcp) {
                Ok(tcp) => (tcp, monitor),
                Err(error) => return Ok(Err(error.into())),
            }
        }
        Err(error) => return Ok(Err(error.into())),
    };
    if let Some(accounting) = accounting {
        accounting.check_profile()?;
    }
    work.begin(ConnectionStep::SigningIn)?;
    let connected = native_phase(
        attempt,
        ReadConnectionStage::HandshakeAndLogin,
        Box::pin(Client::connect(config, tcp.compat_write())),
    )
    .await;
    match connected {
        Err(error) if ran_out_of_time(&error) => Err(work.unanswered(endpoint)),
        connected => Ok(connected.map(|client| MsClient::new(client, monitor))),
    }
}

/// A gateway redirected the login outside Azure SQL, where it would carry the password or token to someone else.
pub(crate) fn redirect_refused() -> Error {
    Error::database(ErrorCode::ConnectionFailed, culprit_model::error::DatabaseFailure::Other, None)
        .with_message(culprit_model::message!("provider.mssql.connect.redirect_refused"))
}

/// A non-cloud SQL Server redirected a connection that did not request read-only intent.
pub(crate) fn redirect_requires_readonly() -> Error {
    Error::database(ErrorCode::ConnectionFailed, culprit_model::error::DatabaseFailure::Other, None)
        .with_message(culprit_model::message!("provider.mssql.connect.redirect_requires_readonly"))
}

/// SQL Server returned a redirect with port 0.
pub(crate) fn redirect_invalid_port() -> Error {
    Error::database(ErrorCode::ConnectionFailed, culprit_model::error::DatabaseFailure::Other, None)
        .with_message(culprit_model::message!("provider.mssql.connect.redirect_invalid_port"))
}

/// SQL Server returned a redirect to an invalid target host.
pub(crate) fn redirect_invalid_target() -> Error {
    Error::database(ErrorCode::ConnectionFailed, culprit_model::error::DatabaseFailure::Other, None)
        .with_message(culprit_model::message!("provider.mssql.connect.redirect_invalid_target"))
}

/// SQL Server attempted a second redirect hop.
pub(crate) fn redirected_twice() -> Error {
    Error::database(ErrorCode::ConnectionFailed, culprit_model::error::DatabaseFailure::Unavailable, None)
        .with_message(culprit_model::message!("provider.mssql.error.redirected_twice"))
}

async fn connect_with_one_redirect<T, S, F>(
    config: &Config,
    transport: Option<&dyn ConnectionTransport>,
    policy: RedirectPolicy,
    accounting: Option<&crate::read::qualification::SetupWork>,
    observed: Option<&ReadConnectionAttemptRecorder>,
    state: &mut S,
    mut open: F,
) -> Result<(T, Option<ConnectionEndpoint>)>
where
    F: for<'a> FnMut(Config, Option<&'a ConnectionEndpoint>, &'a mut S) -> BoxFuture<'a, Result<tiberius::Result<T>>>,
{
    if let Some(accounting) = accounting {
        accounting.check_profile()?;
    }
    let mut endpoint =
        route_phase(observed, ReadConnectionStage::RouteSelection, endpoint_for(config, transport)).await?;
    let attempt = match open(config.clone(), endpoint.as_ref(), state).await? {
        Err(tiberius::error::Error::Routing { host, port }) => {
            let routed = build_routed_config(config, &host, port, policy)?;
            if let Some(accounting) = accounting {
                accounting.check_profile()?;
            }
            endpoint =
                route_phase(observed, ReadConnectionStage::RouteSelection, endpoint_for(&routed, transport)).await?;
            match open(routed, endpoint.as_ref(), state).await? {
                Err(tiberius::error::Error::Routing { .. }) => return Err(redirected_twice()),
                other => other,
            }
        }
        other => other,
    };
    let client = attempt.map_err(|error| transport_error(endpoint.as_ref(), map_error(error)))?;
    Ok((client, endpoint))
}

/// Connect, following at most one validated redirect, and prepare the session.
async fn connect(
    config: &Config,
    transport: Option<&dyn ConnectionTransport>,
    policy: RedirectPolicy,
    kind: SessionKind,
    work: &mut ConnectionWork<'_>,
    accounting: Option<&crate::read::qualification::SetupWork>,
    observed: Option<&ReadConnectionAttemptRecorder>,
) -> Result<MsClient> {
    let mut state = (work, observed, accounting);
    let (mut client, _endpoint) = connect_with_one_redirect(
        config,
        transport,
        policy,
        accounting,
        observed,
        &mut state,
        |cfg, ep, (work, observed, accounting)| Box::pin(open_tcp(cfg, ep, work, *observed, *accounting)),
    )
    .await?;
    let (work, observed, accounting) = state;
    let setup = match kind {
        SessionKind::Stats => STATS_SESSION_SETUP.as_str(),
        SessionKind::User => USER_SESSION_SETUP,
    };
    let recorded = accounting.map(|accounting| accounting.begin(setup)).transpose()?;
    work.begin(ConnectionStep::SettingUp)?;
    let result = native_phase(observed, ReadConnectionStage::SessionSetup, set_up(&mut client, setup))
        .await
        .inspect_err(|error| work.answered(error))
        .map_err(map_error);
    if let Some(recorded) = recorded {
        recorded.finish(result.is_ok());
    }
    client.identity = result?;
    work.answered = true;
    Ok(client)
}

/// A session that can't say who it is can still read. Nobody can ask for it later, though.
async fn set_up(client: &mut MsClient, sql: &str) -> tiberius::Result<Option<SessionIdentity>> {
    let results = client.simple_query(crate::statement_origin::requested_batch(sql)).await?.into_results().await?;
    let row = results.iter().flatten().next().map(crate::value::from_tds);
    Ok(row.and_then(|row| SessionIdentity::decode(&row).ok()))
}

pub(crate) async fn execute(client: &mut MsClient, sql: &str) -> tiberius::Result<()> {
    client.simple_query(crate::statement_origin::requested_batch(sql)).await?.into_results().await?;
    Ok(())
}

/// Marks Culprit's own statements so workload collection can leave them out of the application's history.
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) async fn query(client: &mut MsClient, sql: &str) -> tiberius::Result<Vec<Rec>> {
    let rows = client.simple_query(crate::statement_origin::monitoring_batch(sql)).await?.into_first_result().await?;
    Ok(rows.iter().map(crate::value::from_tds).collect())
}

#[cfg(any(test, feature = "native-test-support"))]
pub(crate) async fn query_one(client: &mut MsClient, sql: &str) -> tiberius::Result<Rec> {
    Ok(query(client, sql).await?.into_iter().next().unwrap_or_default())
}

struct IdleClient {
    client: MsClient,
    returned_at: std::time::Instant,
}
impl IdleClient {
    fn is_usable(&self) -> bool {
        self.returned_at.elapsed() < IDLE_TTL && self.client.is_healthy_idle()
    }
}

/// Reuses statistics sessions so repeated calls (Live refreshes and scheduled collector ticks) skip the TLS and login round-trips.
pub(crate) struct Pool {
    #[cfg(all(feature = "native-test-support", debug_assertions))]
    pub(crate) script: Option<crate::read::scripted::Slot>,
    /// Changes a statement on its way to a real server, for a test that needs it to wait.
    #[cfg(all(feature = "native-test-support", debug_assertions))]
    pub(crate) reworded: Option<fn(&str) -> String>,
    #[cfg(any(test, feature = "native-test-support"))]
    recv_buffer_bytes: Option<u32>,
    config: Config,
    pub(crate) redirect: RedirectPolicy,
    transport: Option<Arc<dyn ConnectionTransport>>,
    idle: Mutex<Vec<IdleClient>>,
    uncertain: culprit_read::ReadFence,
    pub(crate) observation: Option<Arc<dyn culprit_read::ReaderObserver<crate::ReaderWork>>>,
    engine: Engine,
    pub(crate) sessions: culprit_read::SessionRecord,
    /// For the collector's next read. Only the reads of a schedule ask for it.
    when_busy: Mutex<WhenBusy>,
    /// The failures of the server that its reads found so far.
    pub(crate) kept_failures: culprit_mssql_knowledge::native_failures::reads::KeptFailures,
}
// The driver's configuration holds the password in plain text.
culprit_model::never_implements!(Pool: std::fmt::Debug);

impl Pool {
    #[cfg(any(test, feature = "native-test-support"))]
    pub(crate) fn new(config: Config, transport: Option<Arc<dyn ConnectionTransport>>) -> Self {
        Self::with_owner(config, RedirectPolicy::default(), transport, standalone_owner(), None)
    }

    #[cfg(any(test, feature = "native-test-support"))]
    pub(crate) fn with_recv_buffer_bytes(mut self, bytes: u32) -> Self {
        self.recv_buffer_bytes = Some(bytes);
        self
    }

    #[cfg(any(test, feature = "native-test-support"))]
    pub(crate) fn turn_off_encryption(&mut self) {
        self.config.encryption(EncryptionLevel::NotSupported);
    }

    #[cfg(any(test, feature = "native-test-support"))]
    pub(crate) fn fixture_config(&self, database: &str, application: &str) -> Config {
        let mut config = self.config.clone();
        config.database(database);
        config.application_name(application);
        config
    }

    pub(crate) fn with_owner(
        config: Config,
        redirect: RedirectPolicy,
        transport: Option<Arc<dyn ConnectionTransport>>,
        engine: Engine,
        observation: Option<Arc<dyn culprit_read::ReaderObserver<crate::ReaderWork>>>,
    ) -> Self {
        Pool {
            #[cfg(all(feature = "native-test-support", debug_assertions))]
            script: None,
            #[cfg(all(feature = "native-test-support", debug_assertions))]
            reworded: None,
            #[cfg(any(test, feature = "native-test-support"))]
            recv_buffer_bytes: None,
            config,
            redirect,
            transport,
            idle: Mutex::new(Vec::new()),
            uncertain: culprit_read::ReadFence::default(),
            observation,
            engine,
            sessions: Default::default(),
            when_busy: Mutex::default(),
            kept_failures: Default::default(),
        }
    }

    /// What the next read of the collector does when the server is too busy.
    pub(crate) fn next_read_when_busy(&self, when_busy: WhenBusy) {
        *self.when_busy.lock().unwrap_or_else(|poison| poison.into_inner()) = when_busy;
    }
    pub(crate) fn when_busy(&self) -> WhenBusy {
        *self.when_busy.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    pub(crate) fn asks_for_a_replica(&self) -> bool {
        self.redirect.read_only_intent
    }

    /// From here on, no read starts on a session that this journal doesn't name.
    pub(crate) fn journal_sessions(&self, journal: Arc<dyn SessionJournal>) {
        self.sessions.keep_in(journal);
    }
    /// The sessions that the next read may use again.
    pub(crate) fn idle_sessions(&self) -> Vec<RecordedSession> {
        let idle = self.idle.lock().unwrap_or_else(|poison| poison.into_inner());
        idle.iter().filter(|entry| entry.is_usable()).filter_map(|entry| entry.client.recorded()).collect()
    }

    pub(crate) fn engine(&self) -> Engine {
        self.engine
    }

    /// A session for a statement a person started, which `work` has to settle.
    pub(crate) async fn connect_for_person(
        &self,
        _work: &culprit_read::ReadWork,
        connecting: &Connecting,
    ) -> Result<MsClient> {
        self.connect_observed(SessionKind::User, None, None, connecting).await
    }
    /// A test's own session, which this provider doesn't track.
    #[cfg(any(test, feature = "native-test-support"))]
    pub(crate) async fn connect(&self, kind: SessionKind) -> Result<MsClient> {
        self.connect_observed(kind, None, None, &self.connecting()).await
    }
    pub(crate) async fn connect_for_statistics(&self) -> Result<MsClient> {
        self.connect_observed(SessionKind::Stats, None, None, &self.connecting()).await
    }
    /// For whoever waits for a new connection. Its caller can leave at any time and still knows how far it got.
    pub(crate) fn connecting(&self) -> Connecting {
        Connecting::to(self.config.get_addr())
    }
    /// The error of a caller that stopped waiting for `connecting`.
    pub(crate) async fn give_up(&self, connecting: &Connecting, stop: CollectionStop) -> Error {
        if !connecting.may_run() {
            self.nothing_sent().await;
        }
        connecting.given_up(stop)
    }
    /// For a login that failed or that nobody waits for any more.
    pub(crate) async fn nothing_sent(&self) {
        if let Some(journal) = self.sessions.journal() {
            journal.nothing_sent().await;
        }
    }
    async fn connect_observed(
        &self,
        kind: SessionKind,
        accounting: Option<&crate::read::qualification::SetupWork>,
        observed: Option<&ReadConnectionAttemptRecorder>,
        connecting: &Connecting,
    ) -> Result<MsClient> {
        #[cfg(all(feature = "native-test-support", debug_assertions))]
        if self.script.is_some() {
            return Err(culprit_protocol::CollectionStop::SourceUnavailable.error());
        }
        self.ensure_available()?;
        let journal = self.sessions.journal();
        if let Some(journal) = &journal {
            journal.opening().await?;
        }
        let mut work = ConnectionWork { pool: self, connecting, answered: false };
        let transport = self.transport.as_deref();
        let client = match connect(&self.config, transport, self.redirect, kind, &mut work, accounting, observed).await
        {
            Ok(client) => client,
            Err(error) => {
                if !connecting.may_run() {
                    self.nothing_sent().await;
                }
                return Err(error);
            }
        };
        if let Some(journal) = &journal {
            journal.opened(client.recorded()).await?;
        }
        Ok(client)
    }

    pub(crate) fn mark_uncertain(&self) {
        self.uncertain.mark_uncertain();
    }
    pub(crate) fn start_work(&self) -> Result<culprit_read::ReadWork> {
        self.uncertain.start_work()
    }
    pub(crate) fn start_connecting(&self, connecting: &Connecting) -> Result<culprit_read::ReadWork> {
        self.uncertain.start_connecting(connecting)
    }
    pub(crate) fn ensure_available(&self) -> Result<()> {
        self.uncertain.ensure_available()
    }
    pub(crate) fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        self.uncertain.shutdown()
    }
    pub(crate) fn transport_owner(&self) -> Option<Arc<dyn ConnectionTransport>> {
        self.transport.clone()
    }

    fn take_idle(&self) -> Option<MsClient> {
        let journal = self.sessions.journal();
        let named = |client: &MsClient| {
            journal.as_ref().is_none_or(|journal| client.recorded().is_some_and(|session| journal.names(&session)))
        };
        let mut idle = self.idle.lock().ok()?;
        while let Some(entry) = idle.pop() {
            if entry.is_usable() && named(&entry.client) {
                return Some(entry.client);
            }
        }
        None
    }

    pub(crate) async fn get_observed(
        &self,
        accounting: Option<&crate::read::qualification::SetupWork>,
        observed: Option<&ReadConnectionAttemptRecorder>,
        connecting: &Connecting,
    ) -> Result<MsClient> {
        self.ensure_available()?;
        if let Some(accounting) = accounting {
            accounting.check_profile()?;
        }
        if let Some(client) = self.take_idle() {
            if let Some(observed) = observed {
                observed.connection_use(ReadConnectionUse::AuthenticatedReuse);
            }
            return Ok(client);
        }
        if let Some(observed) = observed {
            observed.connection_use(ReadConnectionUse::FreshConnection);
        }
        self.connect_observed(SessionKind::Stats, accounting, observed, connecting).await
    }

    pub(crate) fn put(&self, client: MsClient) {
        if self.ensure_available().is_err() || !client.is_healthy_idle() {
            return;
        }
        let Ok(mut idle) = self.idle.lock() else {
            return;
        };
        idle.retain(IdleClient::is_usable);
        if idle.len() < MAX_IDLE {
            idle.push(IdleClient { client, returned_at: std::time::Instant::now() });
        }
    }

    /// All statistical callbacks use owned native cancellation and retain shutdown uncertainty in the pool.
    pub(crate) async fn observe<T, F>(self: &Arc<Self>, f: F) -> Result<T>
    where
        F: for<'a> FnOnce(&'a mut crate::read::ReadSession) -> BoxFuture<'a, Result<T>>,
    {
        let mut reader = crate::read::ReadSession::application(self.clone());
        let result = f(&mut reader).await;
        reader.finish(result).await
    }
}

/// What a login without the monitoring permission is told to ask for.
pub(crate) use culprit_mssql_knowledge::probe::permission_hint;

fn is_firewall_denial(code: u32) -> bool {
    matches!(code, 40615 | 40914)
}

fn is_authentication_denial(code: u32) -> bool {
    matches!(code, 18456 | 18452 | 18470 | 18486 | 18487 | 18488)
}

/// Only this one database can't be used now, for example during a failover. The others of its pool can.
const DATABASE_UNAVAILABLE: u32 = 40613;

/// The database or its elastic pool has no room for more work, and says so.
fn is_at_capacity(code: u32) -> bool {
    // 10928 is the limit of a database, and 10936 is that of an elastic pool.
    // https://learn.microsoft.com/azure/azure-sql/database/troubleshoot-common-errors-issues
    matches!(code, 10928 | 10929 | 10936 | 40501 | 49918 | 49919 | 49920)
}

const DATABASE_LOGIN_DENIED: u32 = 4060;
const DATABASE_ACCESS_DENIED: u32 = 916;

/// Classify a server rejection while keeping its text local to the operation.
pub(crate) fn server_error(code: u32, text: String) -> Error {
    use culprit_model::error::DatabaseFailure as Class;

    if code == 51000 && text == crate::statistics::CATALOG_CHANGED {
        return culprit_protocol::CollectionStop::SourceChanged.error().with_class(
            culprit_model::error::FailureClass::Database {
                kind: Class::Other,
                code: Some(culprit_model::error::DatabaseCode::Number(code)),
            },
        );
    }
    let (business_code, class, hint) = match code {
        code if is_authentication_denial(code) => {
            let hint = if text.contains("token-identified principal") {
                t!("provider.mssql.error.entra_user.hint")
            } else {
                t!("provider.mssql.error.login.hint")
            };
            (ErrorCode::AuthFailed, Class::Permission, Some(hint))
        }
        DATABASE_LOGIN_DENIED => (ErrorCode::NotFound, Class::Other, Some(t!("provider.mssql.error.database.hint"))),
        DATABASE_ACCESS_DENIED => {
            (ErrorCode::PermissionDenied, Class::Permission, Some(t!("provider.mssql.error.database.hint")))
        }
        code if is_firewall_denial(code) => {
            (ErrorCode::ConnectionFailed, Class::Permission, Some(t!("provider.mssql.error.firewall.hint")))
        }
        40197 => (ErrorCode::ConnectionFailed, Class::Other, Some(t!("provider.mssql.error.unavailable.hint"))),
        code if code == DATABASE_UNAVAILABLE || is_at_capacity(code) => {
            (ErrorCode::ConnectionFailed, Class::Unavailable, Some(t!("provider.mssql.error.unavailable.hint")))
        }
        1222 => (ErrorCode::Timeout, Class::Timeout, Some(t!("provider.mssql.error.lock_timeout.hint"))),
        code if is_missing_right(code.into()) => {
            (ErrorCode::PermissionDenied, Class::Permission, Some(permission_hint()))
        }
        15151 => (ErrorCode::PermissionDenied, Class::Other, Some(t!("provider.mssql.error.object_reference.hint"))),
        207 | 208 | 2812 => (ErrorCode::QueryFailed, Class::MissingObject, None),
        102 | 105 | 156 | 170 => (ErrorCode::QueryFailed, Class::Syntax, None),
        _ => (ErrorCode::QueryFailed, Class::Other, None),
    };
    let native_code = Some(culprit_model::error::DatabaseCode::Number(code));
    let mut error = Error::database(business_code, class, native_code).attach_native_detail(text);
    let stopped = match code {
        DATABASE_UNAVAILABLE => Some(culprit_protocol::CollectionStop::DatabaseUnavailable),
        code => is_at_capacity(code).then_some(culprit_protocol::CollectionStop::Pressure),
    };
    if let Some(stopped) = stopped {
        error = error.with_detail(culprit_model::ErrorDetail::CollectionStopped(stopped));
    }
    if code == DATABASE_ACCESS_DENIED {
        // The login may have every right that a read declares, and still no user in this database.
        error = error.with_refusal(culprit_model::error::SourceRefusal::missing_right(rights::DATABASE_ACCESS.named));
    }
    match hint {
        Some(hint) => error.with_hint(hint),
        None => error,
    }
}

pub(crate) fn map_error(err: tiberius::error::Error) -> Error {
    use culprit_model::error::DatabaseFailure as Class;
    use tiberius::error::Error as T;
    match err {
        T::Server(token) => server_error(token.code(), token.message().to_owned()),
        T::Io { kind: std::io::ErrorKind::TimedOut, message } => {
            Error::database(ErrorCode::Timeout, Class::Timeout, None)
                .with_message(culprit_model::message!("provider.mssql.error.timeout"))
                .with_hint(t!("provider.mssql.error.timeout.hint"))
                .attach_native_detail(message)
        }
        T::Io { message, .. } => Error::database(ErrorCode::ConnectionFailed, Class::Unavailable, None)
            .with_message(culprit_model::message!("provider.mssql.error.unreachable"))
            .with_hint(t!("provider.mssql.error.unreachable.hint"))
            .attach_native_detail(message),
        T::Tls(message) => Error::database(ErrorCode::ConnectionFailed, Class::Unavailable, None)
            .with_message(culprit_model::message!("provider.mssql.error.tls"))
            .with_hint(t!("provider.mssql.error.tls.hint"))
            .with_detail(culprit_model::ErrorDetail::ConnectionSecurity)
            .attach_native_detail(message),
        T::Routing { .. } => redirected_twice(),
        error => Error::database(ErrorCode::Internal, Class::Other, None).attach_native_detail(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::statement_origin::{MONITORING_QUERY_MARKER, OWN_QUERY_MARKER};

    #[test]
    fn the_actual_native_connection_open_future_has_bounded_inline_storage_without_connecting() {
        fn storage<A, F: std::future::Future>(_: impl FnOnce(A) -> F) -> usize {
            std::mem::size_of::<F>()
        }
        let bytes = storage(|(config, work): (Config, &'static mut ConnectionWork<'static>)| {
            open_tcp(config, None, work, None, None)
        });
        assert!(bytes <= 64 * 1024, "actual native connection-open future {bytes} bytes");
    }

    struct Route(Mutex<Vec<(String, u16)>>);
    #[async_trait::async_trait]
    impl ConnectionTransport for Route {
        async fn endpoint(&self, host: &str, port: u16) -> Result<ConnectionEndpoint> {
            self.0.lock().unwrap().push((host.into(), port));
            Ok(ConnectionEndpoint::new("127.0.0.1:11433".parse().unwrap()))
        }
    }

    #[tokio::test]
    async fn gateway_redirects_use_the_route_without_changing_tls_identity_to_loopback() {
        let spec = ConnectionSpec { host: "shop.database.windows.net".into(), ..spec() };
        let config = build_config(&spec).unwrap();
        let route = Route(Mutex::new(Vec::new()));
        assert_eq!(endpoint_for(&config, Some(&route)).await.unwrap().unwrap().address.port(), 11433);
        assert_eq!(config.get_addr(), "shop.database.windows.net:1433");
        let mut routed = config.clone();
        routed.host("worker.database.windows.net");
        routed.port(11001);
        assert!(redirect_allowed(&config.get_addr(), "worker.database.windows.net", false));
        assert!(!redirect_allowed(&config.get_addr(), "attacker.example", false));
        assert_eq!(endpoint_for(&routed, Some(&route)).await.unwrap().unwrap().address.port(), 11433);
        assert_eq!(routed.get_addr(), "worker.database.windows.net:11001");
        assert_eq!(
            *route.0.lock().unwrap(),
            vec![("shop.database.windows.net".into(), 1433), ("worker.database.windows.net".into(), 11001)]
        );
    }

    fn spec() -> ConnectionSpec {
        ConnectionSpec {
            host: "db.example.com".into(),
            user: Some("reader".into()),
            password: Some("secret".into()),
            ..Default::default()
        }
    }

    #[test]
    fn monitoring_marks_identify_every_recorded_statement_without_changing_literal_text() {
        for (sql, count) in [
            ("DECLARE @x int=1;SELECT a FROM t", 1),
            ("WITH s AS(SELECT 1 AS a)SELECT a FROM s", 2),
            ("SELECT 1 FROM t WHERE name LIKE N'%select%'", 1),
            ("SET LOCK_TIMEOUT 2000", 1),
            ("DBCC SHOW_STATISTICS(N't',N'i') WITH HISTOGRAM", 1),
            ("SELECTED", 1),
        ] {
            let marked = crate::statement_origin::monitoring_batch(sql);
            let comments = culprit_model::sql::lexer::block_comments_for_grammar(&marked, standalone_owner().grammar())
                .unwrap()
                .unwrap();
            assert_eq!(comments.iter().filter(|comment| **comment == OWN_QUERY_MARKER).count(), count);
            assert_eq!(comments.iter().filter(|comment| **comment == MONITORING_QUERY_MARKER).count(), count);
            let template = format!("/* culprit:template:{} */", crate::statement_origin::template_id(sql));
            assert_eq!(comments.iter().filter(|comment| **comment == template).count(), count);
        }
        let sql = "SELECT 1 FROM t WHERE name LIKE N'%select%'";
        assert!(crate::statement_origin::monitoring_batch(sql).contains("N'%select%'"));
    }

    #[test]
    fn a_configured_ca_extends_the_system_roots_on_sql_server() {
        // F62: the current driver loads the system roots and adds this CA to the connection's verifier.
        let path = "fixture-ca.pem";
        for mode in ["false", "true", "strict"] {
            let mut input = spec();
            input.options.insert("encrypt".into(), mode.into());
            assert!(!configured_ca_extends_system_roots(&input).unwrap());
            input.options.insert("trustServerCertificateCA".into(), path.into());
            assert!(configured_ca_extends_system_roots(&input).unwrap(), "{mode}");
        }
    }

    #[test]
    fn conflicting_raw_certificate_options_are_an_invalid_input() {
        let mut input = spec();
        input.options.insert("trustServerCertificate".into(), "true".into());
        input.options.insert("trustServerCertificateCA".into(), "private-ca.pem".into());
        let error = build_config(&input).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_eq!(error.message, t!("core.connection_security.unsupported_certificate_options"));
    }

    #[test]
    fn native_strict_rejects_trust_override_but_accepts_verified_strict_and_mandatory_override() {
        let mut input = spec();
        input.options.insert("encrypt".into(), "Strict".into());
        input.options.insert("trustServerCertificate".into(), "true".into());
        let mut config = Config::new();
        let before = format!("{config:?}");
        let error = configure_tls(&mut config, &input, standalone_owner()).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_eq!(error.message, t!("core.connection_security.unsupported_certificate_options"));
        assert_eq!(error.hint.as_deref(), Some("Turn off trustServerCertificate to use Strict encryption."));
        assert_eq!(format!("{config:?}"), before);
        input.options.remove("trustServerCertificate");
        assert!(matches!(configure_tls(&mut config, &input, standalone_owner()).unwrap(), EncryptionLevel::Strict));
        input.options.insert("encrypt".into(), "true".into());
        input.options.insert("trustServerCertificate".into(), "true".into());
        assert!(matches!(
            configure_tls(&mut Config::new(), &input, standalone_owner()).unwrap(),
            EncryptionLevel::Required
        ));
    }

    #[test]
    fn encryption_defaults_to_required() {
        assert!(matches!(
            configure_tls(&mut Config::new(), &spec(), standalone_owner()).unwrap(),
            EncryptionLevel::Required
        ));
        let mut s = spec();
        s.options.insert("Encrypt".into(), "false".into());
        assert!(matches!(configure_tls(&mut Config::new(), &s, standalone_owner()).unwrap(), EncryptionLevel::Off));
        s.options.insert("Encrypt".into(), "strict".into());
        assert!(matches!(configure_tls(&mut Config::new(), &s, standalone_owner()).unwrap(), EncryptionLevel::Strict));
    }

    #[test]
    fn password_auth_needs_a_user() {
        let mut s = spec();
        s.user = None;
        assert_eq!(build_config(&s).unwrap_err().code, ErrorCode::InvalidInput);
    }

    #[test]
    fn gateway_redirects_stay_inside_azure_sql() {
        assert!(redirect_allowed(
            "shop.database.windows.net:1433",
            "tr5.westeurope1-a.worker.database.windows.net",
            false
        ));
        assert!(!redirect_allowed("shop.database.windows.net:1433", "collector.attacker.example", false));
        assert!(!redirect_allowed("sql01.corp.local:1433", "sql02.corp.local", false));
        assert!(redirect_allowed("sql01.corp.local:1433", "sql02.corp.local", true));
    }

    #[test]
    fn entra_refuses_unverified_certificates() {
        let mut s = spec();
        s.auth = AuthKind::ENTRA;
        s.host = "shop.database.windows.net".into();
        s.token = Some("t".into());
        s.options.insert("trustServerCertificate".into(), "true".into());
        assert!(build_config(&s).is_err());
    }

    #[test]
    fn entra_tokens_are_refused_for_non_azure_hosts() {
        let mut s = spec();
        s.auth = AuthKind::ENTRA;
        s.host = "collector.attacker.example".into();
        s.token = Some("t".into());
        assert!(build_config(&s).is_err());
    }

    #[test]
    fn entra_needs_a_token() {
        let mut s = spec();
        s.auth = AuthKind::ENTRA;
        s.host = "shop.database.windows.net".into();
        assert_eq!(build_config(&s).unwrap_err().code, ErrorCode::AuthFailed);
        s.token = Some("t".into());
        assert!(build_config(&s).is_ok());
    }

    #[test]
    fn token_authentication_refuses_non_verifying_tls_modes() {
        let mut entra_default = spec();
        entra_default.auth = AuthKind::ENTRA;
        entra_default.host = "shop.database.windows.net".into();
        entra_default.token = Some("t".into());
        assert!(matches!(
            configure_tls(&mut Config::new(), &entra_default, standalone_owner()).unwrap(),
            EncryptionLevel::Required
        ));
        assert!(build_config(&entra_default).is_ok());

        for mode in ["true", "strict"] {
            let mut verified = entra_default.copy_with_credentials();
            verified.options.insert("encrypt".into(), mode.into());
            assert!(configure_tls(&mut Config::new(), &verified, standalone_owner()).is_ok(), "{mode}");
            assert!(build_config(&verified).is_ok(), "{mode}");
        }

        for mode in ["false", "no", "0"] {
            let mut downgraded = entra_default.copy_with_credentials();
            downgraded.options.insert("encrypt".into(), mode.into());
            let tls_err = configure_tls(&mut Config::new(), &downgraded, standalone_owner())
                .expect_err(&format!("ENTRA with encrypt={mode} must refuse downgrade"));
            assert_eq!(tls_err.code, ErrorCode::InvalidInput, "encrypt={mode}");
            assert_eq!(tls_err.message, t!("core.connection_security.verified_required"), "encrypt={mode}");
            let cfg_err = build_config(&downgraded)
                .expect_err(&format!("build_config for ENTRA with encrypt={mode} must refuse downgrade"));
            assert_eq!(cfg_err.code, ErrorCode::InvalidInput, "encrypt={mode}");
            assert_eq!(cfg_err.message, t!("core.connection_security.verified_required"), "encrypt={mode}");
        }

        // Provider-declared token kinds refuse non-verifying TLS modes and trust overrides, and fail closed when unsupported.
        let custom = AuthKind::parse("custom-idp").unwrap();
        let mut custom_spec = spec();
        custom_spec.auth = custom.clone();
        custom_spec.token = Some("t".into());
        assert!(matches!(
            configure_tls(&mut Config::new(), &custom_spec, standalone_owner()).unwrap(),
            EncryptionLevel::Required
        ));
        assert_eq!(build_config(&custom_spec).unwrap_err().code, ErrorCode::Unsupported);

        for mode in ["false", "no", "0"] {
            let mut downgraded = custom_spec.copy_with_credentials();
            downgraded.options.insert("encrypt".into(), mode.into());
            let cfg_err = build_config(&downgraded).unwrap_err();
            assert_eq!(cfg_err.code, ErrorCode::InvalidInput, "{custom:?} encrypt={mode}");
            assert_eq!(cfg_err.message, t!("core.connection_security.verified_required"), "{custom:?} encrypt={mode}");
        }

        let mut custom_trust_override = custom_spec.copy_with_credentials();
        custom_trust_override.options.insert("trustServerCertificate".into(), "true".into());
        let trust_err = build_config(&custom_trust_override).unwrap_err();
        assert_eq!(trust_err.code, ErrorCode::InvalidInput);
        assert_eq!(trust_err.message, t!("core.connection_security.verified_required"));
    }

    #[tokio::test]
    async fn socket_monitor_distinguishes_live_idle_sockets_from_peer_closed_or_unread_streams() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (first, _) = listener.accept().await.unwrap();
            let (second, _) = listener.accept().await.unwrap();
            (first, second, listener)
        });
        let client_one = TcpStream::connect(addr).await.unwrap();
        let std_one = client_one.into_std().unwrap();
        let monitor_one = Arc::new(std_one.try_clone().unwrap());
        monitor_one.set_nonblocking(true).unwrap();
        let _tokio_one = TcpStream::from_std(std_one).unwrap();

        let client_two = TcpStream::connect(addr).await.unwrap();
        let std_two = client_two.into_std().unwrap();
        let monitor_two = Arc::new(std_two.try_clone().unwrap());
        monitor_two.set_nonblocking(true).unwrap();
        let _tokio_two = TcpStream::from_std(std_two).unwrap();

        let (server_one, mut server_two, _listener) = server.await.unwrap();
        let mut probe = [0u8; 1];
        assert!(matches!(monitor_one.peek(&mut probe), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
        assert!(matches!(monitor_two.peek(&mut probe), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));

        drop(server_one);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!matches!(monitor_one.peek(&mut probe), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));

        use tokio::io::AsyncWriteExt;
        server_two.write_all(b"x").await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!matches!(monitor_two.peek(&mut probe), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    }
    #[tokio::test]
    async fn bounded_receive_buffer_connects_over_loopback_with_capped_socket_window() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let stream = connect_tcp_stream(&addr.to_string(), Some(32 * 1024)).await.unwrap();
        let _peer = accept.await.unwrap();
        let sock_ref = tokio::net::TcpSocket::from_std_stream(stream.into_std().unwrap());
        let actual = sock_ref.recv_buffer_size().unwrap();
        // Linux doubles SO_RCVBUF (64 KiB); macOS lo0 enforces a 20-MSS floor (~319 KiB); both stay << 20 MB.
        assert!(actual <= 512 * 1024, "expected bounded SO_RCVBUF, got {actual}");
    }
    #[test]
    fn a_server_value_is_present_only_in_the_native_detail() {
        const MARKER: &str = "private-sql-server-value";
        let error = server_error(245, format!("Conversion failed for value '{MARKER}'"));
        assert_eq!(error.diagnostic().unwrap().native_code(), Some(culprit_model::error::DatabaseCode::Number(245)));
        assert!(!format!("{error:?}").contains(MARKER));
        assert!(!serde_json::to_string(&error).unwrap().contains(MARKER));
        assert!(culprit_model::error::local_operation_error_detail(&error).unwrap().contains(MARKER));
    }

    #[test]
    fn duplicate_or_invalid_security_options_in_map_are_refused() {
        let base = || ConnectionSpec {
            engine: Some(culprit_mssql_portable::ID),
            host: "db.example.test".into(),
            user: Some("reader".into()),
            password: Some("pw".into()),
            auth: AuthKind::PASSWORD,
            ..Default::default()
        };

        for (label, entries) in [
            ("trust-conflict", vec![("TrustServerCertificate", "false"), ("trustServerCertificate", "true")]),
            ("trust-invalid", vec![("trustServerCertificate", "invalid")]),
            ("trust-empty", vec![("trustServerCertificate", "")]),
            ("ca-conflict", vec![("TrustServerCertificateCA", "/a.pem"), ("trustServerCertificateCA", "/b.pem")]),
            (
                "hostname-conflict",
                vec![("HostNameInCertificate", "good.example"), ("hostNameInCertificate", "evil.example")],
            ),
        ] {
            let mut s = base();
            s.options.insert("encrypt".into(), "true".into());
            for (k, v) in entries {
                s.options.insert(k.into(), v.into());
            }
            let Err(err) = build_config(&s) else { panic!("MSSQL connector must refuse {label}") };
            assert_eq!(err.code, ErrorCode::InvalidInput, "{label}");
        }

        let mut agreeing = base();
        agreeing.options.insert("encrypt".into(), "true".into());
        agreeing.options.insert("TrustServerCertificate".into(), "false".into());
        agreeing.options.insert("trustServerCertificate".into(), "FALSE".into());
        agreeing.options.insert("HostNameInCertificate".into(), "db.example".into());
        agreeing.options.insert("hostNameInCertificate".into(), "DB.EXAMPLE".into());
        assert!(build_config(&agreeing).is_ok());

        let mut undeclared = base();
        undeclared.options.insert("ColumnEncryptionSetting".into(), "CANARY_MS_CE".into());
        let Err(err) = build_config(&undeclared) else { panic!("MSSQL connector must refuse undeclared option") };
        assert_eq!(err.code, ErrorCode::InvalidInput);
        let serialized = serde_json::to_string(&err).unwrap();
        assert!(serialized.contains("ColumnEncryptionSetting"), "{serialized}");
        assert!(!serialized.contains("CANARY_MS_CE"), "{serialized}");
    }

    #[test]
    fn redirect_refusals_and_cross_cloud_suffix_checks_fail_closed_without_leaking_host() {
        // Cross-sovereign-cloud and lookalike Azure suffixes must be refused (even with read-only intent).
        for (origin, target) in [
            ("shop.database.windows.net:1433", "worker.database.usgovcloudapi.net"),
            ("shop.database.windows.net:1433", "worker.database.chinacloudapi.cn"),
            ("shop.database.windows.net:1433", "worker.sql.azuresynapse.net"),
            ("shop.database.windows.net:1433", "worker.datawarehouse.fabric.microsoft.com"),
            ("shop.database.usgovcloudapi.net:1433", "worker.database.windows.net"),
            ("shop.database.windows.net:1433", "database.windows.net.evil.example"),
            ("shop.database.windows.net:1433", "evildatabase.windows.net"),
            ("shop.database.windows.net:1433", ".database.windows.net"),
            ("shop.database.windows.net:1433", "database.windows.net"),
            ("shop.database.windows.net:1433", "shop..database.windows.net"),
            ("shop.database.windows.net:1433", "shop.database.windows.net.."),
        ] {
            for read_only in [false, true] {
                assert!(
                    !redirect_allowed(origin, target, read_only),
                    "must refuse redirect {origin} -> {target} (read_only={read_only})"
                );
            }
        }

        // Server-supplied host text must not appear anywhere on redirect refusal or second-hop errors.
        const CANARY_HOST: &str = "canary-redirect-host.evil.example";
        for error in [
            redirect_refused(),
            redirect_requires_readonly(),
            redirect_invalid_port(),
            redirect_invalid_target(),
            redirected_twice(),
            map_error(tiberius::error::Error::Routing { host: CANARY_HOST.into(), port: 11001 }),
        ] {
            assert_eq!(error.code, ErrorCode::ConnectionFailed);
            assert!(!error.message.contains(CANARY_HOST), "{error:?}");
            assert!(!format!("{error:?}").contains(CANARY_HOST), "{error:?}");
            assert!(!serde_json::to_string(&error).unwrap().contains(CANARY_HOST));
            assert!(
                culprit_model::error::local_operation_error_detail(&error)
                    .is_none_or(|detail| !detail.contains(CANARY_HOST)),
                "redirect error leaked server host into native detail"
            );
        }
    }

    #[tokio::test]
    async fn connect_redirect_enforces_one_hop_security_preservation_target_cert_and_refusal_rules() {
        use std::collections::VecDeque;

        fn assert_no_host_leak(error: &Error, host: &str) {
            assert!(!error.message.contains(host), "message leaked {host}: {error:?}");
            assert!(!format!("{error:?}").contains(host), "debug leaked {host}: {error:?}");
            assert!(!serde_json::to_string(error).unwrap().contains(host), "json leaked {host}: {error:?}");
            assert!(
                culprit_model::error::local_operation_error_detail(error).is_none_or(|d| !d.contains(host)),
                "native detail leaked {host}: {error:?}"
            );
        }

        // 1. Valid Azure SQL same-suffix redirect keeps strict TLS & extra CA and verifies cert against target host.
        let mut azure_spec = spec();
        azure_spec.host = "shop.database.windows.net".into();
        azure_spec.options.insert("encrypt".into(), "strict".into());
        azure_spec.options.insert("trustServerCertificateCA".into(), "/etc/custom-ca.pem".into());
        azure_spec.options.insert("hostNameInCertificate".into(), "shop.database.windows.net".into());
        let (azure_cfg, _, azure_policy) = build_config_in(&azure_spec, standalone_owner()).unwrap();
        let mut expected_routed_spec = azure_spec.copy_with_credentials();
        expected_routed_spec.host = "tr5.westeurope1-a.worker.database.windows.net".into();
        expected_routed_spec.port = Some(11001);
        expected_routed_spec
            .options
            .insert("hostNameInCertificate".into(), "tr5.westeurope1-a.worker.database.windows.net".into());
        let (expected_routed_cfg, _, _) = build_config_in(&expected_routed_spec, standalone_owner()).unwrap();
        let mut seen = Vec::new();
        let mut replies = VecDeque::from([
            Err(tiberius::error::Error::Routing {
                host: "tr5.westeurope1-a.worker.database.windows.net".into(),
                port: 11001,
            }),
            Ok("connected"),
        ]);
        let mut state = (&mut seen, &mut replies);
        let (connected, _) = connect_with_one_redirect(
            &azure_cfg,
            None,
            azure_policy,
            None,
            None,
            &mut state,
            |cfg, _, (seen, replies)| {
                seen.push((cfg.get_addr(), format!("{cfg:?}")));
                let reply = replies.pop_front().expect("unexpected extra dial");
                Box::pin(async move { Ok(reply) })
            },
        )
        .await
        .unwrap();
        assert_eq!(connected, "connected");
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1].0, "tr5.westeurope1-a.worker.database.windows.net:11001");
        assert_eq!(seen[1].1, format!("{expected_routed_cfg:?}"));
        assert!(seen[1].1.contains("bypass: false"), "routed config must not bypass cert verification: {}", seen[1].1);
        assert!(
            seen[1].1.contains("trust: TrustConfig { source: Native, extra_cas: [File("),
            "routed config must keep original CA: {}",
            seen[1].1
        );

        // 2. Second hop is refused without dialing a third endpoint and without leaking host text.
        let mut seen = Vec::new();
        let mut replies: VecDeque<tiberius::Result<&str>> = VecDeque::from([
            Err(tiberius::error::Error::Routing { host: "hop1.worker.database.windows.net".into(), port: 11001 }),
            Err(tiberius::error::Error::Routing { host: "hop2.worker.database.windows.net".into(), port: 11002 }),
        ]);
        let mut state = (&mut seen, &mut replies);
        let err = connect_with_one_redirect(
            &azure_cfg,
            None,
            azure_policy,
            None,
            None,
            &mut state,
            |cfg, _, (seen, replies)| {
                seen.push(cfg.get_addr());
                let reply = replies.pop_front().expect("second hop must not dial a third time");
                Box::pin(async move { Ok(reply) })
            },
        )
        .await
        .err()
        .expect("second hop must be refused");
        assert_eq!(seen.len(), 2);
        assert_eq!(err.message, t!("provider.mssql.error.redirected_twice"));
        assert_no_host_leak(&err, "hop1.worker.database.windows.net");
        assert_no_host_leak(&err, "hop2.worker.database.windows.net");

        // 3. Port 0 redirect is refused before dialing a second time.
        let mut seen = Vec::new();
        let mut replies: VecDeque<tiberius::Result<&str>> = VecDeque::from([Err(tiberius::error::Error::Routing {
            host: "hop0.worker.database.windows.net".into(),
            port: 0,
        })]);
        let mut state = (&mut seen, &mut replies);
        let err = connect_with_one_redirect(
            &azure_cfg,
            None,
            azure_policy,
            None,
            None,
            &mut state,
            |cfg, _, (seen, replies)| {
                seen.push(cfg.get_addr());
                let reply = replies.pop_front().expect("port 0 redirect must not dial");
                Box::pin(async move { Ok(reply) })
            },
        )
        .await
        .err()
        .expect("port 0 redirect must be refused");
        assert_eq!(seen.len(), 1);
        assert_eq!(err.message, t!("provider.mssql.connect.redirect_invalid_port"));
        assert_no_host_leak(&err, "hop0.worker.database.windows.net");

        // 4. Non-cloud origin without ReadOnly intent (and with ReadWrite) refuses redirect before dialing.
        for intent in [None, Some("ReadWrite"), Some("other")] {
            let mut onprem = spec();
            onprem.host = "sql01.corp.local".into();
            if let Some(value) = intent {
                onprem.options.insert("applicationIntent".into(), value.into());
            }
            let (cfg, _, policy) = build_config_in(&onprem, standalone_owner()).unwrap();
            assert!(!policy.read_only_intent, "{intent:?}");
            let mut seen = Vec::new();
            let mut replies: VecDeque<tiberius::Result<&str>> =
                VecDeque::from([Err(tiberius::error::Error::Routing { host: "sql02.corp.local".into(), port: 1433 })]);
            let mut state = (&mut seen, &mut replies);
            let err =
                connect_with_one_redirect(&cfg, None, policy, None, None, &mut state, |cfg, _, (seen, replies)| {
                    seen.push(cfg.get_addr());
                    let reply = replies.pop_front().expect("refused redirect must not dial");
                    Box::pin(async move { Ok(reply) })
                })
                .await
                .err()
                .expect("non-ReadOnly redirect must be refused");
            assert_eq!(seen.len(), 1, "{intent:?}");
            assert_eq!(err.message, t!("provider.mssql.connect.redirect_requires_readonly"), "{intent:?}");
            assert_no_host_leak(&err, "sql02.corp.local");
        }

        // 5. Non-cloud origin WITH ReadOnly intent admits one redirect hop and preserves TLS policy.
        let mut onprem_ro = spec();
        onprem_ro.host = "sql01.corp.local".into();
        onprem_ro.options.insert("applicationIntent".into(), "ReadOnly".into());
        onprem_ro.options.insert("encrypt".into(), "strict".into());
        let (cfg, _, policy) = build_config_in(&onprem_ro, standalone_owner()).unwrap();
        assert!(policy.read_only_intent);
        let mut expected_onprem_routed = onprem_ro.copy_with_credentials();
        expected_onprem_routed.host = "sql02.corp.local".into();
        expected_onprem_routed.port = Some(1434);
        let (expected_onprem_cfg, _, _) = build_config_in(&expected_onprem_routed, standalone_owner()).unwrap();
        let mut seen = Vec::new();
        let mut replies: VecDeque<tiberius::Result<&str>> = VecDeque::from([
            Err(tiberius::error::Error::Routing { host: "sql02.corp.local".into(), port: 1434 }),
            Ok("ro-connected"),
        ]);
        let mut state = (&mut seen, &mut replies);
        let (connected, _) =
            connect_with_one_redirect(&cfg, None, policy, None, None, &mut state, |cfg, _, (seen, replies)| {
                seen.push((cfg.get_addr(), format!("{cfg:?}")));
                let reply = replies.pop_front().expect("unexpected extra dial");
                Box::pin(async move { Ok(reply) })
            })
            .await
            .unwrap();
        assert_eq!(connected, "ro-connected");
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1].0, "sql02.corp.local:1434");
        assert_eq!(seen[1].1, format!("{expected_onprem_cfg:?}"));
        assert!(seen[1].1.contains("bypass: false"), "{}", seen[1].1);
    }

    #[tokio::test]
    async fn direct_readonly_redirects_refuse_forbidden_addresses_and_normalize_target_host() {
        use std::collections::VecDeque;

        let mut onprem_ro = spec();
        onprem_ro.host = "sql01.corp.local".into();
        onprem_ro.options.insert("applicationIntent".into(), "ReadOnly".into());
        onprem_ro.options.insert("encrypt".into(), "strict".into());
        onprem_ro.options.insert("hostNameInCertificate".into(), "sql01.corp.local".into());
        let (cfg, _, policy) = build_config_in(&onprem_ro, standalone_owner()).unwrap();
        assert!(policy.read_only_intent);
        assert!(policy.explicit_hostname_in_cert);

        // R44a-H1 & R44a-M1: every forbidden address and trailing-dot hostname is refused on the direct path
        // without dialing a second time and without echoing server-supplied host text.
        for forbidden in [
            "169.254.169.254",
            "127.0.0.1",
            "0.0.0.0",
            "0.1.2.3",
            "::1",
            "[::1]",
            "fe80::1",
            "febf::1",
            "fe80::1%eth0",
            "::ffff:169.254.169.254",
            "::ffff:7f00:1",
            "::ffff:0.1.2.3",
            "::127.0.0.1",
            "::0.1.2.3",
            "localhost",
            "sub.localhost",
            "sub.localhost.",
            "localhost.",
            "127.1",
            "2130706433",
            "0x7f000001",
            "0X7F000001",
            "0177.0.0.1",
            "sql02.corp.local.",
        ] {
            let mut seen = Vec::new();
            let mut replies: VecDeque<tiberius::Result<&str>> =
                VecDeque::from([Err(tiberius::error::Error::Routing { host: forbidden.into(), port: 1434 })]);
            let mut state = (&mut seen, &mut replies);
            let err =
                connect_with_one_redirect(&cfg, None, policy, None, None, &mut state, |cfg, _, (seen, replies)| {
                    seen.push(cfg.get_addr());
                    let reply = replies.pop_front().expect("forbidden redirect must never dial");
                    Box::pin(async move { Ok(reply) })
                })
                .await
                .err()
                .unwrap_or_else(|| panic!("direct ReadOnly redirect to {forbidden} must be refused"));
            assert_eq!(seen.len(), 1, "{forbidden}: must refuse before second dial");
            assert_eq!(err.message, t!("provider.mssql.connect.redirect_invalid_target"), "{forbidden}");
            assert!(!err.message.contains(forbidden), "{forbidden}: leaked in message");
            assert!(!format!("{err:?}").contains(forbidden), "{forbidden}: leaked in debug");
        }

        // R44a-M1: bracketed non-forbidden IPv6 target is normalized (brackets stripped) before driver/cert config.
        let mut expected_ipv6 = onprem_ro.copy_with_credentials();
        expected_ipv6.host = "2001:db8::1".into();
        expected_ipv6.port = Some(1434);
        expected_ipv6.options.insert("hostNameInCertificate".into(), "2001:db8::1".into());
        let (expected_ipv6_cfg, _, _) = build_config_in(&expected_ipv6, standalone_owner()).unwrap();
        let mut seen = Vec::new();
        let mut replies: VecDeque<tiberius::Result<&str>> = VecDeque::from([
            Err(tiberius::error::Error::Routing { host: "[2001:db8::1]".into(), port: 1434 }),
            Ok("ipv6-ro-connected"),
        ]);
        let mut state = (&mut seen, &mut replies);
        let (connected, _) =
            connect_with_one_redirect(&cfg, None, policy, None, None, &mut state, |cfg, _, (seen, replies)| {
                seen.push((cfg.get_addr(), format!("{cfg:?}")));
                let reply = replies.pop_front().expect("unexpected extra dial");
                Box::pin(async move { Ok(reply) })
            })
            .await
            .unwrap();
        assert_eq!(connected, "ipv6-ro-connected");
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1].1, format!("{expected_ipv6_cfg:?}"));

        // R45b-L1: bracketed IPv6 redirect without explicit hostNameInCertificate still strips brackets on routed host.
        let mut onprem_no_hnic = spec();
        onprem_no_hnic.host = "sql01.corp.local".into();
        onprem_no_hnic.options.insert("applicationIntent".into(), "ReadOnly".into());
        onprem_no_hnic.options.insert("encrypt".into(), "true".into());
        let (cfg_no_hnic, _, policy_no_hnic) = build_config_in(&onprem_no_hnic, standalone_owner()).unwrap();
        assert!(!policy_no_hnic.explicit_hostname_in_cert);
        let mut expected_no_hnic = onprem_no_hnic.copy_with_credentials();
        expected_no_hnic.host = "2001:db8::1".into();
        expected_no_hnic.port = Some(1434);
        let (expected_no_hnic_cfg, _, _) = build_config_in(&expected_no_hnic, standalone_owner()).unwrap();
        let mut seen = Vec::new();
        let mut replies: VecDeque<tiberius::Result<&str>> = VecDeque::from([
            Err(tiberius::error::Error::Routing { host: "[2001:db8::1]".into(), port: 1434 }),
            Ok("ipv6-no-hnic-connected"),
        ]);
        let mut state = (&mut seen, &mut replies);
        let (connected, _) = connect_with_one_redirect(
            &cfg_no_hnic,
            None,
            policy_no_hnic,
            None,
            None,
            &mut state,
            |cfg, _, (seen, replies)| {
                seen.push((cfg.get_addr(), format!("{cfg:?}")));
                let reply = replies.pop_front().expect("unexpected extra dial");
                Box::pin(async move { Ok(reply) })
            },
        )
        .await
        .unwrap();
        assert_eq!(connected, "ipv6-no-hnic-connected");
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1].1, format!("{expected_no_hnic_cfg:?}"));

        // R45b-L1 positive control: user-configured 127.0.0.1 and localhost without redirect stay allowed.
        for local_host in ["127.0.0.1", "localhost"] {
            let mut local_spec = spec();
            local_spec.host = local_host.into();
            let (local_cfg, _, local_policy) = build_config_in(&local_spec, standalone_owner()).unwrap();
            let mut seen = Vec::new();
            let mut replies: VecDeque<tiberius::Result<&str>> = VecDeque::from([Ok("local-ok")]);
            let mut state = (&mut seen, &mut replies);
            let (connected, _) = connect_with_one_redirect(
                &local_cfg,
                None,
                local_policy,
                None,
                None,
                &mut state,
                |cfg, _, (seen, replies)| {
                    seen.push(cfg.get_addr());
                    let reply = replies.pop_front().expect("unexpected extra dial");
                    Box::pin(async move { Ok(reply) })
                },
            )
            .await
            .unwrap();
            assert_eq!(connected, "local-ok", "configured {local_host} without redirect must stay allowed");
            assert_eq!(seen.len(), 1);
        }
    }
}
