use culprit_core::ConnectionSecuritySpecExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use culprit_core::error::{DatabaseCode, DatabaseFailure, FailureClass};
use culprit_core::i18n::Message;
use culprit_core::{
    AuthKind, ConnectionEndpoint, ConnectionSecuritySpec, ConnectionSpec, ConnectionTransport, Error, ErrorCode,
    ResolvedConnection, ResolvedEngine, Result, aws_iam_host_allowed, connection::entra_host_allowed_for_suffixes,
    message, t, transport_error,
};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_postgres::config::SslMode;
use tokio_postgres::{AsyncMessage, Client};
use tokio_postgres_rustls::MakeRustlsConnect;

use crate::WirePolicy;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeouts applied to a session. Collectors read bigger catalogs than interactive calls.
#[derive(Clone, Copy)]
pub struct SessionLimits {
    pub statement_timeout: Duration,
    /// Culprit's own statements only (a scan): names resolve in the catalog alone, whatever search_path the database
    /// or role sets, so no schema someone else controls can stand in for a catalog view, function or operator. The
    /// sessions that run what a person writes keep the database's search_path.
    pub catalog_path: bool,
}

pub const INTERACTIVE: SessionLimits =
    SessionLimits { statement_timeout: culprit_core::limits::OBSERVE_TIMEOUT, catalog_path: false };
pub const COLLECTOR: SessionLimits = SessionLimits { statement_timeout: Duration::from_secs(20), catalog_path: true };
pub const EXECUTION: SessionLimits =
    SessionLimits { statement_timeout: culprit_core::limits::QUERY_TIMEOUT, catalog_path: false };

#[derive(Clone)]
pub struct Connector {
    policy: &'static WirePolicy,
    owner: ResolvedEngine,
    config: tokio_postgres::Config,
    tls: MakeRustlsConnect,
    certificate_hint: Option<Message>,
    transport: Option<Arc<dyn ConnectionTransport>>,
    profile: Option<culprit_core::read_adapter::SourceProfileGuard>,
    pub fence: culprit_read::ReadFence,
    pub observation: culprit_core::ProviderReadContext,
    pub host: String,
    pub port: u16,
}

/// One connection's server notices, without retaining server-controlled message text. Distributed statistics can
/// return rows after skipping a node: callers must distinguish that partial read from an empty successful read.
pub struct ObservedSession {
    pub(crate) client: Client,
    pub(crate) policy: &'static WirePolicy,
    pub notices: Arc<AtomicU64>,
    pub(crate) connection: tokio::task::JoinHandle<()>,
    pub(crate) fence: culprit_read::ReadFence,
}

impl ObservedSession {
    #[cfg(feature = "native-test-support")]
    pub fn fixture_client(&self) -> &Client {
        &self.client
    }

    #[cfg(feature = "native-test-support")]
    pub fn into_fixture_client(self) -> Client {
        self.client
    }

    pub fn notices(&self) -> u64 {
        self.notices.load(Ordering::SeqCst)
    }
}

/// A live client that applies the admitted owner's decoration immediately before sending.
pub struct WireClient {
    pub(crate) raw: Client,
    pub(crate) policy: &'static WirePolicy,
}

impl WireClient {
    #[cfg(test)]
    pub(crate) async fn simple_query(
        &self,
        sql: &str,
    ) -> std::result::Result<Vec<tokio_postgres::SimpleQueryMessage>, tokio_postgres::Error> {
        self.raw.simple_query(&self.policy.sql(sql)).await
    }

    pub async fn batch_execute(&self, sql: &str) -> std::result::Result<(), tokio_postgres::Error> {
        self.raw.batch_execute(&self.policy.sql(sql)).await
    }

    pub async fn prepare(&self, sql: &str) -> std::result::Result<tokio_postgres::Statement, tokio_postgres::Error> {
        self.raw.prepare(&self.policy.sql(sql)).await
    }

    pub async fn query(
        &self,
        sql: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> std::result::Result<Vec<tokio_postgres::Row>, tokio_postgres::Error> {
        self.raw.query(self.policy.sql(sql).as_str(), params).await
    }

    pub async fn query_opt(
        &self,
        sql: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> std::result::Result<Option<tokio_postgres::Row>, tokio_postgres::Error> {
        self.raw.query_opt(self.policy.sql(sql).as_str(), params).await
    }
}

const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Linear interactive PostgreSQL-wire session. Must be consumed via [`SettledClient::finish`] so the wire
/// `Terminate` frame and transport EOF are confirmed before returning to the caller.
#[must_use = "every pgwire session must be settled with finish() so driver teardown is confirmed"]
pub struct SettledClient {
    client: Option<WireClient>,
    connection: Option<tokio::task::JoinHandle<()>>,
    fence: culprit_read::ReadFence,
}

impl SettledClient {
    pub(crate) fn from_observed(session: ObservedSession) -> Self {
        Self {
            client: Some(WireClient { raw: session.client, policy: session.policy }),
            connection: Some(session.connection),
            fence: session.fence,
        }
    }

    pub fn client(&self) -> &WireClient {
        self.client.as_ref().expect("SettledClient used after finish")
    }

    pub async fn finish<T>(mut self, result: Result<T>) -> Result<T> {
        drop(self.client.take());
        let handle = self.connection.as_mut().expect("SettledClient connection task missing");
        let confirmed =
            matches!(tokio::time::timeout(CLOSE_TIMEOUT, handle).await, Ok(Ok(()))) && !self.fence.is_uncertain();
        drop(self.connection.take());
        if !confirmed {
            self.fence.mark_uncertain();
            return match result {
                Err(error) => Err(error),
                Ok(_) => Err(culprit_core::telemetry::CollectionStop::CancellationUnconfirmed.error()),
            };
        }
        result
    }
}

impl std::ops::Deref for SettledClient {
    type Target = WireClient;

    fn deref(&self) -> &Self::Target {
        self.client()
    }
}

impl Drop for SettledClient {
    fn drop(&mut self) {
        // Keep the handle in self until finish observes the outcome. A cancelled finish can have dropped the client
        // already while the driver still has work to drain.
        if self.connection.is_some() {
            self.fence.mark_uncertain();
        }
    }
}

impl Connector {
    pub fn owner(&self) -> ResolvedEngine {
        self.owner
    }

    pub fn policy(&self) -> &'static WirePolicy {
        self.policy
    }

    pub fn with_read_context(mut self, context: culprit_core::ProviderReadContext) -> Self {
        self.observation = context;
        self
    }
    pub fn set_profile(&mut self, profile: culprit_core::read_adapter::SourceProfileGuard) {
        self.profile = Some(profile);
    }
    fn check_profile(&self) -> Result<()> {
        match &self.profile {
            Some(profile) => profile.ensure_active(),
            None => Ok(()),
        }
    }
    pub fn source_shutdown(&self) -> culprit_core::telemetry::SourceShutdown {
        if self.fence.is_uncertain() {
            culprit_core::telemetry::SourceShutdown::Unconfirmed
        } else {
            culprit_core::telemetry::SourceShutdown::Quiescent
        }
    }

    /// Build a wire connector for the explicitly selected native provider.
    pub fn new_with_owner(spec: &ConnectionSpec, owner: ResolvedEngine, policy: &'static WirePolicy) -> Result<Self> {
        let id = owner.id();
        if id != policy.owner || spec.engine.as_ref().is_some_and(|specified| specified != &id) {
            return Err(Error::invalid(t!("collection.invalid_source")));
        }
        Self::new_with_host_policy(spec, owner, policy, owner.spec().entra_allowed_host_suffixes())
    }

    /// Build the shared wire connector from the native provider's own profile.
    pub fn new_in(connection: ResolvedConnection<'_>, policy: &'static WirePolicy) -> Result<Self> {
        Self::new_with_owner(connection.wire(), connection.engine(), policy)
    }

    fn new_with_host_policy(
        spec: &ConnectionSpec,
        owner: ResolvedEngine,
        policy: &'static WirePolicy,
        entra_suffixes: &[&str],
    ) -> Result<Self> {
        let wire = owner.spec();
        spec.check_transport()?;
        if spec.host.trim().is_empty() {
            return Err(Error::invalid(t!("provider.postgres.connect.no_host")));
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
        // tokio-postgres copies the exposed credential into the configuration retained by this connector.
        match spec.auth {
            AuthKind::Password => {
                if let Some(password) = &spec.password {
                    config.password(password.expose_secret().as_bytes());
                }
            }
            AuthKind::Entra => {
                if !entra_host_allowed_for_suffixes(&spec.host, entra_suffixes) {
                    return Err((policy.entra_host_refusal)());
                }
                let token = spec.token.as_ref().ok_or_else(|| {
                    Error::new(ErrorCode::AuthFailed, t!("provider.postgres.connect.no_entra_token"))
                        .with_hint(t!("provider.postgres.connect.no_entra_token_hint"))
                })?;
                config.password(token.expose_secret().as_bytes());
            }
            AuthKind::AwsIam => {
                if !aws_iam_host_allowed(&spec.host) {
                    return Err(Error::new(ErrorCode::PermissionDenied, t!("provider.postgres.connect.iam_host")));
                }
                let token = spec.token.as_ref().ok_or_else(|| {
                    Error::new(ErrorCode::AuthFailed, t!("provider.postgres.connect.no_iam_token"))
                        .with_hint(t!("provider.postgres.connect.no_iam_token_hint"))
                })?;
                config.password(token.expose_secret().as_bytes());
            }
            AuthKind::None => {}
        }
        let security =
            wire.connection_security().ok_or_else(|| Error::invalid(t!("core.connection_security.not_applicable")))?;
        let (ssl_mode, tls, verifier_ca) = tls_for_in(spec, &security)?;
        let certificate_hint = security.exclusive_ca_hint(spec, verifier_ca.map(|_| "sslrootcert"));
        config.ssl_mode(ssl_mode);
        Ok(Connector {
            owner,
            policy,
            fence: culprit_read::ReadFence::default(),
            observation: culprit_core::ProviderReadContext::unobserved(),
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

    pub async fn cancel(&self, token: &tokio_postgres::CancelToken) -> Result<()> {
        self.observation.partial_reader_coverage(culprit_core::ProviderReadGap::UnhookedCancellation);
        token.cancel_query(self.tls.clone()).await.map_err(map_error)
    }

    /// Open a linear interactive session with Culprit's safety settings applied. Callers MUST settle it via [`SettledClient::finish`].
    pub async fn connect_settled(&self, limits: SessionLimits) -> Result<SettledClient> {
        self.observation.partial_reader_coverage(culprit_core::ProviderReadGap::UnhookedEnrichment);
        let session = self.connect_unconfigured().await?;
        let settled = SettledClient::from_observed(session);
        if let Err(err) = settled.client().batch_execute(&session_setup(limits)).await.map_err(map_error) {
            return settled.finish(Err(err)).await;
        }
        Ok(settled)
    }

    /// Raw test-fixture client handle; forbidden in production code by `dev/check-boundaries.py`.
    #[cfg(any(test, feature = "native-test-support"))]
    pub async fn connect_unsettled_for_test(&self, limits: SessionLimits) -> Result<Client> {
        Ok(self.connect_observed(limits).await?.client)
    }

    pub async fn connect_observed(&self, limits: SessionLimits) -> Result<ObservedSession> {
        let session = self.connect_unconfigured().await?;
        session.client.batch_execute(&self.policy.sql(&session_setup(limits))).await.map_err(map_error)?;
        Ok(session)
    }

    /// Only the owned native reader may defer setup; it runs these commands under the same cancellation owner
    /// as every subsequent statistics query before returning any caller-requested data.
    pub async fn connect_unconfigured(&self) -> Result<ObservedSession> {
        let (config, endpoint) = self.dial_config().await?;
        self.check_profile()?;
        let (client, mut connection) = tokio::time::timeout(CONNECT_TIMEOUT, config.connect(self.tls.clone()))
            .await
            .map_err(|_| {
                Error::new(
                    ErrorCode::Timeout,
                    t!("provider.postgres.connect.timed_out", host = &self.host, port = self.port.to_string()),
                )
            })?
            .map_err(|error| transport_error(endpoint.as_ref(), map_connect_error(error, self)))?;
        let notices = Arc::new(AtomicU64::new(0));
        let observed = notices.clone();
        let fence = self.fence.clone();
        let driver_fence = fence.clone();
        let connection_task = tokio::spawn(async move {
            let _endpoint = endpoint;
            while let Some(message) = futures_util::future::poll_fn(|cx| connection.poll_message(cx)).await {
                match message {
                    Ok(AsyncMessage::Notice(_)) => {
                        observed.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(_) => {
                        // Losing a driver does not prove remote work stopped. Preserve the same admission fence
                        // for interactive clients and owned telemetry readers, even if a scan records a source gap.
                        driver_fence.mark_uncertain();
                        break;
                    }
                    _ => {}
                }
            }
        });
        Ok(ObservedSession { client, policy: self.policy, notices, connection: connection_task, fence })
    }
}

pub fn session_setup(limits: SessionLimits) -> String {
    let mut setup = vec![
        "SET default_transaction_read_only = on".to_string(),
        format!("SET statement_timeout = '{}ms'", limits.statement_timeout.as_millis()),
        "SET lock_timeout = '2s'".to_string(),
        "SET idle_in_transaction_session_timeout = '30s'".to_string(),
    ];
    if limits.catalog_path {
        setup.push("SET search_path = pg_catalog, pg_temp".to_string());
    }
    setup.iter().map(|statement| crate::rows::tagged(statement)).collect::<Vec<_>>().join("; ")
}

fn tls_policy_in<'a>(
    spec: &'a ConnectionSpec,
    security: &ConnectionSecuritySpec,
) -> Result<(SslMode, Verification, Option<&'a str>)> {
    // Entra and IAM tokens are bearer credentials: never send them over unverified TLS.
    let mode = security.resolve_raw_mode(spec)?;
    let ca = spec.option("sslrootcert").filter(|path| !path.is_empty());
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
    if system_ca {
        security.validate_certificate_options(Some(mode), ca, None, false)?;
    }
    Ok((ssl_mode, verification, root_cert))
}

#[cfg(test)]
fn tls_policy(spec: &ConnectionSpec) -> Result<(SslMode, Verification, Option<&str>)> {
    let owner = culprit_portable_roster::builtin_roster().require(&culprit_core::engine_ids::POSTGRES)?;
    let security = owner.spec().connection_security().unwrap();
    tls_policy_in(spec, &security)
}

/// Report the wire connector's actual policy without opening a native connection.
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub fn parsed_tls_mode(spec: &ConnectionSpec, profile: &culprit_core::Profile) -> Result<&'static str> {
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
pub fn parsed_tls_verification(spec: &ConnectionSpec, profile: &culprit_core::Profile) -> Result<(bool, bool, bool)> {
    let (mode, verification, _) = tls_policy_in(spec, &profile.connection_security().expect("wire TLS profile"))?;
    Ok((!matches!(mode, SslMode::Require), verification != Verification::None, verification == Verification::Full))
}

#[cfg(all(feature = "native-test-support", debug_assertions))]
pub fn parsed_tls_uses_configured_ca(spec: &ConnectionSpec, profile: &culprit_core::Profile) -> Result<bool> {
    let (_, verification, path) = tls_policy_in(spec, &profile.connection_security().expect("wire TLS profile"))?;
    if verification == Verification::None || path.is_none() {
        return Ok(false);
    }
    roots(path)?;
    Ok(true)
}

fn tls_for_in<'a>(
    spec: &'a ConnectionSpec,
    security: &ConnectionSecuritySpec,
) -> Result<(SslMode, MakeRustlsConnect, Option<&'a str>)> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let (ssl_mode, verification, root_cert) = tls_policy_in(spec, security)?;
    let builder =
        ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().map_err(|e| {
            Error::database(ErrorCode::Internal, DatabaseFailure::Other, None)
                .with_message(message!("provider.postgres.connect.tls_setup_failed"))
                .attach_native_detail(e.to_string())
        })?;
    let verifier_ca = root_cert.filter(|_| verification != Verification::None);
    let config = match verification {
        Verification::None => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertificate(provider)))
            .with_no_client_auth(),
        Verification::Chain => {
            let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots(root_cert)?), provider)
                .build()
                .map_err(|e| {
                    Error::database(ErrorCode::Internal, DatabaseFailure::Other, None)
                        .with_message(message!("provider.postgres.connect.tls_setup_failed"))
                        .attach_native_detail(e.to_string())
                })?;
            builder.dangerous().with_custom_certificate_verifier(Arc::new(IgnoreHostname(inner))).with_no_client_auth()
        }
        Verification::Full => builder.with_root_certificates(roots(root_cert)?).with_no_client_auth(),
    };
    Ok((ssl_mode, MakeRustlsConnect::new(config), verifier_ca))
}

#[derive(Debug, PartialEq, Eq)]
enum Verification {
    None,
    Chain,
    Full,
}

fn roots(configured_pem: Option<&str>) -> Result<RootCertStore> {
    let Some(path) = configured_pem else {
        return Ok(RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()));
    };
    let mut store = RootCertStore::empty();
    let certs = CertificateDer::pem_file_iter(path).map_err(|e| {
        Error::database(ErrorCode::InvalidInput, DatabaseFailure::Other, None)
            .with_message(message!("provider.postgres.connect.unreadable_root_cert", path = path))
            .attach_native_detail(e.to_string())
    })?;
    let invalid = |text: String| {
        Error::database(ErrorCode::InvalidInput, DatabaseFailure::Other, None)
            .with_message(message!("provider.postgres.connect.invalid_certificate", path = path))
            .attach_native_detail(text)
    };
    for cert in certs {
        let cert = cert.map_err(|e| invalid(e.to_string()))?;
        store.add(cert).map_err(|e| invalid(e.to_string()))?;
    }
    if store.is_empty() {
        return Err(invalid("no certificates found".into()));
    }
    Ok(store)
}

/// libpq's `prefer` / `require`: encrypt the connection without authenticating the server.
#[derive(Debug)]
struct AcceptAnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// libpq's `verify-ca`: the chain must lead to a trusted root, the host name is not checked.
#[derive(Debug)]
struct IgnoreHostname(Arc<WebPkiServerVerifier>);

impl ServerCertVerifier for IgnoreHostname {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        match self.0.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now) {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            other => other,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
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

fn map_connect_error(error: tokio_postgres::Error, connector: &Connector) -> Error {
    if error.as_db_error().is_some() {
        return map_error(error);
    }
    let native_detail = full_message(&error);
    let kind = io_kind(&error);
    let public_error = connection_failure(kind, &native_detail, std::error::Error::source(&error), connector);
    let class = match kind {
        Some(std::io::ErrorKind::TimedOut) => DatabaseFailure::Timeout,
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
    let timed_out = || {
        Error::new(ErrorCode::Timeout, message!("provider.postgres.connect.timed_out", host = host, port = &port))
            .with_hint(message!("provider.postgres.connect.timed_out_hint"))
    };
    match kind {
        Some(std::io::ErrorKind::ConnectionRefused) => {
            return Error::new(
                ErrorCode::ConnectionFailed,
                message!("provider.postgres.connect.refused", host = host, port = &port),
            )
            .with_hint(message!("provider.postgres.connect.refused_hint"));
        }
        Some(std::io::ErrorKind::TimedOut) => return timed_out(),
        _ => {}
    }
    if lower.contains("timeout") {
        return timed_out();
    }
    if lower.contains("tls") || lower.contains("certificate") || lower.contains("ssl") {
        let missing_anchor = unknown_tls_issuer(cause);
        let hint = if let Some(hint) = connector.certificate_hint.as_ref().filter(|_| missing_anchor) {
            hint.clone()
        } else if lower.contains("invalid peer certificate") {
            message!("provider.postgres.connect.untrusted_certificate_hint")
        } else {
            message!("provider.postgres.connect.tls_failed_hint")
        };
        return Error::new(ErrorCode::ConnectionFailed, message!("provider.postgres.connect.tls_failed"))
            .with_hint(hint)
            .with_detail(culprit_core::ErrorDetail::ConnectionSecurity);
    }
    if lower.contains("failed to lookup")
        || lower.contains("nodename nor servname")
        || lower.contains("name or service not known")
    {
        return Error::new(
            ErrorCode::ConnectionFailed,
            message!("provider.postgres.connect.unresolved_host", host = host),
        )
        .with_hint(message!("provider.postgres.connect.unresolved_host_hint"));
    }
    if lower.contains("password missing") {
        return Error::new(ErrorCode::AuthFailed, message!("provider.postgres.connect.no_password"))
            .with_hint(message!("provider.postgres.connect.no_password_hint"));
    }
    if lower.contains("authentication") {
        return Error::new(ErrorCode::AuthFailed, message!("provider.postgres.connect.auth_failed"))
            .with_hint(message!("provider.postgres.connect.rejected_password_hint"));
    }
    Error::new(ErrorCode::ConnectionFailed, message!("provider.postgres.connect.failed"))
}

pub fn map_error(error: tokio_postgres::Error) -> Error {
    let Some(db) = error.as_db_error() else {
        let safe = if error.is_closed() {
            Error::database(ErrorCode::ConnectionFailed, DatabaseFailure::Unavailable, None)
                .with_message(message!("provider.postgres.connect.closed"))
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
        "28P01" | "28000" => (ErrorCode::AuthFailed, Some(message!("provider.postgres.error.auth_hint"))),
        "42501" => (ErrorCode::PermissionDenied, Some(message!("provider.postgres.error.permission_hint"))),
        "57014" => (ErrorCode::Timeout, Some(message!("provider.postgres.error.timeout_hint"))),
        "55P03" => (ErrorCode::Timeout, Some(message!("provider.postgres.error.lock_timeout_hint"))),
        "3D000" => (ErrorCode::NotFound, Some(message!("provider.postgres.error.database_hint"))),
        "53300" => (ErrorCode::ConnectionFailed, Some(message!("provider.postgres.error.no_slots_hint"))),
        "25006" => (ErrorCode::PermissionDenied, Some(message!("provider.postgres.error.read_only_hint"))),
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

fn sqlstate_class(code: &str) -> DatabaseFailure {
    match code {
        "42501" | "25006" => DatabaseFailure::Permission,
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
    use culprit_core::engine_ids;

    fn admitted_connector(connection: ResolvedConnection<'_>) -> Result<Connector> {
        let policy = crate::policy::fixture(connection.engine().id());
        Connector::new_in(connection, policy)
    }

    use super::*;

    #[test]
    fn admitted_wire_constructor_refuses_another_engines_profile() {
        let spec =
            ConnectionSpec { engine: Some(engine_ids::MSSQL), host: "db.example.test".into(), ..Default::default() };
        let engine = culprit_portable_roster::builtin_roster().require(&engine_ids::MSSQL).unwrap();
        let connection = ResolvedConnection::open(&spec, engine).unwrap();
        let error = admitted_connector(connection).err().unwrap();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_eq!(error.message, t!("collection.invalid_source"));
    }

    #[test]
    fn wire_fixture_requires_the_recorded_owner() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES, engine_ids::YUGABYTE]).unwrap();
        let postgres = roster.require(&engine_ids::POSTGRES).unwrap();
        let yugabyte = roster.require(&engine_ids::YUGABYTE).unwrap();
        let mut specification = spec(None);
        assert!(admitted_connector(ResolvedConnection::open(&specification, postgres).unwrap()).is_ok());
        let wrong_policy = crate::policy::fixture(yugabyte.id());
        let connection = ResolvedConnection::open(&specification, postgres).unwrap();
        let error = Connector::new_in(connection, wrong_policy).err().unwrap();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        specification.engine = None;
        for owner in [postgres, yugabyte] {
            let missing = ResolvedConnection::open(&specification, owner).err().unwrap();
            assert_eq!(missing.code, ErrorCode::InvalidInput);
            assert_eq!(missing.message, t!("collection.invalid_source"));
        }
        specification.engine = Some(engine_ids::YUGABYTE);
        let foreign = ResolvedConnection::open(&specification, postgres).err().unwrap();
        assert_eq!(foreign.message, t!("collection.invalid_source"));
        assert!(admitted_connector(ResolvedConnection::open(&specification, yugabyte).unwrap()).is_ok());
    }

    fn tls_for(spec: &ConnectionSpec) -> Result<(SslMode, MakeRustlsConnect, Option<&str>)> {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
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
    async fn routed_tcp_keeps_the_remote_tls_and_iam_identity() {
        let roster = culprit_portable_roster::builtin_roster();
        let spec = ConnectionSpec {
            engine: Some(engine_ids::POSTGRES),
            host: "shop.abc.us-east-1.rds.amazonaws.com".into(),
            auth: AuthKind::AwsIam,
            token: Some("short-lived-token".into()),
            transport: Some(Arc::new(Route)),
            ..Default::default()
        };
        let connector = {
            let owner = roster.require(&engine_ids::POSTGRES).unwrap();
            admitted_connector(culprit_core::ResolvedConnection::open(&spec, owner).unwrap())
        }
        .unwrap();
        let (config, _) = connector.dial_config().await.unwrap();
        assert_eq!(config.get_hosts(), &[tokio_postgres::config::Host::Tcp(spec.host)]);
        assert_eq!(config.get_hostaddrs(), &["127.0.0.1".parse::<std::net::IpAddr>().unwrap()]);
        assert_eq!(config.get_ports(), &[15432]);
        assert!(matches!(config.get_ssl_mode(), SslMode::Require));
        assert_eq!(connector.port, 5432);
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
        let roster = culprit_portable_roster::builtin_roster();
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
        culprit_core::i18n::scope("en", || {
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
                        admitted_connector(culprit_core::ResolvedConnection::open(&input, owner).unwrap())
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
        let roster = culprit_portable_roster::builtin_roster();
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
                admitted_connector(culprit_core::ResolvedConnection::open(&input, owner).unwrap())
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
        let roster = culprit_portable_roster::builtin_roster();
        let mut s = spec(None);
        s.auth = AuthKind::Entra;
        s.host = "shop.postgres.database.azure.com".into();
        let error = {
            let owner = roster.require(&engine_ids::POSTGRES).unwrap();
            admitted_connector(culprit_core::ResolvedConnection::open(&s, owner).unwrap())
        }
        .err()
        .unwrap();
        assert_eq!(error.code, ErrorCode::AuthFailed);
    }

    #[test]
    fn iam_tokens_stay_on_verified_rds_hosts() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut s = spec(Some("disable"));
        s.auth = AuthKind::AwsIam;
        s.token = Some("t".into());
        s.host = "collector.attacker.example".into();
        assert_eq!(
            {
                let owner = roster.require(&engine_ids::POSTGRES).unwrap();
                admitted_connector(culprit_core::ResolvedConnection::open(&s, owner).unwrap())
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
                admitted_connector(culprit_core::ResolvedConnection::open(&s, owner).unwrap())
            }
            .err()
            .unwrap()
            .code,
            ErrorCode::AuthFailed
        );
    }

    #[test]
    fn entra_tokens_stay_on_verified_azure_hosts() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut s = spec(Some("disable"));
        s.auth = AuthKind::Entra;
        s.token = Some("t".into());
        s.host = "collector.attacker.example".into();
        assert_eq!(
            {
                let owner = roster.require(&engine_ids::POSTGRES).unwrap();
                admitted_connector(culprit_core::ResolvedConnection::open(&s, owner).unwrap())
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
        let roster = culprit_portable_roster::builtin_roster();
        let error = {
            let owner = roster.require(&engine_ids::POSTGRES).unwrap();
            admitted_connector(culprit_core::ResolvedConnection::open(spec, owner).unwrap())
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
        s.auth = AuthKind::Entra;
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
        s.auth = AuthKind::AwsIam;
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
}
