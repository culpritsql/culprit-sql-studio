//! Microsoft Entra ID tokens, so no database secret is ever stored. The Azure CLI's signed-in account first; when the CLI
//! is missing or signed out, a device-code sign-in (OAuth 2.0 device authorization grant) as a public client. Access tokens
//! stay in memory; the refresh token goes to the secret store (the OS keychain) and is replaced every time it is used.

use culprit_model::Secret;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

use base64::Engine as _;
use culprit_model::{Engine, Error, ErrorCode, Result, authentication_endpoint::entra_host_allowed_for_suffixes, t};
use serde_json::Value;

use crate::interactive_http::{self as http, OAuthStatus, Reply};
use crate::{Clock, Moment};
use culprit_model::error::{FailureClass, HttpFailure};

type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
use culprit_auth::{
    AuthenticationInput, AuthenticationOptions, CommandRunner, DeviceCodePrompt, SecretStore, SignInEvent,
    SignInHandler,
};

const LOGIN_HOST: &str = "https://login.microsoftonline.com";
/// The Azure CLI's public client id: the default Azure.Identity's `DeviceCodeCredential` uses too.
pub const AZURE_CLI_CLIENT_ID: &str = "04b07795-8ddb-461a-bbee-02f9e1bf7b46";
const DEFAULT_TENANT: &str = "organizations";
/// Refresh an in-memory access token this long before it expires.
const EXPIRY_MARGIN: Duration = Duration::from_secs(5 * 60);
/// Upper bound on cached access-token lifetimes so clock arithmetic never overflows.
const MAX_CACHE_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);
/// Short-lived reuse window for Azure CLI tokens (`az` refreshes tokens within 5 minutes of expiry).
const CLI_CACHE_TTL: Duration = Duration::from_secs(60);
/// Never poll faster than the server asks, nor slower than this.
const MAX_INTERVAL_SECS: u64 = 30;

fn scope(resource: &str) -> String {
    format!("{}/.default offline_access", resource.trim_end_matches('/'))
}

/// How the sign-in endpoints are reached; a test double replaces it.
pub trait LoginEndpoint: Send + Sync {
    fn post_form(&self, url: String, fields: Vec<(&'static str, Secret)>) -> BoxFuture<'static, Result<Reply>>;
}

struct Https;

impl LoginEndpoint for Https {
    fn post_form(&self, url: String, fields: Vec<(&'static str, Secret)>) -> BoxFuture<'static, Result<Reply>> {
        Box::pin(http::post_form(url, fields))
    }
}

/// Which account signs in: tenant and public client id. Both end up in URLs and form fields, so both are validated.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Authority {
    pub tenant: String,
    pub client_id: String,
}

impl Authority {
    /// Connection options `entra-tenant` / `entra-client-id`, then `CULPRIT_ENTRA_TENANT` / `CULPRIT_ENTRA_CLIENT_ID`, then
    /// the defaults (`organizations`, the Azure CLI's client id).
    fn from_options(options: AuthenticationOptions<'_>) -> Result<Authority> {
        let pick = |option: Option<&str>, env: &str, default: &str| {
            option
                .map(str::to_string)
                .or_else(|| std::env::var(env).ok())
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| default.to_string())
        };
        Authority::new(
            &pick(options.tenant, "CULPRIT_ENTRA_TENANT", DEFAULT_TENANT),
            &pick(options.client_id, "CULPRIT_ENTRA_CLIENT_ID", AZURE_CLI_CLIENT_ID),
        )
    }

    pub fn new(tenant: &str, client_id: &str) -> Result<Authority> {
        let tenant = tenant.trim();
        let client_id = client_id.trim();
        let tenant_ok = !tenant.is_empty()
            && tenant.len() <= 64
            && tenant.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
        if !tenant_ok {
            return Err(Error::invalid(t!("engine.entra.bad_tenant", tenant = tenant))
                .with_hint(t!("engine.entra.bad_tenant_hint")));
        }
        if !crate::is_guid(client_id) {
            return Err(Error::invalid(t!("engine.entra.bad_client_id", client_id = client_id)));
        }
        Ok(Authority { tenant: tenant.to_ascii_lowercase(), client_id: client_id.to_ascii_lowercase() })
    }

    fn url(&self, path: &str) -> String {
        format!("{LOGIN_HOST}/{}/oauth2/v2.0/{path}", self.tenant)
    }

    /// The secret-store account holding this authority's refresh token. Never a valid connection name.
    pub fn refresh_account(&self) -> String {
        format!("entra-refresh:{}:{}", self.tenant, self.client_id)
    }
}

/// How a connection gets its token: `auto` (Azure CLI, then device code), or one of them only. Connection option
/// `entra-login`, else `CULPRIT_ENTRA_LOGIN`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Login {
    Auto,
    AzureCli,
    DeviceCode,
}

fn login_mode(options: AuthenticationOptions<'_>) -> Result<Login> {
    let value = options.login.map(str::to_string).or_else(|| std::env::var("CULPRIT_ENTRA_LOGIN").ok());
    match value.as_deref().map(str::to_ascii_lowercase).as_deref() {
        None | Some("") | Some("auto") => Ok(Login::Auto),
        Some("azure-cli" | "az") => Ok(Login::AzureCli),
        Some("device-code") => Ok(Login::DeviceCode),
        Some(other) => Err(Error::invalid(t!("engine.entra.unknown_login", mode = other))
            .with_hint(t!("engine.entra.unknown_login_hint"))),
    }
}

struct Cached {
    token: Secret,
    expires: Moment,
}

impl Cached {
    fn new(token: Secret, now: Moment, lifetime: Duration) -> Self {
        let lifetime = lifetime.min(MAX_CACHE_LIFETIME);
        Self { token, expires: Moment { monotonic: now.monotonic + lifetime, wall: now.wall + lifetime } }
    }

    fn is_fresh(&self, now: Moment, margin: Duration) -> bool {
        self.expires.monotonic > now.monotonic + margin && self.expires.wall > now.wall + margin
    }
}

fn fresh_token(entry: Option<&Cached>, now: Moment, margin: Duration) -> Option<Secret> {
    entry.filter(|c| c.is_fresh(now, margin)).map(|c| c.token.copy_secret())
}

#[derive(Default)]
struct CliSlot {
    turn: tokio::sync::Mutex<()>,
    state: Mutex<CliState>,
    completed: AtomicU64,
}

#[derive(Default)]
struct CliState {
    cached: Option<Cached>,
    last_error: Option<Error>,
}

/// One sign-in at a time per authority and resource. A scan, the dashboard and live polling all ask for a token at
/// once when a connection opens; without this each started its own device-code sign-in, and every new code replaced
/// the one the person was typing.
#[derive(Default)]
struct Flight {
    turn: tokio::sync::Mutex<()>,
    /// How the last sign-in failed, and when. For a minute after, every caller gets that error instead of a new code:
    /// the callers that waited on it, and polling that would otherwise reopen a sign-in the person just cancelled.
    failure: Mutex<Option<(Instant, Error)>>,
}

/// How long a failed or cancelled sign-in answers for the next one. The Azure CLI is still tried first, so `az login`
/// works straight away.
const ASK_AGAIN_AFTER: Duration = Duration::from_secs(60);

/// Token broker held by the workspace: the in-memory access-token cache, who shows device codes, and cancellation.
pub struct EntraAuth {
    endpoint: Arc<dyn LoginEndpoint>,
    runner: Arc<dyn CommandRunner>,
    clock: Arc<Clock>,
    handler: Mutex<Option<SignInHandler>>,
    cache: Mutex<HashMap<(Authority, &'static str), Cached>>,
    cli_slots: Mutex<HashMap<&'static str, Arc<CliSlot>>>,
    flights: Mutex<HashMap<(Authority, &'static str), Arc<Flight>>>,
    generation: AtomicU64,
}

impl EntraAuth {
    pub fn new(runner: Arc<dyn CommandRunner>) -> Self {
        Self::with_endpoint(Arc::new(Https), runner)
    }
    pub fn with_endpoint(endpoint: Arc<dyn LoginEndpoint>, runner: Arc<dyn CommandRunner>) -> EntraAuth {
        EntraAuth {
            endpoint,
            runner,
            clock: Arc::new(Moment::now),
            handler: Mutex::new(None),
            cache: Mutex::new(HashMap::new()),
            cli_slots: Mutex::new(HashMap::new()),
            flights: Mutex::new(HashMap::new()),
            generation: AtomicU64::new(0),
        }
    }

    /// Who shows device codes. Without one, a missing or signed-out Azure CLI is an error (scripts and agents never block
    /// waiting for a person).
    pub fn set_handler(&self, handler: Option<SignInHandler>) {
        if let Ok(mut h) = self.handler.lock() {
            *h = handler;
        }
    }

    /// Stop a device-code sign-in that is waiting for the person.
    pub fn cancel(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    fn emit(&self, event: SignInEvent) {
        let handler = self.handler.lock().ok().and_then(|h| h.clone());
        if let Some(handler) = handler {
            handler(event);
        }
    }

    fn has_handler(&self) -> bool {
        self.handler.lock().is_ok_and(|h| h.is_some())
    }

    /// Forget in-memory tokens and the stored refresh tokens for these authorities.
    pub fn sign_out(&self, authorities: &[Authority], secrets: &dyn SecretStore) -> Result<usize> {
        if let Ok(mut cache) = self.cache.lock() {
            cache.clear();
        }
        if let Ok(mut cli_slots) = self.cli_slots.lock() {
            cli_slots.clear();
        }
        if let Ok(mut flights) = self.flights.lock() {
            flights.clear();
        }
        let mut removed = 0;
        for authority in authorities {
            if secrets.get(&authority.refresh_account())?.is_some() {
                secrets.delete(&authority.refresh_account())?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// The host and options were projected from the admitted route by the composition root.
    async fn token(&self, input: AuthenticationInput<'_>, secrets: &dyn SecretStore) -> Result<Secret> {
        let engine = input.request.engine;
        let profile = engine.spec();
        let host = input.request.host;
        if !entra_host_allowed_for_suffixes(host, profile.entra_allowed_host_suffixes()) {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                t!("engine.entra.host_refused", host = host, engine = profile.label()),
            )
            .with_hint(t!("engine.entra.host_refused_hint")));
        }
        let mode = login_mode(input.options)?;
        if mode == Login::Auto
            && let Ok(authority) = Authority::from_options(input.options)
            && let Ok(resource) = crate::database_resource(engine)
            && let Some(token) = self.cached(&(authority, resource))
        {
            return Ok(token);
        }
        let cli_error = if mode == Login::DeviceCode {
            None
        } else {
            match self.cli_token(engine).await {
                Ok(token) => return Ok(token),
                Err(e) if mode == Login::AzureCli => return Err(e),
                Err(e) => Some(e),
            }
        };
        let authority = Authority::from_options(input.options)?;
        match self.device_token(engine, &authority, secrets).await {
            Ok(token) => Ok(token),
            Err(e) if e.code == ErrorCode::Unsupported => Err(match cli_error {
                Some(earlier) => match e.diagnostic().and_then(|d| d.class) {
                    Some(class @ FailureClass::Http(_)) => earlier.with_class(class),
                    _ => earlier,
                },
                None => e,
            }),
            Err(e) => Err(e),
        }
    }

    async fn cli_token(&self, engine: Engine) -> Result<Secret> {
        let resource = crate::database_resource(engine)?;
        let slot = self.cli_slot(resource);
        if let Some(token) =
            slot.state.lock().ok().and_then(|state| fresh_token(state.cached.as_ref(), (self.clock)(), Duration::ZERO))
        {
            return Ok(token);
        }
        let started_seq = slot.completed.load(Ordering::Acquire);
        let _turn = slot.turn.lock().await;
        if let Ok(state) = slot.state.lock() {
            if let Some(token) = fresh_token(state.cached.as_ref(), (self.clock)(), Duration::ZERO) {
                return Ok(token);
            }
            if slot.completed.load(Ordering::Acquire) != started_seq
                && let Some(error) = state.last_error.clone()
            {
                return Err(error);
            }
        }
        let result = azure_cli_token(self.runner.as_ref(), engine).await;
        if let Ok(mut state) = slot.state.lock() {
            match &result {
                Ok(token) => {
                    state.cached = Some(Cached::new(token.copy_secret(), (self.clock)(), CLI_CACHE_TTL));
                    state.last_error = None;
                }
                Err(error) => {
                    state.cached = None;
                    state.last_error = Some(error.clone());
                }
            }
            slot.completed.fetch_add(1, Ordering::Release);
        }
        result
    }

    fn cli_slot(&self, resource: &'static str) -> Arc<CliSlot> {
        let mut slots = self.cli_slots.lock().unwrap_or_else(|e| e.into_inner());
        slots.entry(resource).or_default().clone()
    }

    /// A cached access token, a refreshed one, or (with a handler) a fresh device-code sign-in. Callers that arrive
    /// while a sign-in for the same authority and resource is under way wait for it and use its token, or share its
    /// error, so the person only ever sees one code; and a sign-in that just failed or was cancelled isn't reopened
    /// for a minute.
    async fn device_token(&self, engine: Engine, authority: &Authority, secrets: &dyn SecretStore) -> Result<Secret> {
        let key = (authority.clone(), crate::database_resource(engine)?);
        if let Some(token) = self.cached(&key) {
            return Ok(token);
        }
        let flight = self.flight(&key);
        let _turn = flight.turn.lock().await;
        if let Some(token) = self.cached(&key) {
            return Ok(token);
        }
        if let Some((at, failure)) = flight.failure.lock().ok().and_then(|f| f.clone())
            && at + ASK_AGAIN_AFTER > (self.clock)().monotonic
        {
            return Err(failure);
        }
        let result = self.refresh_or_sign_in(authority, key, secrets).await;
        if let Ok(mut failure) = flight.failure.lock() {
            let now = (self.clock)().monotonic;
            *failure = result.as_ref().err().map(|e| (now, e.clone()));
        }
        result
    }

    fn flight(&self, key: &(Authority, &'static str)) -> Arc<Flight> {
        let mut flights = self.flights.lock().unwrap_or_else(|e| e.into_inner());
        flights.entry(key.clone()).or_default().clone()
    }

    async fn refresh_or_sign_in(
        &self,
        authority: &Authority,
        key: (Authority, &'static str),
        secrets: &dyn SecretStore,
    ) -> Result<Secret> {
        let account = authority.refresh_account();
        let mut refresh_class = None;
        if let Some(refresh) = secrets.get(&account)? {
            let fields = vec![
                ("client_id", authority.client_id.as_str().into()),
                ("grant_type", "refresh_token".into()),
                ("refresh_token", refresh),
                ("scope", scope(key.1).into()),
            ];
            // A non-JSON body is an error carrying the HTTP class. That used to be a failed poll:
            // forget the refresh token and sign in again, keeping the class for the caller.
            match self.endpoint.post_form(authority.url("token"), fields).await {
                Ok(reply) => {
                    let observed_class = FailureClass::Http(reply.failure);
                    match parse_token(reply) {
                        Ok(tokens) => return self.keep(key, tokens, &account, secrets),
                        // Revoked, expired or used elsewhere: forget it and sign in again.
                        Err(Poll::Failed(_)) => secrets.delete(&account)?,
                        Err(Poll::Pending | Poll::SlowDown) => {}
                    }
                    refresh_class = Some(observed_class);
                }
                Err(error) => match http_failure(&error) {
                    Some(failure) => {
                        secrets.delete(&account)?;
                        refresh_class = Some(FailureClass::Http(failure));
                    }
                    None => return Err(error),
                },
            }
        }
        if !self.has_handler() {
            let error = Error::new(ErrorCode::Unsupported, t!("engine.entra.needs_person"))
                .with_hint(t!("engine.entra.needs_person_hint"));
            return Err(match refresh_class {
                Some(class) => error.with_class(class),
                None => error,
            });
        }
        self.sign_in(authority, key, &account, secrets).await
    }

    async fn sign_in(
        &self,
        authority: &Authority,
        key: (Authority, &'static str),
        account: &str,
        secrets: &dyn SecretStore,
    ) -> Result<Secret> {
        let generation = self.generation.load(Ordering::SeqCst);
        let fields = vec![("client_id", authority.client_id.as_str().into()), ("scope", scope(key.1).into())];
        let reply = match self.endpoint.post_form(authority.url("devicecode"), fields).await {
            Ok(reply) => reply,
            Err(error) => {
                return match http_failure(&error) {
                    Some(failure) => Err(not_started_unknown(failure)),
                    None => Err(error),
                };
            }
        };
        let (prompt, device_code, mut interval) = parse_device_code(reply)?;
        let deadline = (self.clock)().monotonic + Duration::from_secs(prompt.expires_in_secs).min(MAX_CACHE_LIFETIME);
        self.emit(SignInEvent::Code { prompt });
        let fail = |error: Error| {
            self.emit(SignInEvent::Failed { message: error.message.clone() });
            Err(error)
        };
        loop {
            tokio::time::sleep(Duration::from_secs(interval)).await;
            if self.generation.load(Ordering::SeqCst) != generation {
                return fail(Error::new(ErrorCode::AuthFailed, t!("engine.entra.cancelled")));
            }
            if (self.clock)().monotonic >= deadline {
                return fail(Error::new(ErrorCode::AuthFailed, t!("engine.entra.code_expired")));
            }
            let fields = vec![
                ("client_id", authority.client_id.as_str().into()),
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code".into()),
                ("device_code", device_code.copy_secret()),
            ];
            let reply = match self.endpoint.post_form(authority.url("token"), fields).await {
                Ok(reply) => reply,
                Err(error) => match http_failure(&error) {
                    // Wait out a throttle or a server error, then poll again. Anything else refuses the sign-in.
                    Some(HttpFailure::Throttled { retry_after_seconds }) => {
                        let wait = u64::from(retry_after_seconds.unwrap_or(0));
                        interval = interval.max(wait).min(MAX_INTERVAL_SECS);
                        continue;
                    }
                    Some(HttpFailure::Server) => {
                        interval = (interval + 5).min(MAX_INTERVAL_SECS);
                        continue;
                    }
                    Some(failure) => return fail(refused_unknown(failure)),
                    None => return Err(error),
                },
            };
            match parse_token(reply) {
                Ok(tokens) => {
                    let token = self.keep(key, tokens, account, secrets)?;
                    self.emit(SignInEvent::Done);
                    return Ok(token);
                }
                Err(Poll::Pending) => {}
                Err(Poll::SlowDown) => interval = (interval + 5).min(MAX_INTERVAL_SECS),
                Err(Poll::Failed(error)) => return fail(error),
            }
        }
    }

    fn cached(&self, key: &(Authority, &'static str)) -> Option<Secret> {
        let cache = self.cache.lock().ok()?;
        fresh_token(cache.get(key), (self.clock)(), EXPIRY_MARGIN)
    }

    /// Cache the access token and replace the stored refresh token with the new one.
    fn keep(
        &self,
        key: (Authority, &'static str),
        tokens: Tokens,
        account: &str,
        secrets: &dyn SecretStore,
    ) -> Result<Secret> {
        if let Some(refresh) = tokens.refresh.as_ref() {
            secrets.set(account, refresh)?;
        }
        let now = (self.clock)();
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(key, Cached::new(tokens.access.copy_secret(), now, tokens.expires_in));
        }
        Ok(tokens.access)
    }
}

struct Tokens {
    access: Secret,
    refresh: Option<Secret>,
    expires_in: Duration,
}

enum Poll {
    Pending,
    SlowDown,
    Failed(Error),
}

fn http_failure(error: &Error) -> Option<HttpFailure> {
    match error.diagnostic().and_then(|diagnostic| diagnostic.class) {
        Some(FailureClass::Http(failure)) => Some(failure),
        _ => None,
    }
}

/// A non-JSON refusal has no OAuth status, so the reason is the unknown-error label.
fn refused_unknown(failure: HttpFailure) -> Error {
    Error::new(ErrorCode::AuthFailed, t!("engine.entra.refused", reason = t!("engine.entra.unknown_error")))
        .with_class(FailureClass::Http(failure))
}

fn not_started_unknown(failure: HttpFailure) -> Error {
    Error::new(ErrorCode::AuthFailed, t!("engine.entra.not_started", reason = t!("engine.entra.unknown_error")))
        .with_hint(t!("engine.entra.not_started_hint"))
        .with_class(FailureClass::Http(failure))
}

fn parse_token(mut reply: Reply) -> std::result::Result<Tokens, Poll> {
    if reply.status == 200
        && let Some(access) = reply.access_token.take().filter(|value| !value.is_empty())
    {
        return Ok(Tokens {
            access,
            refresh: reply.refresh_token.filter(|value| !value.is_empty()),
            expires_in: Duration::from_secs(reply.expires_in.unwrap_or(3600)),
        });
    }
    let message = match reply.oauth_status {
        OAuthStatus::Pending => return Err(Poll::Pending),
        OAuthStatus::SlowDown => return Err(Poll::SlowDown),
        OAuthStatus::Declined => t!("engine.entra.declined"),
        OAuthStatus::Expired => t!("engine.entra.code_expired"),
        status => t!("engine.entra.refused", reason = status.label()),
    };
    Err(Poll::Failed(Error::new(ErrorCode::AuthFailed, message).with_class(FailureClass::Http(reply.failure))))
}

fn parse_device_code(mut reply: Reply) -> Result<(DeviceCodePrompt, Secret, u64)> {
    let rejected = || {
        Error::new(ErrorCode::AuthFailed, t!("engine.entra.not_started", reason = reply.oauth_status.label()))
            .with_hint(t!("engine.entra.not_started_hint"))
            .with_class(FailureClass::Http(reply.failure))
    };
    if reply.status != 200 {
        return Err(rejected());
    }
    let (Some(device_code), Some(user_code), Some(uri)) = (
        reply.device_code.take().filter(|value| !value.is_empty()),
        reply.user_code.take().filter(|value| !value.is_empty()),
        reply.verification_uri.take().filter(|value| !value.is_empty()),
    ) else {
        return Err(rejected());
    };
    if !uri.starts_with("https://") {
        return Err(Error::new(ErrorCode::AuthFailed, t!("engine.entra.unexpected_page")));
    }
    let expires = reply.expires_in.unwrap_or(900);
    let interval = reply.interval.unwrap_or(5).min(MAX_INTERVAL_SECS);
    let message = t!("engine.entra.prompt", uri = &uri, code = &user_code);
    Ok((
        DeviceCodePrompt { user_code, verification_uri: uri, message, expires_in_secs: expires },
        device_code,
        interval,
    ))
}

/// The signed-in person's name inside a token (`upn`, `preferred_username`, `unique_name`), for PostgreSQL and MySQL,
/// which need it as the user name. The database verifies the token itself; this only reads the claim.
pub fn token_user(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    let claims: Value = serde_json::from_slice(&bytes).ok()?;
    ["upn", "preferred_username", "unique_name"]
        .iter()
        .find_map(|k| claims.get(*k).and_then(Value::as_str).filter(|v| !v.is_empty()).map(str::to_string))
}

/// A token from the Azure CLI's signed-in account (the CLI caches and refreshes it).
pub async fn azure_cli_token(runner: &dyn CommandRunner, engine: Engine) -> Result<Secret> {
    let output = runner
        .output(
            &[
                "account",
                "get-access-token",
                "--resource",
                crate::database_resource(engine)?,
                "--query",
                "accessToken",
                "--output",
                "tsv",
            ],
            &[],
        )
        .await
        .map_err(|error| {
            if error.code == ErrorCode::NotFound {
                Error::new(ErrorCode::AuthFailed, t!("engine.azure_cli.missing"))
                    .with_hint(t!("engine.azure_cli.install_or_password"))
            } else {
                error
            }
        })?;
    if !output.status.success() {
        let status = culprit_auth::command_failure_status(output.status);
        return Err(Error::new(
            ErrorCode::AuthFailed,
            culprit_model::message!("engine.entra.cli_token_failed", status = status),
        )
        .with_hint(t!("engine.entra.cli_token_failed_hint")));
    }
    let token = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if token.is_empty() {
        return Err(Error::new(ErrorCode::AuthFailed, t!("engine.entra.cli_token_empty"))
            .with_hint(t!("engine.entra.cli_token_empty_hint")));
    }
    Ok(token.into())
}

#[async_trait::async_trait]
impl culprit_auth::DatabaseAuthentication for EntraAuth {
    fn auth_kind(&self) -> culprit_model::AuthKind {
        culprit_model::AuthKind::ENTRA
    }
    async fn credential(
        &self,
        input: AuthenticationInput<'_>,
        secrets: &dyn SecretStore,
    ) -> Result<culprit_auth::DatabaseCredential> {
        let engine = input.request.engine;
        self.token(input, secrets).await.map(|token| crate::database_credential(engine, token))
    }
    fn set_sign_in_handler(&self, handler: Option<SignInHandler>) {
        self.set_handler(handler);
    }
    fn cancel_sign_in(&self) {
        self.cancel();
    }
    fn sign_out(&self, options: &[AuthenticationOptions<'_>], secrets: &dyn SecretStore) -> Result<usize> {
        let mut authorities = vec![Authority::from_options(AuthenticationOptions::default())?];
        for &options in options {
            if let Ok(authority) = Authority::from_options(options)
                && !authorities.contains(&authority)
            {
                authorities.push(authority);
            }
        }
        EntraAuth::sign_out(self, &authorities, secrets)
    }
}

#[cfg(test)]
mod tests {
    use crate::test_engine;
    use std::collections::VecDeque;

    use super::{
        AZURE_CLI_CLIENT_ID, Authority, BoxFuture, EntraAuth, LoginEndpoint, Poll, azure_cli_token, login_mode,
        parse_device_code, parse_token, token_user,
    };
    use crate::interactive_http::Reply;
    use base64::Engine as _;
    use culprit_auth::{AuthenticationInput, AuthenticationOptions, CommandRunner, Memory, SecretStore, SignInEvent};
    use culprit_model::{Error, ErrorCode, Result, Secret, error::FailureClass};
    use serde_json::Value;
    use std::sync::{Arc, Mutex};
    struct NoCommands;
    #[async_trait::async_trait]
    impl CommandRunner for NoCommands {
        async fn output(&self, _: &[&str], _: &[(&str, &str)]) -> Result<std::process::Output> {
            panic!("unexpected native command")
        }
    }

    #[tokio::test(start_paused = true)]
    async fn reply_failure_and_sign_in_event_keep_only_known_oauth_status() {
        const MARKER: &str = "private-reply-canary";
        for (status, safe_status) in [("invalid_grant", "invalid_grant"), (MARKER, "unknown error")] {
            let mut start = device_code();
            start.1["message"] = serde_json::json!(MARKER);
            let script =
                Script::new(vec![start, (429, serde_json::json!({ "error": status, "error_description": MARKER }))]);
            let auth = EntraAuth::with_endpoint(script, Arc::new(NoCommands));
            let events = Arc::new(Mutex::new(Vec::new()));
            let observed = events.clone();
            auth.set_handler(Some(Arc::new(move |event| observed.lock().unwrap().push(event))));
            let error = auth
                .device_token(test_engine("mssql"), &authority(), &Memory::default())
                .await
                .err()
                .expect("credential refused");
            assert!(error.message.contains(safe_status));
            assert!(matches!(
                error.diagnostic().unwrap().class,
                Some(FailureClass::Http(culprit_model::error::HttpFailure::Throttled { .. }))
            ));
            assert!(!format!("{error:?}").contains(MARKER));
            let events = events.lock().unwrap();
            assert!(matches!(events.last(), Some(SignInEvent::Failed { message }) if message == &error.message));
            assert!(!serde_json::to_string(&*events).unwrap().contains(MARKER));
        }
        let error =
            parse_device_code(Reply::from_json(401, serde_json::json!({"error": MARKER, "error_description": MARKER})))
                .err()
                .expect("credential refused");
        assert!(error.message.contains("unknown error"));
        assert!(!serde_json::to_string(&error).unwrap().contains(MARKER));
    }

    #[tokio::test]
    async fn automatic_fallback_keeps_the_refresh_http_class_on_the_earlier_cli_error() {
        struct MissingCli;

        #[async_trait::async_trait]
        impl CommandRunner for MissingCli {
            async fn output(&self, _: &[&str], _: &[(&str, &str)]) -> Result<std::process::Output> {
                Err(Error::not_found("fixture command missing"))
            }
        }

        use culprit_model::error::HttpFailure;

        let cli_error = azure_cli_token(&MissingCli, test_engine("mssql")).await.err().unwrap();
        let throttled = HttpFailure::Throttled { retry_after_seconds: None };
        for (status, oauth_status, expected, forget_refresh) in [
            (429, "invalid_grant", throttled, true),
            (429, "slow_down", throttled, false),
            (401, "authorization_pending", HttpFailure::Authentication, false),
        ] {
            let script = Script::new(vec![(
                status,
                serde_json::json!({ "error": oauth_status, "error_description": "private-refresh-canary" }),
            )]);
            let auth = EntraAuth::with_endpoint(script, Arc::new(MissingCli));
            let secrets = Memory::default();
            let account = authority().refresh_account();
            secrets.set(&account, &"fixture-refresh".into()).unwrap();
            let error = auth
                .token(
                    AuthenticationInput {
                        request: culprit_auth::DatabaseTokenRequest {
                            engine: test_engine("mssql"),
                            host: "db.database.windows.net",
                            port: None,
                            username: None,
                            region: None,
                        },
                        kind: culprit_auth::AuthKind::ENTRA,
                        options: AuthenticationOptions { login: Some("auto"), ..Default::default() },
                    },
                    &secrets,
                )
                .await
                .err()
                .unwrap();
            assert_eq!(error.message, cli_error.message);
            assert_eq!(error.code, cli_error.code);
            assert_eq!(error.diagnostic().and_then(|d| d.class), Some(FailureClass::Http(expected)));
            assert!(!format!("{error:?}").contains("private-refresh-canary"));
            assert_eq!(secrets.get(&account).unwrap().is_none(), forget_refresh);
        }
    }

    type Request = (String, Vec<(&'static str, Secret)>);

    /// Plays back sign-in endpoint replies and records the requests.
    struct Script {
        replies: Mutex<VecDeque<Result<Reply>>>,
        requests: Mutex<Vec<Request>>,
    }

    impl Script {
        fn new(replies: Vec<(u16, Value)>) -> Arc<Script> {
            Self::from_results(replies.into_iter().map(|(status, json)| Ok(Reply::from_json(status, json))).collect())
        }

        fn from_results(replies: Vec<Result<Reply>>) -> Arc<Script> {
            Arc::new(Script { replies: Mutex::new(VecDeque::from(replies)), requests: Mutex::new(Vec::new()) })
        }
        fn requests(&self) -> std::sync::MutexGuard<'_, Vec<Request>> {
            self.requests.lock().unwrap()
        }
    }

    impl LoginEndpoint for Script {
        fn post_form(&self, url: String, fields: Vec<(&'static str, Secret)>) -> BoxFuture<'static, Result<Reply>> {
            self.requests.lock().unwrap().push((url, fields));
            let reply = self.replies.lock().unwrap().pop_front().expect("an unexpected request");
            Box::pin(async move { reply })
        }
    }

    /// A non-JSON sign-in body, classified by the real reply reader.
    fn html_sign_in(status: u16, retry_after: Option<&str>) -> Result<Reply> {
        let mut builder = ureq::http::Response::builder().status(status);
        if let Some(value) = retry_after {
            builder = builder.header("Retry-After", value);
        }
        let response = builder.body(ureq::Body::builder().data(b"<html>CANARY_HTML</html>".to_vec())).unwrap();
        crate::interactive_http::finish(Ok(response))
    }

    fn field<'a>(fields: &'a [(&'static str, Secret)], key: &str) -> Option<&'a str> {
        fields.iter().find(|(k, _)| *k == key).map(|(_, v)| v.expose_secret())
    }

    fn authority() -> Authority {
        Authority::new("organizations", AZURE_CLI_CLIENT_ID).unwrap()
    }

    fn device_code() -> (u16, Value) {
        (
            200,
            serde_json::json!({ "device_code": "dc-1", "user_code": "ABCD-EFGH", "verification_uri": "https://microsoft.com/devicelogin",
            "expires_in": 900, "interval": 0, "message": "To sign in, use a web browser to open the page https://microsoft.com/devicelogin and enter the code ABCD-EFGH to authenticate." }),
        )
    }

    fn tokens(access: &str, refresh: &str) -> (u16, Value) {
        (
            200,
            serde_json::json!({ "token_type": "Bearer", "access_token": access, "refresh_token": refresh, "expires_in": 3599 }),
        )
    }

    fn watching(script: Arc<Script>) -> (EntraAuth, Arc<Mutex<Vec<SignInEvent>>>) {
        let auth = EntraAuth::with_endpoint(script, Arc::new(NoCommands));
        let events = Arc::new(Mutex::new(Vec::new()));
        let seen = events.clone();
        auth.set_handler(Some(Arc::new(move |event| seen.lock().unwrap().push(event))));
        (auth, events)
    }

    #[tokio::test(start_paused = true)]
    async fn non_json_html_throttle_during_polling_waits_and_retries() {
        let script = Script::from_results(vec![
            Ok(Reply::from_json(device_code().0, device_code().1)),
            html_sign_in(429, Some("7")),
            Ok(Reply::from_json(tokens("access-html", "refresh-html").0, tokens("access-html", "refresh-html").1)),
        ]);
        let (auth, events) = watching(script.clone());
        let started = tokio::time::Instant::now();
        let token = auth
            .device_token(test_engine("mssql"), &authority(), &Memory::default())
            .await
            .expect("a throttled poll retries");
        assert!(token.expose_secret() == "access-html");
        assert!(started.elapsed() >= std::time::Duration::from_secs(7), "waited {:?}", started.elapsed());
        assert_eq!(script.requests().len(), 3);
        let events = events.lock().unwrap();
        assert!(matches!(events.first(), Some(SignInEvent::Code { .. })));
        assert_eq!(events.last(), Some(&SignInEvent::Done));
        assert!(!events.iter().any(|event| matches!(event, SignInEvent::Failed { .. })));
        assert!(!format!("{events:?}").contains("CANARY_HTML"));
    }

    #[tokio::test(start_paused = true)]
    async fn non_json_html_server_during_polling_backs_off_and_retries() {
        let script = Script::from_results(vec![
            Ok(Reply::from_json(device_code().0, device_code().1)),
            html_sign_in(503, None),
            Ok(Reply::from_json(tokens("access-html", "refresh-html").0, tokens("access-html", "refresh-html").1)),
        ]);
        let (auth, events) = watching(script.clone());
        let started = tokio::time::Instant::now();
        let token = auth
            .device_token(test_engine("mssql"), &authority(), &Memory::default())
            .await
            .expect("a server poll backs off and retries");
        assert!(token.expose_secret() == "access-html");
        assert!(started.elapsed() >= std::time::Duration::from_secs(5), "waited {:?}", started.elapsed());
        assert_eq!(script.requests().len(), 3);
        assert!(!events.lock().unwrap().iter().any(|event| matches!(event, SignInEvent::Failed { .. })));
    }

    #[tokio::test]
    async fn non_json_html_refusal_during_polling_uses_the_refused_wording() {
        let script =
            Script::from_results(vec![Ok(Reply::from_json(device_code().0, device_code().1)), html_sign_in(401, None)]);
        let (auth, events) = watching(script);
        let error = auth
            .device_token(test_engine("mssql"), &authority(), &Memory::default())
            .await
            .err()
            .expect("credential refused");
        assert_eq!(error.code, ErrorCode::AuthFailed);
        assert_eq!(error.message, "Microsoft Entra ID refused the sign-in: unknown error");
        assert_eq!(
            error.diagnostic().and_then(|d| d.class),
            Some(FailureClass::Http(culprit_model::error::HttpFailure::Authentication))
        );
        assert!(!format!("{error:?}").contains("CANARY_HTML"));
        let events = events.lock().unwrap();
        assert!(matches!(events.last(), Some(SignInEvent::Failed { message }) if message == &error.message));
    }

    #[tokio::test]
    async fn non_json_html_device_code_start_uses_the_not_started_wording() {
        let script = Script::from_results(vec![html_sign_in(503, None)]);
        let (auth, events) = watching(script.clone());
        let error = auth
            .device_token(test_engine("mssql"), &authority(), &Memory::default())
            .await
            .err()
            .expect("credential refused");
        assert_eq!(error.code, ErrorCode::AuthFailed);
        assert_eq!(error.message, "Microsoft Entra ID did not start a sign-in: unknown error");
        assert_eq!(error.hint.as_deref(), Some("Check the tenant (connection option entra-tenant) and try again"));
        assert_eq!(
            error.diagnostic().and_then(|d| d.class),
            Some(FailureClass::Http(culprit_model::error::HttpFailure::Server))
        );
        assert!(!format!("{error:?}").contains("CANARY_HTML"));
        assert!(events.lock().unwrap().is_empty());
        assert_eq!(script.requests().len(), 1);
    }

    #[tokio::test]
    async fn non_json_html_refresh_keeps_the_class_on_the_cli_error() {
        struct MissingCli;

        #[async_trait::async_trait]
        impl CommandRunner for MissingCli {
            async fn output(&self, _: &[&str], _: &[(&str, &str)]) -> Result<std::process::Output> {
                Err(Error::not_found("fixture command missing"))
            }
        }

        let cli_error = azure_cli_token(&MissingCli, test_engine("mssql")).await.err().unwrap();
        let script = Script::from_results(vec![html_sign_in(429, Some("7"))]);
        let auth = EntraAuth::with_endpoint(script, Arc::new(MissingCli));
        let secrets = Memory::default();
        let account = authority().refresh_account();
        secrets.set(&account, &"fixture-refresh".into()).unwrap();
        let error = auth
            .token(
                AuthenticationInput {
                    request: culprit_auth::DatabaseTokenRequest {
                        engine: test_engine("mssql"),
                        host: "db.database.windows.net",
                        port: None,
                        username: None,
                        region: None,
                    },
                    kind: culprit_auth::AuthKind::ENTRA,
                    options: AuthenticationOptions { login: Some("auto"), ..Default::default() },
                },
                &secrets,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(error.message, cli_error.message);
        assert_eq!(error.code, cli_error.code);
        assert_eq!(
            error.diagnostic().and_then(|d| d.class),
            Some(FailureClass::Http(culprit_model::error::HttpFailure::Throttled { retry_after_seconds: Some(7) }))
        );
        assert!(!format!("{error:?}").contains("CANARY_HTML"));
        assert!(secrets.get(&account).unwrap().is_none());
    }

    #[tokio::test]
    async fn device_code_sign_in_polls_then_keeps_the_refresh_token() {
        let script = Script::new(vec![
            device_code(),
            (400, serde_json::json!({ "error": "authorization_pending" })),
            (400, serde_json::json!({ "error": "authorization_pending" })),
            tokens("access-1", "refresh-1"),
        ]);
        let auth = EntraAuth::with_endpoint(script.clone(), Arc::new(NoCommands));
        let events = Arc::new(Mutex::new(Vec::new()));
        let seen = events.clone();
        auth.set_handler(Some(Arc::new(move |e| seen.lock().unwrap().push(e))));
        let secrets = Memory::default();

        let token = auth.device_token(test_engine("mssql"), &authority(), &secrets).await.unwrap();
        assert!(token.expose_secret() == "access-1", "credential did not match the fixture");
        assert!(
            secrets.get(&authority().refresh_account()).unwrap().as_ref().map(Secret::expose_secret)
                == Some("refresh-1"),
            "credential did not match the fixture"
        );
        let events = events.lock().unwrap().clone();
        assert!(matches!(&events[0], SignInEvent::Code { prompt } if prompt.user_code == "ABCD-EFGH"));
        assert_eq!(events.last(), Some(&SignInEvent::Done));

        {
            let requests = script.requests();
            assert_eq!(requests[0].0, "https://login.microsoftonline.com/organizations/oauth2/v2.0/devicecode");
            assert_eq!(field(&requests[0].1, "scope"), Some("https://database.windows.net/.default offline_access"));
            assert!(field(&requests[1].1, "device_code") == Some("dc-1"), "credential did not match the fixture");
            assert!(
                requests.iter().all(|(_, f)| field(f, "client_secret").is_none()),
                "a public client sends no secret"
            );
        }

        // The access token is reused from memory until it nears expiry: no further requests.
        assert!(
            auth.device_token(test_engine("mssql"), &authority(), &secrets).await.unwrap().expose_secret()
                == "access-1",
            "credential did not match the fixture"
        );
        assert_eq!(script.requests().len(), 4);
    }

    // Opening a connection asks for a token from several places at once (the report, the dashboard, live polling). They
    // share one sign-in: one code on screen, and every caller gets its token.
    #[tokio::test]
    async fn concurrent_callers_share_one_device_code_sign_in() {
        let script = Script::new(vec![
            device_code(),
            (400, serde_json::json!({ "error": "authorization_pending" })),
            (400, serde_json::json!({ "error": "authorization_pending" })),
            tokens("access-1", "refresh-1"),
        ]);
        let auth = EntraAuth::with_endpoint(script.clone(), Arc::new(NoCommands));
        let events = Arc::new(Mutex::new(Vec::new()));
        let seen = events.clone();
        auth.set_handler(Some(Arc::new(move |e| seen.lock().unwrap().push(e))));
        let secrets = Memory::default();

        let authority = authority();
        let (a, b, c) = tokio::join!(
            auth.device_token(test_engine("mssql"), &authority, &secrets),
            auth.device_token(test_engine("mssql"), &authority, &secrets),
            auth.device_token(test_engine("mssql"), &authority, &secrets),
        );
        assert!([a, b, c].into_iter().all(|result| result.unwrap().expose_secret() == "access-1"));
        let codes = events.lock().unwrap().iter().filter(|e| matches!(e, SignInEvent::Code { .. })).count();
        assert_eq!(codes, 1, "one code on screen, not one per caller");
        assert_eq!(script.requests().iter().filter(|(url, _)| url.ends_with("/devicecode")).count(), 1);
    }

    // A sign-in that fails (declined, cancelled, expired) fails the callers waiting on it too, rather than each of them
    // putting a new code on screen straight away.
    #[tokio::test]
    async fn callers_waiting_on_a_failed_sign_in_share_its_error() {
        let script = Script::new(vec![
            device_code(),
            (400, serde_json::json!({ "error": "authorization_declined", "error_description": "The user declined." })),
        ]);
        let auth = EntraAuth::with_endpoint(script.clone(), Arc::new(NoCommands));
        auth.set_handler(Some(Arc::new(|_| {})));
        let secrets = Memory::default();

        let authority = authority();
        let (a, b) = tokio::join!(
            auth.device_token(test_engine("mssql"), &authority, &secrets),
            auth.device_token(test_engine("mssql"), &authority, &secrets),
        );
        let (a, b) = (a.err().expect("credential refused"), b.err().expect("credential refused"));
        assert_eq!((a.code, b.code), (ErrorCode::AuthFailed, ErrorCode::AuthFailed));
        assert_eq!(a.message, b.message);
        // And polling right after doesn't reopen it: the same answer, with no new code.
        let c = auth.device_token(test_engine("mssql"), &authority, &secrets).await.err().expect("credential refused");
        assert_eq!(c.message, a.message);
        assert_eq!(script.requests().len(), 2, "one code requested and one poll, nothing more");
    }

    #[tokio::test]
    async fn refresh_tokens_rotate_and_a_revoked_one_is_forgotten() {
        let secrets = Memory::default();
        secrets.set(&authority().refresh_account(), &"refresh-old".into()).unwrap();
        let script = Script::new(vec![tokens("access-2", "refresh-new")]);
        let auth = EntraAuth::with_endpoint(script.clone(), Arc::new(NoCommands));
        assert!(
            auth.device_token(test_engine("postgres"), &authority(), &secrets).await.unwrap().expose_secret()
                == "access-2",
            "credential did not match the fixture"
        );
        assert!(
            secrets.get(&authority().refresh_account()).unwrap().as_ref().map(Secret::expose_secret)
                == Some("refresh-new"),
            "credential did not match the fixture"
        );
        {
            let request = &script.requests()[0];
            assert!(field(&request.1, "refresh_token") == Some("refresh-old"), "credential did not match the fixture");
            assert_eq!(
                field(&request.1, "scope"),
                Some("https://ossrdbms-aad.database.windows.net/.default offline_access")
            );
        }

        // Revoked: forgotten, and with nobody to show a code to, the caller gets a clear error instead of a hang.
        let script = Script::new(vec![(
            400,
            serde_json::json!({ "error": "invalid_grant", "error_description": "AADSTS700082: The refresh token has expired.\r\nTrace ID: x" }),
        )]);
        let auth = EntraAuth::with_endpoint(script, Arc::new(NoCommands));
        let e =
            auth.device_token(test_engine("mysql"), &authority(), &secrets).await.err().expect("credential refused");
        assert_eq!(e.code, ErrorCode::Unsupported);
        assert!(secrets.get(&authority().refresh_account()).unwrap().is_none());
    }

    #[tokio::test]
    async fn declined_and_cancelled_sign_ins_fail_cleanly() {
        let script = Script::new(vec![device_code(), (400, serde_json::json!({ "error": "authorization_declined" }))]);
        let auth = EntraAuth::with_endpoint(script, Arc::new(NoCommands));
        auth.set_handler(Some(Arc::new(|_| {})));
        let e = auth
            .device_token(test_engine("mssql"), &authority(), &Memory::default())
            .await
            .err()
            .expect("credential refused");
        assert_eq!((e.code, e.message.as_str()), (ErrorCode::AuthFailed, "Sign-in was declined"));

        let script = Script::new(vec![device_code()]);
        let auth = Arc::new(EntraAuth::with_endpoint(script, Arc::new(NoCommands)));
        let canceller = auth.clone();
        auth.set_handler(Some(Arc::new(move |e| {
            if matches!(e, SignInEvent::Code { .. }) {
                canceller.cancel();
            }
        })));
        let e = auth
            .device_token(test_engine("mssql"), &authority(), &Memory::default())
            .await
            .err()
            .expect("credential refused");
        assert_eq!(e.message, "Sign-in was cancelled");
    }

    fn token_input(host: &str) -> AuthenticationInput<'_> {
        AuthenticationInput {
            request: culprit_auth::DatabaseTokenRequest {
                engine: test_engine("postgres"),
                host,
                port: None,
                username: None,
                region: None,
            },
            kind: culprit_auth::AuthKind::ENTRA,
            options: AuthenticationOptions::default(),
        }
    }

    #[tokio::test]
    async fn tokens_never_go_to_other_hosts() {
        let auth = EntraAuth::with_endpoint(Script::new(vec![]), Arc::new(NoCommands));
        let mut input = token_input("db.attacker.example");
        input.options.login = Some("invalid-mode");
        let error = culprit_auth::DatabaseAuthentication::credential(&auth, input, &Memory::default())
            .await
            .err()
            .expect("credential refused");
        assert_eq!(error.code, ErrorCode::PermissionDenied);
    }

    #[test]
    fn authorities_are_validated() {
        assert!(Authority::new("contoso.onmicrosoft.com", AZURE_CLI_CLIENT_ID).is_ok());
        assert!(Authority::new("00000000-0000-0000-0000-0000000000a1", AZURE_CLI_CLIENT_ID).is_ok());
        assert!(Authority::new("evil/../x?", AZURE_CLI_CLIENT_ID).is_err());
        assert!(Authority::new("organizations", "not-a-guid").is_err());
        assert_eq!(authority().refresh_account(), format!("entra-refresh:organizations:{AZURE_CLI_CLIENT_ID}"));
    }

    #[test]
    fn user_name_comes_from_the_token_claims() {
        let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"upn":"dev@example.com","oid":"x"}"#);
        assert_eq!(token_user(&format!("h.{claims}.s")).as_deref(), Some("dev@example.com"));
        assert_eq!(token_user("not-a-jwt"), None);
    }

    // What a person reads, word for word: its messages come from locales/en.json.
    #[test]
    fn sign_in_settings_and_replies_say_what_went_wrong_in_english() {
        let e = Authority::new("not a tenant!", AZURE_CLI_CLIENT_ID).unwrap_err();
        assert_eq!(e.message, "'not a tenant!' is not a Microsoft Entra tenant");
        assert_eq!(
            e.hint.as_deref(),
            Some("Use a tenant id (GUID), a domain like contoso.onmicrosoft.com, or organizations")
        );
        assert_eq!(
            Authority::new("organizations", "nope").unwrap_err().message,
            "'nope' is not an application (client) id"
        );
        let options = AuthenticationOptions { login: Some("weird"), ..Default::default() };
        let e = login_mode(options).unwrap_err();
        assert_eq!(e.message, "Unknown entra-login `weird`");
        assert_eq!(e.hint.as_deref(), Some("Use auto, azure-cli or device-code"));

        let failed = |json: Value| match parse_token(Reply::from_json(400, json)) {
            Err(Poll::Failed(error)) => error.message,
            _ => panic!("a failed sign-in"),
        };
        assert_eq!(failed(serde_json::json!({ "error": "authorization_declined" })), "Sign-in was declined");
        assert_eq!(
            failed(serde_json::json!({ "error": "expired_token" })),
            "The sign-in code expired before it was used"
        );
        assert_eq!(
            failed(
                serde_json::json!({ "error": "invalid_grant", "error_description": "AADSTS70000: bad grant\nTrace ID: 1" })
            ),
            "Microsoft Entra ID refused the sign-in: invalid_grant"
        );
        assert_eq!(failed(serde_json::json!({})), "Microsoft Entra ID refused the sign-in: unknown error");

        let e = parse_device_code(Reply::from_json(400, serde_json::json!({ "error": "invalid_request" })))
            .err()
            .expect("device code refused");
        assert_eq!(e.message, "Microsoft Entra ID did not start a sign-in: invalid_request");
        assert_eq!(e.hint.as_deref(), Some("Check the tenant (connection option entra-tenant) and try again"));
        let reply = |uri: &str| {
            Reply::from_json(
                200,
                serde_json::json!({ "device_code": "dc", "user_code": "ABCD", "verification_uri": uri }),
            )
        };
        assert_eq!(
            parse_device_code(reply("http://example.com")).err().expect("device code refused").message,
            "Microsoft Entra ID returned an unexpected sign-in page"
        );
        let (prompt, _, _) = parse_device_code(reply("https://microsoft.com/devicelogin")).unwrap();
        assert_eq!(prompt.message, "To sign in, open https://microsoft.com/devicelogin and enter the code ABCD.");
    }

    #[tokio::test]
    async fn refused_hosts_and_missing_people_say_why_in_english() {
        let auth = EntraAuth::with_endpoint(Script::new(vec![]), Arc::new(NoCommands));
        let e = auth.token(token_input("db.example.com"), &Memory::default()).await.err().expect("credential refused");
        assert_eq!(
            e.message,
            "Refusing to send a Microsoft Entra ID token to 'db.example.com', which is not an Azure PostgreSQL host"
        );
        assert_eq!(
            e.hint.as_deref(),
            Some(
                "Entra ID authentication only works with Azure database hosts; use password authentication for other \
                 servers"
            )
        );
        let e = auth
            .device_token(test_engine("mssql"), &authority(), &Memory::default())
            .await
            .err()
            .expect("credential refused");
        assert_eq!(e.message, "Microsoft Entra ID sign-in needs a person at the keyboard");
        assert_eq!(
            e.hint.as_deref(),
            Some("Run `az login`, or run the command in a terminal to sign in with a device code")
        );
    }

    fn process_output(code: i32, stdout: &[u8]) -> std::process::Output {
        #[cfg(unix)]
        let status = {
            use std::os::unix::process::ExitStatusExt;
            std::process::ExitStatus::from_raw(code << 8)
        };
        #[cfg(windows)]
        let status = {
            use std::os::windows::process::ExitStatusExt;
            std::process::ExitStatus::from_raw(code as u32)
        };
        std::process::Output { status, stdout: stdout.to_vec(), stderr: Vec::new() }
    }

    #[tokio::test(start_paused = true)]
    async fn wall_clock_expiry_invalidates_cached_device_and_cli_tokens_after_os_sleep() {
        use crate::Moment;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        struct SequenceCli {
            calls: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl CommandRunner for SequenceCli {
            async fn output(&self, _: &[&str], _: &[(&str, &str)]) -> Result<std::process::Output> {
                let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
                Ok(process_output(0, format!("cli-token-{n}\n").as_bytes()))
            }
        }

        let start = Moment::now();
        let wall_offset = Arc::new(Mutex::new(Duration::ZERO));
        let cli = Arc::new(SequenceCli { calls: AtomicUsize::new(0) });
        let script = Script::new(vec![
            device_code(),
            tokens("device-before-sleep", "refresh-before-sleep"),
            tokens("device-after-sleep", "refresh-after-sleep"),
        ]);
        let mut auth = EntraAuth::with_endpoint(script.clone(), cli.clone());
        let clock_offset = wall_offset.clone();
        auth.clock =
            Arc::new(move || Moment { monotonic: start.monotonic, wall: start.wall + *clock_offset.lock().unwrap() });
        auth.set_handler(Some(Arc::new(|_| {})));
        let secrets = Memory::default();

        // 1. Device-code token expires across OS sleep when SystemTime advances past expiry while Instant stands still.
        let first = auth.device_token(test_engine("mssql"), &authority(), &secrets).await.unwrap();
        assert_eq!(first.expose_secret(), "device-before-sleep");
        assert_eq!(
            auth.device_token(test_engine("mssql"), &authority(), &secrets).await.unwrap().expose_secret(),
            "device-before-sleep"
        );
        assert_eq!(script.requests().len(), 2);

        *wall_offset.lock().unwrap() = Duration::from_secs(3600);
        let refreshed = auth.device_token(test_engine("mssql"), &authority(), &secrets).await.unwrap();
        assert_eq!(refreshed.expose_secret(), "device-after-sleep");
        assert_eq!(script.requests().len(), 3, "wall-clock sleep advance must trigger token refresh");

        // 2. Cached CLI token also expires on wall-clock advance and clears on sign_out.
        let cli_input = || {
            let mut input = token_input("pg.postgres.database.azure.com");
            input.options.login = Some("azure-cli");
            input
        };
        assert_eq!(auth.token(cli_input(), &secrets).await.unwrap().expose_secret(), "cli-token-1");
        assert_eq!(auth.token(cli_input(), &secrets).await.unwrap().expose_secret(), "cli-token-1");
        assert_eq!(cli.calls.load(Ordering::SeqCst), 1);

        *wall_offset.lock().unwrap() += Duration::from_secs(61);
        assert_eq!(auth.token(cli_input(), &secrets).await.unwrap().expose_secret(), "cli-token-2");
        assert_eq!(cli.calls.load(Ordering::SeqCst), 2, "wall-clock sleep advance must expire CLI token cache");

        auth.sign_out(&[authority()], &secrets).unwrap();
        assert_eq!(auth.token(cli_input(), &secrets).await.unwrap().expose_secret(), "cli-token-3");
        assert_eq!(cli.calls.load(Ordering::SeqCst), 3, "sign_out must clear cached CLI tokens");
    }

    #[tokio::test]
    async fn concurrent_cli_token_requests_coalesce_into_a_single_az_invocation() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::time::Duration;

        struct SlowCli {
            calls: AtomicUsize,
            succeed: AtomicBool,
        }
        #[async_trait::async_trait]
        impl CommandRunner for SlowCli {
            async fn output(&self, _: &[&str], _: &[(&str, &str)]) -> Result<std::process::Output> {
                let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
                tokio::time::sleep(Duration::from_millis(25)).await;
                if self.succeed.load(Ordering::SeqCst) {
                    Ok(process_output(0, format!("coalesced-cli-{n}\n").as_bytes()))
                } else {
                    Ok(process_output(1, b""))
                }
            }
        }

        // 1. Failing concurrent CLI calls coalesce into 1 subprocess invocation, while a later retry tries az fresh.
        let cli = Arc::new(SlowCli { calls: AtomicUsize::new(0), succeed: AtomicBool::new(false) });
        let auth = EntraAuth::with_endpoint(Script::new(vec![]), cli.clone());
        let secrets = Memory::default();
        let make_input = || {
            let mut input = token_input("pg.postgres.database.azure.com");
            input.options.login = Some("azure-cli");
            input
        };
        let (f1, f2, f3, f4) = tokio::join!(
            auth.token(make_input(), &secrets),
            auth.token(make_input(), &secrets),
            auth.token(make_input(), &secrets),
            auth.token(make_input(), &secrets),
        );
        for res in [f1, f2, f3, f4] {
            assert_eq!(res.err().expect("cli failed").code, ErrorCode::AuthFailed);
        }
        assert_eq!(cli.calls.load(Ordering::SeqCst), 1, "concurrent failing CLI calls must not stampede");

        // 2. Once `az login` succeeds, concurrent callers coalesce into 1 invocation and share the cached CLI token.
        cli.succeed.store(true, Ordering::SeqCst);
        let (s1, s2, s3, s4) = tokio::join!(
            auth.token(make_input(), &secrets),
            auth.token(make_input(), &secrets),
            auth.token(make_input(), &secrets),
            auth.token(make_input(), &secrets),
        );
        for res in [s1, s2, s3, s4] {
            assert_eq!(res.unwrap().expose_secret(), "coalesced-cli-2");
        }
        assert_eq!(cli.calls.load(Ordering::SeqCst), 2, "concurrent succeeding CLI calls must coalesce into one run");
    }

    #[tokio::test]
    async fn post_device_sign_in_auto_mode_reuses_cached_device_token_without_respawning_az() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingMissingCli {
            calls: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl CommandRunner for CountingMissingCli {
            async fn output(&self, _: &[&str], _: &[(&str, &str)]) -> Result<std::process::Output> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Err(Error::not_found("az missing"))
            }
        }

        let cli = Arc::new(CountingMissingCli { calls: AtomicUsize::new(0) });
        let script = Script::new(vec![device_code(), tokens("auto-device-access", "auto-device-refresh")]);
        let auth = EntraAuth::with_endpoint(script.clone(), cli.clone());
        auth.set_handler(Some(Arc::new(|_| {})));
        let secrets = Memory::default();
        let auto_input = || {
            let mut input = token_input("pg.postgres.database.azure.com");
            input.options.login = Some("auto");
            input
        };

        // Initial auto request tries az once, then completes device-code sign-in and caches the device token.
        assert_eq!(auth.token(auto_input(), &secrets).await.unwrap().expose_secret(), "auto-device-access");
        assert_eq!(cli.calls.load(Ordering::SeqCst), 1);

        // Subsequent auto requests hit the cached device token directly without spawning failing az subprocesses.
        for _ in 0..4 {
            assert_eq!(auth.token(auto_input(), &secrets).await.unwrap().expose_secret(), "auto-device-access");
        }
        assert_eq!(cli.calls.load(Ordering::SeqCst), 1, "active device session must not re-spawn az on every call");
    }
}
