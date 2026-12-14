//! Runtime connection inputs, forwarding, and route-specific TLS option resolution.

mod certificate_options;
mod security;
pub use certificate_options::validate_certificate_options;
pub use security::{
    ConnectionSecurity, ConnectionSecurityInfo, ConnectionSecuritySpecExt, ResolvedConnection,
    describe_connection_security,
};

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use culprit_model::{EngineId, Environment, Error, ErrorCode, Result, Secret};

/// System OpenSSH routing. The destination is `[user@]host` or an alias in the user's SSH configuration.
/// An omitted port uses that configuration (normally 22); an omitted identity file uses its keys and agent.
/// Passphrases are handled by the SSH agent, never stored here.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SshConfig {
    pub destination: String,
    pub port: Option<u16>,
    pub identity_file: Option<String>,
}

/// A runtime route to a database. The logical hostname remains the identity for TLS, tokens and cloud metadata.
/// Implementations own their forwarding resources until the last provider releases this handle. A SQL Server
/// gateway may request another endpoint after a validated redirect; that connection must follow the same route.
#[async_trait::async_trait]
pub trait ConnectionTransport: Send + Sync {
    async fn endpoint(&self, host: &str, port: u16) -> Result<ConnectionEndpoint>;
}

/// Diagnostics and cancellation for one physical connection attempt, never shared by hostname or another dial.
/// Dropping the last handle may cancel a listener that has not accepted its database socket yet.
pub trait ConnectionAttempt: Send + Sync {
    fn failure(&self) -> Option<Error>;
}

/// A dial address and its attempt owner. Retain this until the driver finishes connecting, including TLS and login.
pub struct ConnectionEndpoint {
    pub address: SocketAddr,
    pub attempt: Option<Arc<dyn ConnectionAttempt>>,
}

impl ConnectionEndpoint {
    pub fn new(address: SocketAddr) -> Self {
        Self { address, attempt: None }
    }

    pub fn failure(&self) -> Option<Error> {
        self.attempt.as_ref().and_then(|attempt| attempt.failure())
    }
}

pub fn transport_error(endpoint: Option<&ConnectionEndpoint>, error: Error) -> Error {
    if matches!(error.code, ErrorCode::ConnectionFailed | ErrorCode::Timeout)
        && let Some(failure) = endpoint.and_then(ConnectionEndpoint::failure)
    {
        return failure;
    }
    error
}

pub use culprit_model::AuthKind;

/// Everything a provider needs to open connections. Secrets are resolved by the engine at connect time and never persisted here.
#[derive(Deserialize, TS, Default)]
pub struct ConnectionSpec {
    pub engine: Option<EngineId>,
    pub host: String,
    pub port: Option<u16>,
    pub database: Option<String>,
    pub user: Option<String>,
    pub auth: AuthKind,
    pub environment: Environment,
    /// Driver options such as `encrypt`, `trustServerCertificate`, `sslmode`.
    pub options: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub ssh: Option<SshConfig>,
    /// Runtime-only; serialized input cannot redirect a connection or supply a forwarding owner.
    #[serde(skip)]
    #[ts(skip)]
    pub transport: Option<Arc<dyn ConnectionTransport>>,
    /// The exact option names that selected the bundled RDS authorities on this runtime route.
    #[serde(skip)]
    #[ts(skip)]
    pub bundled_rds_ca_options: BTreeSet<String>,
    #[serde(skip)]
    #[ts(skip)]
    pub password: Option<Secret>,
    #[serde(skip)]
    #[ts(skip)]
    pub token: Option<Secret>,
}

/// A file path as a person writes it, with `~/` meaning their home folder (e.g., a local database file).
pub fn expand_home(path: &str) -> std::path::PathBuf {
    expand_home_with(path, std::env::var_os("HOME"), std::env::home_dir)
}

/// Expand a leading `~/` against an explicit `HOME` value or a platform fallback.
///
/// Bare `~` and `~user/...` paths are returned verbatim, and any `..` segments after `~/`
/// are joined onto the resolved home without lexical normalization.
pub fn expand_home_with(
    path: &str,
    env_home: Option<std::ffi::OsString>,
    platform_home: impl FnOnce() -> Option<std::path::PathBuf>,
) -> std::path::PathBuf {
    let Some(relative) = path.strip_prefix("~/") else { return path.into() };
    let home = env_home.map(std::path::PathBuf::from).or_else(platform_home);
    home.map_or_else(|| path.into(), |home| home.join(relative))
}

/// A database on this machine (loopback or a local socket). Only these default to opportunistic TLS; every other host
/// gets a verified certificate unless the connection string explicitly asks for less.
pub fn is_local_host(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    if host == "localhost" || host.ends_with(".localhost") || host.starts_with('/') {
        return true;
    }
    host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

impl ConnectionSpec {
    pub fn check_transport(&self) -> Result<()> {
        if self.ssh.is_some() && self.transport.is_none() {
            return Err(Error::invalid("SSH forwarding has not been initialized")
                .with_hint("Open this connection through Culprit's Workspace so its SSH route is managed"));
        }
        Ok(())
    }

    pub fn option(&self, key: &str) -> Option<&str> {
        self.option_entry(key).map(|(_, value)| value)
    }

    pub fn option_entry(&self, key: &str) -> Option<(&str, &str)> {
        self.options.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

impl ConnectionSpec {
    /// An independent provider or session that must retain the resolved credentials.
    pub fn copy_with_credentials(&self) -> Self {
        Self {
            engine: self.engine.clone(),
            host: self.host.clone(),
            port: self.port,
            database: self.database.clone(),
            user: self.user.clone(),
            auth: self.auth.clone(),
            environment: self.environment,
            options: self.options.clone(),
            ssh: self.ssh.clone(),
            transport: self.transport.clone(),
            bundled_rds_ca_options: self.bundled_rds_ca_options.clone(),
            password: self.password.as_ref().map(Secret::copy_secret),
            token: self.token.as_ref().map(Secret::copy_secret),
        }
    }
}

use culprit_model::{ConnectionSecurityMode, ConnectionSecuritySpec, message};

pub fn option(spec: &ConnectionSpec, names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|name| {
            spec.options.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.clone())
        })
        .filter(|value| !value.trim().is_empty())
}

pub fn requires_verified_tls(spec: &ConnectionSpec) -> bool {
    spec.auth.uses_token_provider()
}

pub fn route_default<'a>(security: &'a ConnectionSecuritySpec, spec: &ConnectionSpec) -> (&'a str, bool) {
    let local = !requires_verified_tls(spec) && is_local_host(&spec.host);
    let mode = if local { &security.local_default_mode } else { &security.default_mode };
    (mode, local)
}

fn effective_raw_mode<'a>(
    security: &'a ConnectionSecuritySpec,
    spec: &ConnectionSpec,
    requested: Option<&'a ConnectionSecurityMode>,
) -> Option<&'a ConnectionSecurityMode> {
    requested.or_else(|| {
        let (default, _) = route_default(security, spec);
        security.raw_mode(default)
    })
}

/// A saved row can contain a mode the current descriptor does not support.
/// Only an editor may display that value. Opening or reviewing the route requires a known mode.
enum ModeUse {
    Edit,
    Validate,
}

struct ExplicitMode<'profile, 'route> {
    raw: &'route str,
    declared: Option<&'profile ConnectionSecurityMode>,
}

impl ExplicitMode<'_, '_> {
    fn agrees_with(&self, other: &Self) -> bool {
        match (self.declared, other.declared) {
            (Some(first), Some(next)) => first.value == next.value,
            (None, None) => self.raw.eq_ignore_ascii_case(other.raw),
            _ => false,
        }
    }
}

fn mode_option<'a>(security: &'a ConnectionSecuritySpec, key: &str) -> Option<&'a str> {
    std::iter::once(&security.mode_option)
        .chain(&security.mode_aliases)
        .find(|name| key.eq_ignore_ascii_case(name))
        .map(String::as_str)
}

fn explicit_mode<'profile, 'route>(
    security: &'profile ConnectionSecuritySpec,
    spec: &'route ConnectionSpec,
    purpose: ModeUse,
) -> Result<Option<ExplicitMode<'profile, 'route>>> {
    let mut selected: Option<ExplicitMode<'_, '_>> = None;
    for (key, raw) in &spec.options {
        let Some(option) = mode_option(security, key) else { continue };
        let declared = security.raw_mode(raw);
        match purpose {
            ModeUse::Validate if raw.trim().is_empty() || declared.is_none() => {
                return Err(unknown_raw_mode(security, option));
            }
            ModeUse::Edit if raw.trim().is_empty() => {
                return Err(unknown_raw_mode(security, &security.mode_option));
            }
            _ => {}
        }
        let candidate = ExplicitMode { raw, declared };
        if let Some(first) = &selected {
            if !first.agrees_with(&candidate) {
                return Err(conflicting_option(&security.mode_option));
            }
        } else {
            selected = Some(candidate);
        }
    }
    Ok(selected)
}

/// Display-only projection of the saved mode. Drivers must use resolve_raw_mode.
pub struct SavedRouteMode<'a> {
    pub configured: Option<&'a str>,
    pub default: &'a str,
    pub effective: &'a str,
    pub requires_verified_tls: bool,
}

pub fn saved_route_mode<'a>(
    security: &'a ConnectionSecuritySpec,
    spec: &'a ConnectionSpec,
) -> Result<SavedRouteMode<'a>> {
    let selection = explicit_mode(security, spec, ModeUse::Edit)?;
    let requested = selection.as_ref().and_then(|mode| mode.declared);
    let configured = selection.map(|mode| mode.declared.map_or(mode.raw, |known| known.value.as_str()));
    let (default, _) = route_default(security, spec);
    let requires_verified_tls = requires_verified_tls(spec);
    let effective = match (configured, requested) {
        (Some(unlisted), None) if !requires_verified_tls => unlisted,
        _ => effective_raw_mode(security, spec, requested).map_or(default, |mode| mode.value.as_str()),
    };
    Ok(SavedRouteMode { configured, default, effective, requires_verified_tls })
}

/// Resolve only declared TLS modes, without applying route or authentication defaults.
pub fn resolve_explicit_raw_mode<'a>(
    descriptor: &'a ConnectionSecuritySpec,
    spec: &ConnectionSpec,
) -> Result<Option<&'a ConnectionSecurityMode>> {
    Ok(explicit_mode(descriptor, spec, ModeUse::Validate)?.and_then(|mode| mode.declared))
}

/// Resolve declared raw modes before applying an authentication or route default.
///
/// Token-based authentication defaults to full verification when no mode is configured,
/// and refuses any explicit mode that does not verify the server's identity rather than
/// silently upgrading it.
pub fn resolve_raw_mode<'a>(
    descriptor: &'a ConnectionSecuritySpec,
    spec: &ConnectionSpec,
) -> Result<&'a ConnectionSecurityMode> {
    let requires_verified = requires_verified_tls(spec);
    let selected = resolve_explicit_raw_mode(descriptor, spec)?;
    if requires_verified && selected.is_some_and(|mode| !mode.verifies_identity) {
        return Err(Error::invalid(culprit_model::t!("core.connection_security.verified_required")));
    }
    let resolved = effective_raw_mode(descriptor, spec, selected)
        .ok_or_else(|| unknown_raw_mode(descriptor, &descriptor.mode_option))?;
    if requires_verified && !resolved.verifies_identity {
        return Err(Error::invalid(culprit_model::t!("core.connection_security.verified_required")));
    }
    Ok(resolved)
}

/// Resolve a single non-empty CA option across declared aliases, rejecting empty/blank and conflicting values.
pub fn resolve_ca_option<'a>(
    security: &ConnectionSecuritySpec,
    spec: &'a ConnectionSpec,
) -> Result<Option<(&'a str, &'a str)>> {
    // Equal paths can have different provenance (configured file vs bundled roots).
    // Keep the profile's declared alias priority, independent of map order or casing.
    let mut selected: Option<(&'a str, &'a str)> = None;
    let mut selected_rank = usize::MAX;
    for (key, value) in &spec.options {
        let Some(rank) = security
            .ca_aliases
            .iter()
            .chain(std::iter::once(&security.ca_option))
            .position(|name| key.eq_ignore_ascii_case(name))
        else {
            continue;
        };
        if value.trim().is_empty() {
            return Err(invalid_option_value(&security.ca_option));
        }
        if let Some((_, existing)) = selected {
            let same = existing == value.as_str() || (security.is_system_ca(existing) && security.is_system_ca(value));
            if !same {
                return Err(certificate_conflict(&security.ca_option));
            }
        }
        if rank < selected_rank {
            selected = Some((key.as_str(), value.as_str()));
            selected_rank = rank;
        }
    }
    Ok(selected)
}

/// Single authoritative parser for boolean security flags (`true`/`yes`/`1`/`on` vs `false`/`no`/`0`/`off`).
pub fn parse_bool_flag(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" | "on" => Some(true),
        "false" | "no" | "0" | "off" => Some(false),
        _ => None,
    }
}

/// Resolve a boolean security option across all ASCII case-insensitive matches in `spec.options`.
/// Refuses invalid booleans (never silently `false`) and conflicting duplicate values.
pub fn resolve_flag_option(spec: &ConnectionSpec, names: &[&str]) -> Result<Option<bool>> {
    let canonical = names.first().copied().unwrap_or_default();
    let mut selected: Option<bool> = None;
    for (key, value) in &spec.options {
        if !names.iter().any(|name| key.eq_ignore_ascii_case(name)) {
            continue;
        }
        let parsed = parse_bool_flag(value).ok_or_else(|| invalid_flag_option(canonical))?;
        if let Some(existing) = selected {
            if existing != parsed {
                return Err(certificate_conflict(canonical));
            }
        } else {
            selected = Some(parsed);
        }
    }
    Ok(selected)
}

/// Resolve a single non-empty security option across all ASCII case-insensitive matches in `spec.options`,
/// refusing empty/blank values and conflicting values regardless of map sort order.
pub fn resolve_single_option<'a>(
    spec: &'a ConnectionSpec,
    names: &[&str],
    case_insensitive_value: bool,
) -> Result<Option<(&'a str, &'a str)>> {
    let canonical = names.first().copied().unwrap_or_default();
    let mut selected: Option<(&'a str, &'a str)> = None;
    for (key, value) in &spec.options {
        if !names.iter().any(|name| key.eq_ignore_ascii_case(name)) {
            continue;
        }
        if value.trim().is_empty() {
            return Err(invalid_option_value(canonical));
        }
        if let Some((_, existing)) = selected {
            let same = if case_insensitive_value {
                existing.trim().eq_ignore_ascii_case(value.trim())
            } else {
                existing == value.as_str()
            };
            if !same {
                return Err(certificate_conflict(canonical));
            }
        } else {
            selected = Some((key.as_str(), value.as_str()));
        }
    }
    Ok(selected)
}

fn conflicting_option(option: &str) -> Error {
    Error::invalid(message!("core.connection_security.conflicting_option", option = option))
}

fn certificate_conflict(option: &str) -> Error {
    Error::invalid(culprit_model::t!("core.connection_security.unsupported_certificate_options"))
        .with_hint(message!("core.connection_security.conflicting_option_hint", option = option))
}

pub fn invalid_flag_option(option: &str) -> Error {
    Error::invalid(culprit_model::t!("core.connection_security.unsupported_certificate_options"))
        .with_hint(message!("core.connection_security.invalid_flag_option_hint", option = option))
}

/// Typed refusal for an empty or unsupported security/authentication option value; names the key only.
pub fn invalid_option_value(option: &str) -> Error {
    Error::invalid(message!("core.connection_security.invalid_option_value", option = option))
}

/// Maximum byte length of an option key name safe to echo in diagnostics and review rows.
pub const MAX_SAFE_OPTION_NAME_LEN: usize = 64;

/// Whether an option key is safe to name in user-facing errors and review rows:
/// 1..=64 printable ASCII identifier characters (`A-Z`, `a-z`, `0-9`, `_`, `-`, `.`, or single internal spaces).
pub fn is_safe_option_name(option: &str) -> bool {
    let bytes = option.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SAFE_OPTION_NAME_LEN {
        return false;
    }
    let is_edge = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    if !bytes.first().is_some_and(is_edge) || !bytes.last().is_some_and(is_edge) {
        return false;
    }
    bytes.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b' '))
        && !bytes.windows(2).any(|pair| pair == b"  ")
}

/// Typed refusal for an undeclared connection option key without ever echoing its value.
/// Names the key only when [`is_safe_option_name`] holds; otherwise says "an option" without text.
pub fn unknown_option_error(option: &str) -> Error {
    if is_safe_option_name(option) {
        Error::invalid(message!("core.connection_security.unknown_option", option = option))
    } else {
        Error::invalid(culprit_model::t!("core.connection_security.unknown_option_unnamed"))
    }
}

/// Refuse any option in `spec.options` not declared by `profile`'s security spec, `connection_options`,
/// or a supported authentication kind, and refuse conflicting duplicates or empty auth option values.
/// Structured option maps have no ignored class.
pub fn validate_declared_options(profile: &culprit_model::Profile, spec: &ConnectionSpec) -> Result<()> {
    let security = profile.connection_security();
    let mut seen_non_security: std::collections::BTreeMap<&'static str, &str> = std::collections::BTreeMap::new();
    for (key, value) in &spec.options {
        let is_security = security.as_ref().is_some_and(|sec| {
            mode_option(sec, key).is_some()
                || key.eq_ignore_ascii_case(&sec.ca_option)
                || sec.ca_aliases.iter().any(|name| key.eq_ignore_ascii_case(name))
                || sec.trust_certificate_option.as_deref().is_some_and(|name| key.eq_ignore_ascii_case(name))
                || sec.hostname_option.as_deref().is_some_and(|name| key.eq_ignore_ascii_case(name))
        });
        if is_security {
            continue;
        }
        let Some(canonical) = profile.auth_option(key).or_else(|| profile.connection_option(key)) else {
            return Err(unknown_option_error(key));
        };
        if value.trim().is_empty() {
            return Err(invalid_option_value(canonical));
        }
        if let Some(&existing) = seen_non_security.get(canonical) {
            if existing.trim() != value.trim() {
                return Err(conflicting_option(canonical));
            }
        } else {
            seen_non_security.insert(canonical, value.as_str());
        }
    }
    Ok(())
}

pub fn unknown_raw_mode(descriptor: &ConnectionSecuritySpec, option: &str) -> Error {
    let modes = descriptor.modes.iter().map(|mode| mode.value.as_str()).collect::<Vec<_>>().join(", ");
    Error::invalid(message!("core.connection_security.unknown_raw_mode", option = option))
        .with_hint(message!("core.connection_security.unknown_raw_mode_hint", modes = modes))
}

/// Explain an exclusive trust set supplied to a native certificate verifier.
#[cfg(not(target_family = "wasm"))]
pub fn exclusive_ca_hint(
    security: &ConnectionSecuritySpec,
    spec: &ConnectionSpec,
    verifier_ca_key: Option<&str>,
) -> Option<culprit_model::i18n::Message> {
    let key = verifier_ca_key.filter(|_| security.ca_is_exclusive)?;
    let (stored_key, _) = spec.option_entry(key)?;
    Some(if spec.bundled_rds_ca_options.contains(stored_key) {
        message!("core.connection_security.exclusive_rds_ca_hint")
    } else {
        message!("core.connection_security.exclusive_ca_file_hint")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_security_spec() -> ConnectionSecuritySpec {
        serde_json::from_value(serde_json::json!({
            "modes": [
                {
                    "value": "disabled",
                    "aliases": [],
                    "label": "disabled",
                    "description": "disabled",
                    "allows_plaintext": true,
                    "verifies_identity": false,
                    "certificate_options": false,
                    "uses_ca": false,
                    "allows_trust_certificate": false,
                    "ca_verifies_certificate": false
                },
                {
                    "value": "verify_identity",
                    "aliases": [],
                    "label": "verify_identity",
                    "description": "verify_identity",
                    "allows_plaintext": false,
                    "verifies_identity": true,
                    "certificate_options": true,
                    "uses_ca": true,
                    "allows_trust_certificate": false,
                    "ca_verifies_certificate": false
                },
                {
                    "value": "verify_strict",
                    "aliases": [],
                    "label": "verify_strict",
                    "description": "verify_strict",
                    "allows_plaintext": false,
                    "verifies_identity": true,
                    "certificate_options": true,
                    "uses_ca": true,
                    "allows_trust_certificate": false,
                    "ca_verifies_certificate": false
                }
            ],
            "default_mode": "verify_identity",
            "local_default_mode": "disabled",
            "mode_option": "ssl-mode",
            "mode_aliases": ["ssl-mode", "ssl_mode"],
            "ca_option": "ssl-ca",
            "ca_aliases": ["ssl-ca", "ssl_ca"],
            "ca_is_exclusive": false,
            "trust_certificate_option": null,
            "hostname_option": null
        }))
        .unwrap()
    }

    #[test]
    fn equivalent_ca_paths_keep_the_profiles_alias_order_for_provenance() {
        let mut security = test_security_spec();
        let spec = ConnectionSpec {
            options: [("SSL_CA".into(), "root.pem".into()), ("ssl-ca".into(), "root.pem".into())].into_iter().collect(),
            ..Default::default()
        };
        assert_eq!(resolve_ca_option(&security, &spec).unwrap(), Some(("ssl-ca", "root.pem")));
        security.ca_aliases.reverse();
        assert_eq!(resolve_ca_option(&security, &spec).unwrap(), Some(("SSL_CA", "root.pem")));
    }

    #[test]
    fn unsupported_saved_modes_are_repairable_without_authorizing_the_route() {
        let security = test_security_spec();
        let mut spec = ConnectionSpec { host: "localhost".into(), auth: AuthKind::PASSWORD, ..Default::default() };
        spec.options.insert("ssl-mode".into(), "unlisted-471".into());
        spec.options.insert("SSL_MODE".into(), "UNLISTED-471".into());
        let saved = saved_route_mode(&security, &spec).unwrap();
        assert_eq!(saved.configured, Some("UNLISTED-471"));
        assert_eq!(saved.effective, "UNLISTED-471");
        assert_eq!(saved.default, "disabled");
        assert!(!saved.requires_verified_tls);
        assert!(resolve_explicit_raw_mode(&security, &spec).is_err());
        assert!(resolve_raw_mode(&security, &spec).is_err());

        spec.auth = AuthKind::AWS_IAM;
        let saved = saved_route_mode(&security, &spec).unwrap();
        assert_eq!(saved.configured, Some("UNLISTED-471"));
        assert_eq!(saved.effective, "verify_identity");
        assert_eq!(saved.default, "verify_identity");
        assert!(saved.requires_verified_tls);
        assert!(resolve_raw_mode(&security, &spec).is_err());

        for conflicting in [" ", "another-private-value", "disabled"] {
            spec.options.insert("ssl-mode".into(), conflicting.into());
            let Err(rejected) = saved_route_mode(&security, &spec) else { panic!("cannot choose one stored spelling") };
            assert_eq!(rejected.code, ErrorCode::InvalidInput);
            let error = serde_json::to_string(&rejected).unwrap();
            assert!(!error.contains("471"));
            assert!(!error.contains("another-private-value"));
            assert!(resolve_raw_mode(&security, &spec).is_err());
        }
    }

    #[test]
    fn resolve_raw_mode_rejects_conflicting_mode_aliases_on_every_auth_kind() {
        let security = test_security_spec();
        for (auth, first, second) in [
            (AuthKind::PASSWORD, "verify_identity", "disabled"),
            (AuthKind::PASSWORD, "disabled", "verify_identity"),
            (AuthKind::from_static("token"), "verify_identity", "verify_strict"),
        ] {
            let mut spec = ConnectionSpec { host: "db.example.test".into(), auth, ..Default::default() };
            spec.options.insert("ssl-mode".into(), first.into());
            spec.options.insert("ssl_mode".into(), second.into());
            let err = resolve_raw_mode(&security, &spec)
                .expect_err("conflicting mode aliases must be rejected regardless of auth kind");
            assert_eq!(err.code, ErrorCode::InvalidInput);
            assert!(saved_route_mode(&security, &spec).is_err());
        }

        // Agreeing aliases resolve normally.
        let mut agreeing =
            ConnectionSpec { host: "db.example.test".into(), auth: AuthKind::PASSWORD, ..Default::default() };
        agreeing.options.insert("ssl-mode".into(), "verify_identity".into());
        agreeing.options.insert("ssl_mode".into(), "VERIFY_IDENTITY".into());
        let strict = resolve_raw_mode(&security, &agreeing).unwrap();
        assert_eq!(strict.value, "verify_identity");
        let saved = saved_route_mode(&security, &agreeing).unwrap();
        assert_eq!(saved.configured, Some(strict.value.as_str()));
        assert_eq!(saved.effective, strict.value.as_str());
    }

    #[test]
    fn expand_home_with_respects_home_empty_home_and_platform_fallback() {
        use std::ffi::OsString;
        use std::path::{Path, PathBuf};

        let custom = PathBuf::from("custom-home");
        assert_eq!(
            expand_home_with("~/shop.db", Some(OsString::from("custom-home")), || unreachable!()),
            custom.join("shop.db")
        );
        assert_eq!(expand_home_with("~/shop.db", Some(OsString::from("")), || unreachable!()), Path::new("shop.db"));
        assert_eq!(
            expand_home_with("~/shop.db", None, || Some(PathBuf::from("platform-home"))),
            PathBuf::from("platform-home").join("shop.db")
        );
        assert_eq!(expand_home_with("~/shop.db", None, || None), Path::new("~/shop.db"));

        // Non-`~/` forms stay verbatim (including bare `~` and `~user/...`), and `..` after `~/` joins verbatim.
        assert_eq!(
            expand_home_with("shop.db", Some(OsString::from("custom-home")), || unreachable!()),
            Path::new("shop.db")
        );
        assert_eq!(expand_home_with("~", Some(OsString::from("custom-home")), || unreachable!()), Path::new("~"));
        assert_eq!(
            expand_home_with("~alice/shop.db", Some(OsString::from("custom-home")), || unreachable!()),
            Path::new("~alice/shop.db")
        );
        assert_eq!(
            expand_home_with("~/../other.db", Some(OsString::from("custom-home")), || unreachable!()),
            custom.join("../other.db")
        );
        assert_eq!(expand_home("shop.db"), Path::new("shop.db"));
        assert_eq!(expand_home("~"), Path::new("~"));
    }

    struct Route;
    #[async_trait::async_trait]
    impl ConnectionTransport for Route {
        async fn endpoint(&self, _: &str, _: u16) -> Result<ConnectionEndpoint> {
            Ok(ConnectionEndpoint::new("127.0.0.1:15432".parse().unwrap()))
        }
    }
    impl ConnectionAttempt for Route {
        fn failure(&self) -> Option<Error> {
            Some(Error::new(ErrorCode::ConnectionFailed, "SSH host key is not trusted"))
        }
    }

    #[test]
    fn serialized_input_cannot_supply_a_forwarding_owner_or_credentials() {
        let loaded: ConnectionSpec = serde_json::from_value(serde_json::json!({
            "engine": null, "host": "db.example.com", "database": null, "auth": "password",
            "environment": "development", "options": {}, "transport": {"address": "other.example:1234"},
            "password": "injected-password", "token": "injected-token"
        }))
        .unwrap();
        assert!(loaded.transport.is_none() && loaded.password.is_none() && loaded.token.is_none());
    }

    #[test]
    fn an_unresolved_ssh_route_cannot_fall_back_to_a_direct_connection() {
        let spec = ConnectionSpec {
            ssh: Some(SshConfig { destination: "bastion".into(), port: None, identity_file: None }),
            ..Default::default()
        };
        assert!(spec.check_transport().is_err());
        assert!(ConnectionSpec { transport: Some(Arc::new(Route)), ..spec }.check_transport().is_ok());
    }

    #[test]
    fn ssh_error_does_not_replace_a_database_authentication_rejection() {
        let endpoint =
            ConnectionEndpoint { address: "127.0.0.1:15432".parse().unwrap(), attempt: Some(Arc::new(Route)) };
        let auth = Error::new(ErrorCode::AuthFailed, "Database password rejected");
        assert_eq!(transport_error(Some(&endpoint), auth).code, ErrorCode::AuthFailed);
        let closed = Error::new(ErrorCode::ConnectionFailed, "Connection closed");
        assert_eq!(transport_error(Some(&endpoint), closed).message, "SSH host key is not trusted");
    }

    #[test]
    fn only_loopback_is_local() {
        for host in
            ["localhost", "127.0.0.1", "127.8.0.1", "::1", "[::1]", "api.localhost", "/var/run/mysqld/mysqld.sock"]
        {
            assert!(is_local_host(host), "{host}");
        }
        for host in ["db.example.com", "10.0.0.5", "192.168.1.10", "localhost.example.com", "0.0.0.0"] {
            assert!(!is_local_host(host), "{host}");
        }
    }
}
