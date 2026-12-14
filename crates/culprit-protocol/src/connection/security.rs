//! Non-secret connection security, resolved from the engine's supported options.

use culprit_model::{
    ResolvedEngine,
    cloud::aws::RDS_CA,
    connection_security::{ConnectionReview, ConnectionSecurityMode, ConnectionSecuritySpec, ReviewedTlsMode},
    error::{Error, Result},
    t,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{
    ConnectionSpec, requires_verified_tls, resolve_ca_option, resolve_explicit_raw_mode, resolve_flag_option,
    resolve_single_option, route_default, saved_route_mode, validate_declared_options,
};
#[cfg(not(target_family = "wasm"))]
use super::{exclusive_ca_hint, resolve_raw_mode};

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnectionSecurity {
    pub mode: Option<String>,
    pub ca_certificate: Option<String>,
    pub trust_server_certificate: bool,
    pub certificate_hostname: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
pub struct ConnectionSecurityInfo {
    pub settings: ConnectionSecurity,
    pub default_mode: String,
    pub effective_mode: String,
    pub requires_verified_tls: bool,
}

pub struct ResolvedConnection<'a> {
    wire: &'a ConnectionSpec,
    engine: ResolvedEngine,
}

impl<'a> ResolvedConnection<'a> {
    pub fn open(wire: &'a ConnectionSpec, engine: ResolvedEngine) -> Result<Self> {
        if wire.engine != Some(engine.id()) {
            return Err(Error::invalid(t!("collection.invalid_source")));
        }
        Ok(Self { wire, engine })
    }

    pub fn wire(&self) -> &'a ConnectionSpec {
        self.wire
    }

    pub fn engine(&self) -> ResolvedEngine {
        self.engine
    }

    /// Check the admitted route's TLS policy and declared options without changing its raw options.
    #[cfg(not(target_family = "wasm"))]
    pub fn validate_security(&self) -> Result<()> {
        validate_declared_options(self.engine().spec(), self.wire())?;
        validate_route(self.wire(), self.engine().spec().connection_security().as_ref())
    }

    pub fn connection_security(&self) -> Result<Option<ConnectionSecurityInfo>> {
        connection_security_for(self.wire(), self.engine().spec())
    }

    /// Describe the prepared row, including whether the TLS mode came from the source.
    pub fn review(&self, imported_mode: bool, source_tls_not_imported: bool) -> Result<ConnectionReview> {
        let engine = self.engine();
        let spec = self.wire();
        let profile = engine.spec();
        validate_declared_options(profile, spec)?;
        let mut trust_server_certificate = None;
        let mut certificate_hostname = None;
        let mut ca_certificate = None;
        let mut bundled_rds_ca = false;
        let mut ca_extends_default_roots = false;
        let mut weaker_than_default = false;
        let mut tls_mode = ReviewedTlsMode::NotApplicable;
        if let Some(security) = profile.connection_security() {
            let (default, local) = route_default(&security, spec);
            let default = security.raw_mode(default).expect("a descriptor declares its route defaults");
            let explicit = resolve_explicit_raw_mode(&security, spec)?;
            trust_server_certificate = security
                .trust_certificate_option
                .as_deref()
                .map(|key| resolve_flag_option(spec, &[key]))
                .transpose()?
                .flatten();
            certificate_hostname = security
                .hostname_option
                .as_deref()
                .map(|key| resolve_single_option(spec, &[key], true))
                .transpose()?
                .flatten()
                .map(|(_, value)| value.to_owned());
            let ca = resolve_ca_option(&security, spec)?.map(|(_, value)| value.to_owned());
            bundled_rds_ca = ca.as_deref() == Some(RDS_CA);
            ca_extends_default_roots = ca.is_some() && !security.ca_is_exclusive;
            ca_certificate = ca.filter(|_| !bundled_rds_ca);
            let mode = explicit.unwrap_or(default);
            weaker_than_default = mode.is_weaker_than(default, trust_server_certificate == Some(true));
            tls_mode = if imported_mode && explicit.is_some() {
                ReviewedTlsMode::Explicit { id: mode.value.clone(), label_key: mode.label.clone() }
            } else {
                ReviewedTlsMode::Default { id: mode.value.clone(), label_key: mode.label.clone(), local }
            };
        }
        Ok(ConnectionReview {
            engine: engine.id(),
            host: spec.host.clone(),
            port: spec.port,
            database: spec.database.clone(),
            user: spec.user.clone(),
            auth: spec.auth.clone(),
            tls_mode,
            certificate_hostname,
            trust_server_certificate,
            application_intent: profile.application_intent_option().and_then(|canonical| {
                spec.options
                    .iter()
                    .find(|(key, _)| profile.connection_option(key) == Some(canonical))
                    .map(|(_, value)| value.trim().to_owned())
            }),
            bundled_rds_ca,
            weaker_than_default,
            default_port: spec.port.is_none().then(|| profile.default_port()).flatten(),
            aws_region: spec
                .options
                .iter()
                .find(|(key, _)| {
                    profile.auth_option(key) == Some(culprit_model::auth_kind::AWS_REGION_OPTION)
                        || profile.connection_option(key) == Some(culprit_model::auth_kind::AWS_REGION_OPTION)
                })
                .map(|(_, value)| value.trim().to_owned()),
            ca_certificate,
            ca_extends_default_roots,
            source_tls_not_imported,
        })
    }
}

/// Describe the options and defaults for a route using the supplied TLS descriptor.
pub fn describe_connection_security(
    security: &ConnectionSecuritySpec,
    spec: &ConnectionSpec,
) -> Result<ConnectionSecurityInfo> {
    let route = saved_route_mode(security, spec)?;
    let mode = route.configured.map(str::to_owned);
    let trust_server_certificate = match security.trust_certificate_option.as_deref() {
        Some(target) => resolve_flag_option(spec, &[target])?.unwrap_or(false),
        None => false,
    };
    let ca_certificate = resolve_ca_option(security, spec)?.map(|(_, value)| value.to_owned());
    let certificate_hostname = security
        .hostname_option
        .as_deref()
        .map(|key| resolve_single_option(spec, &[key], true))
        .transpose()?
        .flatten()
        .map(|(_, value)| value.to_owned());
    Ok(ConnectionSecurityInfo {
        settings: ConnectionSecurity { mode, ca_certificate, trust_server_certificate, certificate_hostname },
        default_mode: route.default.to_owned(),
        effective_mode: route.effective.to_owned(),
        requires_verified_tls: route.requires_verified_tls,
    })
}

/// Route checks that combine portable TLS metadata with the connection being opened.
pub trait ConnectionSecuritySpecExt {
    #[cfg(not(target_family = "wasm"))]
    fn resolve_raw_mode<'a>(&'a self, spec: &ConnectionSpec) -> Result<&'a ConnectionSecurityMode>;

    /// Explain an exclusive trust set supplied to a native certificate verifier.
    #[cfg(not(target_family = "wasm"))]
    fn exclusive_ca_hint(
        &self,
        spec: &ConnectionSpec,
        verifier_ca_key: Option<&str>,
    ) -> Option<culprit_model::i18n::Message>;

    #[cfg(not(target_family = "wasm"))]
    fn validate_route(&self, spec: &ConnectionSpec) -> Result<()>;

    fn validate_certificate_options(
        &self,
        mode: Option<&ConnectionSecurityMode>,
        ca: Option<&str>,
        hostname: Option<&str>,
        trust_override: bool,
    ) -> Result<()>;
}

impl ConnectionSecuritySpecExt for ConnectionSecuritySpec {
    #[cfg(not(target_family = "wasm"))]
    fn resolve_raw_mode<'a>(&'a self, spec: &ConnectionSpec) -> Result<&'a ConnectionSecurityMode> {
        resolve_raw_mode(self, spec)
    }

    #[cfg(not(target_family = "wasm"))]
    fn exclusive_ca_hint(
        &self,
        spec: &ConnectionSpec,
        verifier_ca_key: Option<&str>,
    ) -> Option<culprit_model::i18n::Message> {
        exclusive_ca_hint(self, spec, verifier_ca_key)
    }

    /// Check the route's effective TLS policy using this descriptor, preserving its raw options.
    #[cfg(not(target_family = "wasm"))]
    fn validate_route(&self, spec: &ConnectionSpec) -> Result<()> {
        let mode = resolve_raw_mode(self, spec)?;
        let trust_override = match self.trust_certificate_option.as_deref() {
            Some(key) => resolve_flag_option(spec, &[key])?.unwrap_or(false),
            None => false,
        };
        let hostname = match self.hostname_option.as_deref() {
            Some(key) => resolve_single_option(spec, &[key], true)?.map(|(_, value)| value),
            None => None,
        };
        // A native client can receive a raw path as supplied, including a whitespace-only filename.
        let ca = resolve_ca_option(self, spec)?.map(|(_, value)| value);
        self.validate_certificate_options(Some(mode), ca, hostname, trust_override)?;
        validate_verified_authentication(spec, mode, trust_override)
    }

    /// Check that the selected mode can honour the supplied certificate options.
    /// A native connector can pass the mode it decoded into its own configuration.
    fn validate_certificate_options(
        &self,
        mode: Option<&ConnectionSecurityMode>,
        ca: Option<&str>,
        hostname: Option<&str>,
        trust_override: bool,
    ) -> Result<()> {
        super::validate_certificate_options(self, mode, ca, hostname, trust_override)
    }
}

#[cfg(not(target_family = "wasm"))]
fn validate_route(spec: &ConnectionSpec, security: Option<&ConnectionSecuritySpec>) -> Result<()> {
    security.map_or(Ok(()), |security| security.validate_route(spec))
}

fn validate_verified_authentication(
    spec: &ConnectionSpec,
    mode: &ConnectionSecurityMode,
    trust_override: bool,
) -> Result<()> {
    if requires_verified_tls(spec) && (!mode.verifies_identity || trust_override) {
        return Err(Error::invalid(t!("core.connection_security.verified_required")));
    }
    Ok(())
}

fn apply(security: &ConnectionSecuritySpec, spec: &mut ConnectionSpec, settings: &ConnectionSecurity) -> Result<()> {
    let (default, _) = route_default(security, spec);
    let value = settings.mode.as_deref().unwrap_or(default);
    let mode = security
        .mode(value)
        .ok_or_else(|| Error::invalid(t!("core.connection_security.unknown_mode", mode = value)))?;
    security.validate_certificate_options(
        Some(mode),
        settings.ca_certificate.as_deref().map(str::trim),
        settings.certificate_hostname.as_deref(),
        settings.trust_server_certificate,
    )?;
    validate_verified_authentication(spec, mode, settings.trust_server_certificate)?;
    let mut names = vec![security.mode_option.as_str(), security.ca_option.as_str()];
    names.extend(security.mode_aliases.iter().map(String::as_str));
    names.extend(security.ca_aliases.iter().map(String::as_str));
    names.extend(security.trust_certificate_option.as_deref());
    names.extend(security.hostname_option.as_deref());
    spec.options.retain(|key, _| !names.iter().any(|name| key.eq_ignore_ascii_case(name)));
    spec.bundled_rds_ca_options.clear();
    if settings.mode.is_some() {
        spec.options.insert(security.mode_option.clone(), mode.value.clone());
    }
    if let Some(path) = settings.ca_certificate.as_deref().filter(|path| !path.trim().is_empty()) {
        spec.options.insert(security.ca_option.clone(), path.trim().into());
    }
    if let Some(key) = &security.trust_certificate_option
        && settings.trust_server_certificate
    {
        spec.options.insert(key.clone(), "true".into());
    }
    if let (Some(key), Some(hostname)) = (&security.hostname_option, &settings.certificate_hostname)
        && !hostname.trim().is_empty()
    {
        spec.options.insert(key.clone(), hostname.trim().into());
    }
    Ok(())
}

fn connection_security_for(
    spec: &ConnectionSpec,
    profile: &culprit_model::Profile,
) -> Result<Option<ConnectionSecurityInfo>> {
    validate_declared_options(profile, spec)?;
    profile.connection_security().map(|security| describe_connection_security(&security, spec)).transpose()
}

impl ConnectionSecurity {
    pub fn apply_in(&self, spec: &mut ConnectionSpec, engine: ResolvedEngine) -> Result<()> {
        let connection = ResolvedConnection::open(spec, engine)?;
        let profile = connection.engine().spec();
        validate_declared_options(profile, spec)?;
        let security = profile.connection_security();
        self.apply_with_descriptor(spec, security.as_ref())
    }

    fn apply_with_descriptor(
        &self,
        spec: &mut ConnectionSpec,
        security: Option<&ConnectionSecuritySpec>,
    ) -> Result<()> {
        match security {
            Some(security) => apply(security, spec, self),
            None if self == &Self::default() => Ok(()),
            None => Err(Error::invalid(t!("core.connection_security.not_applicable"))),
        }
    }
}
