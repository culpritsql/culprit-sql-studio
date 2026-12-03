//! Apply a TLS descriptor to a concrete connection route.

use super::normalized;
use crate::{
    AuthKind, ConnectionSecurity, ConnectionSecurityInfo, ConnectionSecurityMode, ConnectionSecuritySpec,
    ConnectionSpec, Error, ResolvedConnection, Result, is_local_host, t,
};

pub(super) fn option(spec: &ConnectionSpec, names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|name| {
            spec.options.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.clone())
        })
        .filter(|value| !value.trim().is_empty())
}

fn requires_verified_tls(spec: &ConnectionSpec) -> bool {
    matches!(spec.auth, AuthKind::Entra | AuthKind::AwsIam)
}

pub(super) fn route_default<'a>(security: &'a ConnectionSecuritySpec, spec: &ConnectionSpec) -> (&'a str, bool) {
    let local = !requires_verified_tls(spec) && is_local_host(&spec.host);
    let mode = if local { &security.local_default_mode } else { &security.default_mode };
    (mode, local)
}

pub(super) fn effective_raw_mode<'a>(
    security: &'a ConnectionSecuritySpec,
    spec: &ConnectionSpec,
    requested: Option<&'a ConnectionSecurityMode>,
) -> Option<&'a ConnectionSecurityMode> {
    requested.filter(|mode| !requires_verified_tls(spec) || mode.verifies_identity).or_else(|| {
        let (default, _) = route_default(security, spec);
        security.raw_mode(default)
    })
}

/// Describe the options and defaults for a route using the supplied TLS descriptor.
pub fn describe_connection_security(
    security: &ConnectionSecuritySpec,
    spec: &ConnectionSpec,
) -> ConnectionSecurityInfo {
    let requires_verified_tls = requires_verified_tls(spec);
    let (default_mode, _) = route_default(security, spec);
    let raw = security.raw_mode_options(spec).next().map(|(_, value)| value);
    let requested = raw.and_then(|value| security.raw_mode(value));
    let mode = raw.map(|value| requested.map_or_else(|| value.to_owned(), |mode| mode.value.clone()));
    let trust_server_certificate =
        security.trust_certificate_option.as_deref().and_then(|key| spec.flag(key)).unwrap_or(false);
    let effective_mode = match (raw, requested) {
        // An existing row can still be displayed so it can be repaired.
        (Some(unlisted), None) if !requires_verified_tls => unlisted.to_owned(),
        _ => effective_raw_mode(security, spec, requested)
            .map_or_else(|| default_mode.to_owned(), |mode| mode.value.clone()),
    };
    ConnectionSecurityInfo {
        settings: ConnectionSecurity {
            mode,
            ca_certificate: option(spec, &security.ca_aliases.iter().map(String::as_str).collect::<Vec<_>>()),
            trust_server_certificate,
            certificate_hostname: security.hostname_option.as_deref().and_then(|key| option(spec, &[key])),
        },
        default_mode: default_mode.into(),
        effective_mode,
        requires_verified_tls,
    }
}

pub(super) enum CertificateRefusal {
    UnusedCa,
    ForbiddenTrustOverride,
    CaWithTrustOverride,
    SystemCaNeedsIdentity,
    UnsupportedOptions,
}

impl ConnectionSecuritySpec {
    /// Check the route's effective TLS policy using this descriptor, preserving its raw options.
    #[cfg(not(target_family = "wasm"))]
    pub fn validate_route(&self, spec: &ConnectionSpec) -> Result<()> {
        let mode = self.resolve_raw_mode(spec)?;
        let trust_override = self.trust_certificate_option.as_deref().and_then(|key| spec.flag(key)).unwrap_or(false);
        let hostname = self.hostname_option.as_deref().and_then(|key| spec.option(key));
        // A native client can receive a raw path as supplied, including a whitespace-only filename.
        let ca = self.ca_aliases.iter().find_map(|name| spec.option(name)).filter(|value| !value.is_empty());
        self.validate_certificate_options(Some(mode), ca, hostname, trust_override)?;
        validate_verified_authentication(spec, mode, trust_override)
    }

    /// Check that the selected mode can honour the supplied certificate options.
    /// A native connector can pass the mode it decoded into its own configuration.
    pub fn validate_certificate_options(
        &self,
        mode: Option<&ConnectionSecurityMode>,
        ca: Option<&str>,
        hostname: Option<&str>,
        trust_override: bool,
    ) -> Result<()> {
        use CertificateRefusal::*;
        let supplied = trust_override || ca.is_some() || hostname.is_some();
        let refusal = if trust_override
            && (!mode.is_some_and(|mode| mode.allows_trust_certificate) || self.trust_certificate_option.is_none())
        {
            ForbiddenTrustOverride
        } else if ca.is_some_and(|path| self.is_system_ca(path)) && !mode.is_some_and(|mode| mode.verifies_identity) {
            SystemCaNeedsIdentity
        } else if ca.is_some() && !mode.is_some_and(|mode| mode.uses_ca) {
            UnusedCa
        } else if trust_override && ca.is_some_and(|ca| !ca.is_empty()) {
            CaWithTrustOverride
        } else if (hostname.is_some() && self.hostname_option.is_none())
            || (supplied && mode.is_some_and(|mode| !mode.certificate_options))
        {
            UnsupportedOptions
        } else {
            return Ok(());
        };
        Err(self.certificate_refusal(refusal, mode))
    }

    fn certificate_refusal(&self, _refusal: CertificateRefusal, _mode: Option<&ConnectionSecurityMode>) -> Error {
        let error = Error::invalid(t!("core.connection_security.unsupported_certificate_options"));
        #[cfg(not(target_family = "wasm"))]
        let error = match super::refusal_hint::hint(self, _refusal, _mode) {
            Some(hint) => error.with_hint(hint),
            None => error,
        };
        error
    }
}

/// Check the route's effective TLS policy without rewriting its raw options.
#[cfg(not(target_family = "wasm"))]
pub fn validate_connection_security(spec: &ConnectionSpec) -> Result<()> {
    validate_route(spec, spec.engine.and_then(|engine| engine.spec().connection_security()).as_ref())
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
    let mut names = vec![security.mode_option.as_str()];
    names.extend(security.mode_aliases.iter().map(String::as_str));
    names.extend(security.ca_aliases.iter().map(String::as_str));
    names.extend(["sslrootcert", "ssl-ca", "trustServerCertificateCA"]);
    names.extend(security.trust_certificate_option.as_deref());
    names.extend(security.hostname_option.as_deref());
    spec.options.retain(|key, _| !names.iter().any(|name| normalized(key) == normalized(name)));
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
pub fn connection_security(spec: &ConnectionSpec) -> Option<ConnectionSecurityInfo> {
    connection_security_for(spec, spec.engine?.spec())
}

fn connection_security_for(spec: &ConnectionSpec, profile: &crate::Profile) -> Option<ConnectionSecurityInfo> {
    profile.connection_security().map(|security| describe_connection_security(&security, spec))
}

impl ResolvedConnection<'_> {
    /// Check the admitted route's TLS policy without changing its raw options.
    #[cfg(not(target_family = "wasm"))]
    pub fn validate_security(&self) -> Result<()> {
        validate_route(self.wire(), self.engine().spec().connection_security().as_ref())
    }

    pub fn connection_security(&self) -> Option<ConnectionSecurityInfo> {
        connection_security_for(self.wire(), self.engine().spec())
    }
}

pub fn apply_connection_security(spec: &mut ConnectionSpec, settings: &ConnectionSecurity) -> Result<()> {
    let security = spec.engine.and_then(|engine| engine.spec().connection_security());
    settings.apply_with_descriptor(spec, security.as_ref())
}

impl ConnectionSecurity {
    pub fn apply_in(&self, spec: &mut ConnectionSpec, engine: crate::ResolvedEngine) -> Result<()> {
        let connection = ResolvedConnection::open(spec, engine)?;
        let security = connection.engine().spec().connection_security();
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
