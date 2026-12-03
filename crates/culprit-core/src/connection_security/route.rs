//! Apply a TLS descriptor to a concrete connection route.

use super::normalized;
use crate::{
    AuthKind, ConnectionSecurity, ConnectionSecurityInfo, ConnectionSecuritySpec, ConnectionSpec, Error, Result,
    is_local_host, t,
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

/// Describe the options and defaults for a route using the supplied TLS descriptor.
pub fn describe_connection_security(
    security: &ConnectionSecuritySpec,
    spec: &ConnectionSpec,
) -> ConnectionSecurityInfo {
    let requires_verified_tls = requires_verified_tls(spec);
    let (default_mode, _) = route_default(security, spec);
    let mode = option(spec, &security.mode_aliases.iter().map(String::as_str).collect::<Vec<_>>())
        .map(|value| security.mode(&value).map_or(value.clone(), |mode| mode.value.clone()));
    let trust_server_certificate =
        security.trust_certificate_option.as_deref().and_then(|key| spec.flag(key)).unwrap_or(false);
    let selected = mode.as_deref().unwrap_or(default_mode);
    let effective_mode = if requires_verified_tls && security.mode(selected).is_none_or(|mode| !mode.verifies_identity)
    {
        security.default_mode.clone()
    } else {
        selected.into()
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

fn apply(security: &ConnectionSecuritySpec, spec: &mut ConnectionSpec, settings: &ConnectionSecurity) -> Result<()> {
    let info = describe_connection_security(security, spec);
    let value = settings.mode.as_deref().unwrap_or(&info.default_mode);
    let mode = security
        .mode(value)
        .ok_or_else(|| Error::invalid(t!("core.connection_security.unknown_mode", mode = value)))?;
    let supplied_certificate_options = settings.ca_certificate.is_some()
        || settings.certificate_hostname.is_some()
        || settings.trust_server_certificate;
    if (settings.trust_server_certificate
        && (!mode.allows_trust_certificate || security.trust_certificate_option.is_none()))
        || (settings.certificate_hostname.is_some() && security.hostname_option.is_none())
        || (settings.ca_certificate.is_some() && !mode.uses_ca)
        || (!mode.certificate_options && supplied_certificate_options)
    {
        return Err(Error::invalid(t!("core.connection_security.unsupported_certificate_options")));
    }
    if info.requires_verified_tls && (!mode.verifies_identity || settings.trust_server_certificate) {
        return Err(Error::invalid(t!("core.connection_security.verified_required")));
    }
    let mut names = vec![security.mode_option.as_str()];
    names.extend(security.mode_aliases.iter().map(String::as_str));
    names.extend(security.ca_aliases.iter().map(String::as_str));
    names.extend(["sslrootcert", "ssl-ca", "trustServerCertificateCA"]);
    names.extend(security.trust_certificate_option.as_deref());
    names.extend(security.hostname_option.as_deref());
    spec.options.retain(|key, _| !names.iter().any(|name| normalized(key) == normalized(name)));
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
    spec.engine?.spec().connection_security().map(|security| describe_connection_security(&security, spec))
}

pub fn apply_connection_security(spec: &mut ConnectionSpec, settings: &ConnectionSecurity) -> Result<()> {
    let security = spec.engine.and_then(|engine| engine.spec().connection_security());
    match security {
        Some(security) => apply(&security, spec, settings),
        None if settings == &ConnectionSecurity::default() => Ok(()),
        None => Err(Error::invalid(t!("core.connection_security.not_applicable"))),
    }
}
