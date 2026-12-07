//! Apply a TLS descriptor to a concrete connection route.

use crate::{
    ConnectionSecurity, ConnectionSecurityInfo, ConnectionSecurityMode, ConnectionSecuritySpec, ConnectionSpec, Error,
    ResolvedConnection, Result, message, t,
};

use culprit_protocol::connection::{
    effective_raw_mode, requires_verified_tls, resolve_ca_option, resolve_flag_option, resolve_single_option,
    validate_declared_options,
};
#[cfg(not(target_family = "wasm"))]
use culprit_protocol::connection::{exclusive_ca_hint, resolve_raw_mode};
pub(super) use culprit_protocol::connection::route_default;

/// Describe the options and defaults for a route using the supplied TLS descriptor.
pub fn describe_connection_security(
    security: &ConnectionSecuritySpec,
    spec: &ConnectionSpec,
) -> Result<ConnectionSecurityInfo> {
    let requires_verified_tls = requires_verified_tls(spec);
    let (default_mode, _) = route_default(security, spec);
    let mut saw_empty = false;
    let mut raw: Option<&str> = None;
    let mut requested: Option<&ConnectionSecurityMode> = None;
    for (key, value) in &spec.options {
        if !key.eq_ignore_ascii_case(&security.mode_option)
            && !security.mode_aliases.iter().any(|name| key.eq_ignore_ascii_case(name))
        {
            continue;
        }
        if value.trim().is_empty() {
            saw_empty = true;
            continue;
        }
        let parsed = security.raw_mode(value);
        match (raw, requested, parsed) {
            (None, _, _) => {
                raw = Some(value);
                requested = parsed;
            }
            (Some(_), Some(existing), Some(next)) if existing.value == next.value => {}
            (Some(existing), None, None) if existing.eq_ignore_ascii_case(value) => {}
            _ => {
                return Err(Error::invalid(message!(
                    "core.connection_security.conflicting_option",
                    option = &security.mode_option
                )));
            }
        }
    }
    if saw_empty && raw.is_some() {
        return Err(Error::invalid(message!(
            "core.connection_security.conflicting_option",
            option = &security.mode_option
        )));
    }
    let mode = raw.map(|value| requested.map_or_else(|| value.to_owned(), |mode| mode.value.clone()));
    let trust_server_certificate = match security.trust_certificate_option.as_deref() {
        Some(target) => {
            let mut matches = spec.options.iter().filter(|(key, _)| key.eq_ignore_ascii_case(target));
            match (matches.next(), matches.next()) {
                (None, _) => false,
                (Some((_, value)), None) => matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "true" | "yes" | "1" | "on" | "mandatory" | "strict"
                ),
                (Some(_), Some(_)) => resolve_flag_option(spec, &[target])?.unwrap_or(false),
            }
        }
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
    let effective_mode = match (raw, requested) {
        // An existing row can still be displayed so it can be repaired.
        (Some(unlisted), None) if !requires_verified_tls => unlisted.to_owned(),
        _ => effective_raw_mode(security, spec, requested)
            .map_or_else(|| default_mode.to_owned(), |mode| mode.value.clone()),
    };
    Ok(ConnectionSecurityInfo {
        settings: ConnectionSecurity { mode, ca_certificate, trust_server_certificate, certificate_hostname },
        default_mode: default_mode.into(),
        effective_mode,
        requires_verified_tls,
    })
}

/// Route checks that combine portable TLS metadata with the connection being opened.
pub trait ConnectionSecuritySpecExt {
    #[cfg(not(target_family = "wasm"))]
    fn resolve_raw_mode<'a>(&'a self, spec: &ConnectionSpec) -> Result<&'a ConnectionSecurityMode>;

    /// Explain an exclusive trust set supplied to a native certificate verifier.
    #[cfg(not(target_family = "wasm"))]
    fn exclusive_ca_hint(&self, spec: &ConnectionSpec, verifier_ca_key: Option<&str>) -> Option<crate::i18n::Message>;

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
    fn exclusive_ca_hint(&self, spec: &ConnectionSpec, verifier_ca_key: Option<&str>) -> Option<crate::i18n::Message> {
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
        culprit_protocol::connection::validate_certificate_options(self, mode, ca, hostname, trust_override)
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
fn connection_security_for(spec: &ConnectionSpec, profile: &crate::Profile) -> Result<Option<ConnectionSecurityInfo>> {
    validate_declared_options(profile, spec)?;
    profile.connection_security().map(|security| describe_connection_security(&security, spec)).transpose()
}

impl ResolvedConnection<'_> {
    /// Check the admitted route's TLS policy and declared options without changing its raw options.
    #[cfg(not(target_family = "wasm"))]
    pub fn validate_security(&self) -> Result<()> {
        validate_declared_options(self.engine().spec(), self.wire())?;
        validate_route(self.wire(), self.engine().spec().connection_security().as_ref())
    }

    pub fn connection_security(&self) -> Result<Option<ConnectionSecurityInfo>> {
        connection_security_for(self.wire(), self.engine().spec())
    }
}

impl ConnectionSecurity {
    pub fn apply_in(&self, spec: &mut ConnectionSpec, engine: crate::ResolvedEngine) -> Result<()> {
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
