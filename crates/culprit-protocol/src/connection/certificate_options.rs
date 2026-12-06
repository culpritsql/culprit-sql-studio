//! Validate native certificate options against the selected TLS mode.
use culprit_model::{ConnectionSecurityMode, ConnectionSecuritySpec, Error, Result, t};
#[cfg(not(target_family = "wasm"))]
use culprit_model::{
    i18n::{self, Message},
    message,
};

enum CertificateRefusal {
    UnusedCa,
    ForbiddenTrustOverride,
    CaWithTrustOverride,
    SystemCaNeedsIdentity,
    UnsupportedOptions,
}

/// A connector supplies the mode it decoded and the certificate options it will apply.
pub fn validate_certificate_options(
    security: &ConnectionSecuritySpec,
    mode: Option<&ConnectionSecurityMode>,
    ca: Option<&str>,
    hostname: Option<&str>,
    trust_override: bool,
) -> Result<()> {
    use CertificateRefusal::*;
    let supplied = trust_override || ca.is_some() || hostname.is_some();
    let refusal = if trust_override
        && (!mode.is_some_and(|mode| mode.allows_trust_certificate) || security.trust_certificate_option.is_none())
    {
        ForbiddenTrustOverride
    } else if ca.is_some_and(|path| security.is_system_ca(path)) && !mode.is_some_and(|mode| mode.verifies_identity) {
        SystemCaNeedsIdentity
    } else if ca.is_some() && !mode.is_some_and(|mode| mode.uses_ca) {
        UnusedCa
    } else if trust_override && ca.is_some_and(|ca| !ca.is_empty()) {
        CaWithTrustOverride
    } else if (hostname.is_some() && security.hostname_option.is_none())
        || (supplied && mode.is_some_and(|mode| !mode.certificate_options))
    {
        UnsupportedOptions
    } else {
        return Ok(());
    };
    Err(certificate_refusal(security, refusal, mode))
}

fn certificate_refusal(
    _security: &ConnectionSecuritySpec,
    _refusal: CertificateRefusal,
    _mode: Option<&ConnectionSecurityMode>,
) -> Error {
    let error = Error::invalid(t!("core.connection_security.unsupported_certificate_options"));
    #[cfg(not(target_family = "wasm"))]
    let error = match refusal_hint(_security, _refusal, _mode) {
        Some(hint) => error.with_hint(hint),
        None => error,
    };
    error
}

#[cfg(not(target_family = "wasm"))]
fn refusal_hint(
    security: &ConnectionSecuritySpec,
    refusal: CertificateRefusal,
    mode: Option<&ConnectionSecurityMode>,
) -> Option<Message> {
    Some(match refusal {
        CertificateRefusal::UnusedCa => {
            message!("core.connection_security.ca_unused_hint", option = &security.ca_option)
        }
        CertificateRefusal::ForbiddenTrustOverride => message!(
            "core.connection_security.trust_override_unsupported_hint",
            option = security.trust_certificate_option.as_deref()?,
            mode = mode_label(mode?)
        ),
        CertificateRefusal::CaWithTrustOverride => message!(
            "core.connection_security.ca_with_trust_override_hint",
            option = security.trust_certificate_option.as_deref()?
        ),
        CertificateRefusal::SystemCaNeedsIdentity => {
            message!("core.connection_security.system_ca_needs_identity_hint", option = &security.ca_option)
        }
        CertificateRefusal::UnsupportedOptions => return None,
    })
}

// The profile stores a catalog key for this plain label, with no format arguments.
#[cfg(not(target_family = "wasm"))]
fn mode_label(mode: &ConnectionSecurityMode) -> String {
    i18n::current()
        .message(&mode.label)
        .map(str::to_owned)
        .or_else(|| i18n::english().message(&mode.label).map(str::to_owned))
        .unwrap_or_else(|| mode.label.clone())
}
