use super::route::CertificateRefusal;
use super::{ConnectionSecurityMode, ConnectionSecuritySpec};
use crate::{
    i18n::{self, Message},
    message,
};

pub(super) fn hint(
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
fn mode_label(mode: &ConnectionSecurityMode) -> String {
    i18n::current()
        .message(&mode.label)
        .map(str::to_owned)
        .or_else(|| i18n::english().message(&mode.label).map(str::to_owned))
        .unwrap_or_else(|| mode.label.clone())
}
