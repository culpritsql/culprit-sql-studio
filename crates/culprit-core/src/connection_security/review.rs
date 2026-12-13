use super::route::route_default;
use crate::ResolvedConnection;
use culprit_model::{
    cloud::aws::RDS_CA,
    connection_security::{ConnectionReview, ReviewedTlsMode},
    error::Result,
};
use culprit_protocol::connection::{
    resolve_ca_option, resolve_explicit_raw_mode, resolve_flag_option, resolve_single_option, validate_declared_options,
};

impl ResolvedConnection<'_> {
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
