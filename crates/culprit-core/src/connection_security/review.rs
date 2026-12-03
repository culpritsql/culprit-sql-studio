use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::route::{option, route_default};
use crate::{AuthKind, ConnectionSpec, Engine, ResolvedConnection, cloud::aws::RDS_CA, engines::Profile};

/// The TLS policy expressed by the stored connection options.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export)]
pub enum ReviewedTlsMode {
    Explicit { id: String, label_key: String },
    Default { id: String, label_key: String, local: bool },
    NotApplicable,
}

/// Connection metadata that will be saved. Contains no credentials or certificate contents.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct ConnectionReview {
    pub engine: Engine,
    pub host: String,
    pub port: Option<u16>,
    pub database: Option<String>,
    pub user: Option<String>,
    pub auth: AuthKind,
    pub tls_mode: ReviewedTlsMode,
    pub certificate_hostname: Option<String>,
    pub trust_server_certificate: Option<bool>,
    pub application_intent: Option<String>,
    pub bundled_rds_ca: bool,
    pub weaker_than_default: bool,
    /// Effective engine port when the source left its port unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub default_port: Option<u16>,
    /// Region saved for the connection's AWS route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub aws_region: Option<String>,
    pub ca_certificate: Option<String>,
    /// A configured CA is added to the connector's usual trust instead of replacing it.
    pub ca_extends_default_roots: bool,
    /// A declared source TLS policy was omitted. An explicit false trust override
    /// leaves verification unchanged and does not set this flag. Contains no source text.
    pub source_tls_not_imported: bool,
}

impl ConnectionReview {
    /// Describe the prepared row, including whether the mode came from the source.
    pub fn from_preview(
        engine: Engine,
        spec: &ConnectionSpec,
        imported_mode: bool,
        source_tls_not_imported: bool,
    ) -> Self {
        Self::from_profile(engine, spec, engine.spec(), imported_mode, source_tls_not_imported)
    }

    pub fn from_preview_in(
        connection: ResolvedConnection<'_>,
        imported_mode: bool,
        source_tls_not_imported: bool,
    ) -> Self {
        let engine = connection.engine();
        Self::from_profile(engine.id(), connection.wire(), engine.spec(), imported_mode, source_tls_not_imported)
    }

    fn from_profile(
        engine: Engine,
        spec: &ConnectionSpec,
        profile: &Profile,
        imported_mode: bool,
        source_tls_not_imported: bool,
    ) -> Self {
        let mut trust_server_certificate = None;
        let mut certificate_hostname = None;
        let mut ca_certificate = None;
        let mut bundled_rds_ca = false;
        let mut ca_extends_default_roots = false;
        let mut weaker_than_default = false;
        let mut tls_mode = ReviewedTlsMode::NotApplicable;
        if let Some(security) = profile.connection_security() {
            let (default, local) = route_default(&security, spec);
            let default = security.import_mode(default).expect("a descriptor declares its route defaults");
            let explicit = security
                .mode_aliases
                .iter()
                .find_map(|key| spec.option(key))
                .and_then(|mode| security.import_mode(mode));
            trust_server_certificate = security.trust_certificate_option.as_deref().and_then(|key| spec.flag(key));
            certificate_hostname = security.hostname_option.as_deref().and_then(|key| option(spec, &[key]));
            let aliases: Vec<&str> = security.ca_aliases.iter().map(String::as_str).collect();
            let ca = option(spec, &aliases);
            bundled_rds_ca = ca.as_deref() == Some(RDS_CA);
            ca_extends_default_roots = ca.is_some() && !security.ca_is_exclusive;
            ca_certificate = ca.filter(|_| !bundled_rds_ca);
            let mode = explicit.unwrap_or(default);
            weaker_than_default = mode.is_weaker_than(default, trust_server_certificate == Some(true));
            tls_mode = if imported_mode {
                ReviewedTlsMode::Explicit { id: mode.value.clone(), label_key: mode.label.clone() }
            } else {
                ReviewedTlsMode::Default { id: mode.value.clone(), label_key: mode.label.clone(), local }
            };
        }
        Self {
            engine,
            host: spec.host.clone(),
            port: spec.port,
            database: spec.database.clone(),
            user: spec.user.clone(),
            auth: spec.auth,
            tls_mode,
            certificate_hostname,
            trust_server_certificate,
            application_intent: spec.option("applicationIntent").map(str::to_owned),
            bundled_rds_ca,
            weaker_than_default,
            default_port: spec.port.is_none().then(|| profile.default_port()).flatten(),
            aws_region: spec.option("region").map(str::to_owned),
            ca_certificate,
            ca_extends_default_roots,
            source_tls_not_imported,
        }
    }
}
