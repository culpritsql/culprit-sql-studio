//! Non-secret connection security, resolved from the engine's supported options.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[cfg(not(target_family = "wasm"))]
mod exclusive_ca_hint;
#[cfg(not(target_family = "wasm"))]
mod raw_mode;
#[cfg(not(target_family = "wasm"))]
mod refusal_hint;
mod review;
pub(crate) mod route;
pub use culprit_model::connection_security::{ConnectionSecurityMode, ConnectionSecuritySpec};
pub use review::{ConnectionReview, ReviewedTlsMode};
pub use route::ConnectionSecuritySpecExt;

#[cfg(test)]
use crate::{AuthKind, ConnectionSpec};

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[ts(export)]
pub struct ConnectionSecurity {
    pub mode: Option<String>,
    pub ca_certificate: Option<String>,
    pub trust_server_certificate: bool,
    pub certificate_hostname: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct ConnectionSecurityInfo {
    pub settings: ConnectionSecurity,
    pub default_mode: String,
    pub effective_mode: String,
    pub requires_verified_tls: bool,
}

use culprit_model::connection_security::normalized;

#[cfg(test)]
mod tests;
