//! Non-secret connection security, resolved from the engine's supported options.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod descriptor;
pub use crate::connection::security::{apply_connection_security, connection_security};
pub(crate) use descriptor::normalized;
pub use descriptor::{ConnectionSecurityMode, ConnectionSecuritySpec};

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

#[cfg(test)]
mod tests;
