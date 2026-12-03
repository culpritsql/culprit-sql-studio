use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::normalized;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct ConnectionSecurityMode {
    pub value: String,
    pub aliases: Vec<String>,
    pub label: String,
    pub description: String,
    pub allows_plaintext: bool,
    pub verifies_identity: bool,
    pub certificate_options: bool,
    pub uses_ca: bool,
    pub allows_trust_certificate: bool,
    pub ca_verifies_certificate: bool,
}

impl ConnectionSecurityMode {
    pub fn new(value: &str, label: &str, description: &str) -> Self {
        Self {
            value: value.into(),
            aliases: Vec::new(),
            label: label.into(),
            description: description.into(),
            allows_plaintext: false,
            verifies_identity: false,
            certificate_options: true,
            uses_ca: false,
            allows_trust_certificate: false,
            ca_verifies_certificate: false,
        }
    }

    pub fn ca_verifies_certificate(mut self) -> Self {
        self.ca_verifies_certificate = true;
        self
    }

    pub fn aliases(mut self, values: &[&str]) -> Self {
        self.aliases = values.iter().map(|value| (*value).into()).collect();
        self
    }

    pub fn permits_plaintext(mut self) -> Self {
        self.allows_plaintext = true;
        self
    }
    pub fn verifies_identity(mut self) -> Self {
        self.verifies_identity = true;
        self
    }
    pub fn without_certificates(mut self) -> Self {
        self.certificate_options = false;
        self
    }
    pub fn permits_trust_override(mut self) -> Self {
        self.allows_trust_certificate = true;
        self
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct ConnectionSecuritySpec {
    pub modes: Vec<ConnectionSecurityMode>,
    pub default_mode: String,
    pub local_default_mode: String,
    pub mode_option: String,
    pub mode_aliases: Vec<String>,
    pub ca_option: String,
    pub ca_aliases: Vec<String>,
    /// A configured CA supplies the connector's entire trust set.
    pub ca_is_exclusive: bool,
    pub trust_certificate_option: Option<String>,
    pub hostname_option: Option<String>,
}

impl ConnectionSecuritySpec {
    pub fn mode(&self, value: &str) -> Option<&ConnectionSecurityMode> {
        self.modes.iter().find(|mode| {
            normalized(&mode.value) == normalized(value)
                || mode.aliases.iter().any(|alias| normalized(alias) == normalized(value))
        })
    }
}
