use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::normalized;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct ConnectionSecurityMode {
    pub value: String,
    pub aliases: Vec<String>,
    /// Native input spellings, independent of the import allow-list.
    #[serde(skip)]
    #[ts(skip)]
    pub(crate) raw_aliases: &'static [&'static str],
    pub label: String,
    pub description: String,
    pub allows_plaintext: bool,
    pub verifies_identity: bool,
    // Native review metadata. The published engine facts keep their existing shape.
    #[serde(skip)]
    #[ts(skip)]
    pub(crate) verifies_chain: bool,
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
            raw_aliases: &[],
            label: label.into(),
            description: description.into(),
            allows_plaintext: false,
            verifies_identity: false,
            verifies_chain: false,
            certificate_options: true,
            uses_ca: false,
            allows_trust_certificate: false,
            ca_verifies_certificate: false,
        }
    }

    pub fn raw_aliases(&self) -> &[&str] {
        self.raw_aliases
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

    fn offers_tls(&self) -> bool {
        !self.allows_plaintext || self.certificate_options
    }

    fn verifies_chain_or_identity(&self) -> bool {
        self.verifies_chain || self.verifies_identity
    }

    /// Compare chain and identity verification, required encryption and TLS availability.
    pub(super) fn is_weaker_than(&self, default: &Self, trust_override: bool) -> bool {
        trust_override
            || (default.verifies_identity && !self.verifies_identity)
            || (default.verifies_chain_or_identity() && !self.verifies_chain_or_identity())
            || (!default.allows_plaintext && self.allows_plaintext)
            || (default.offers_tls() && !self.offers_tls())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct ConnectionSecuritySpec {
    pub modes: Vec<ConnectionSecurityMode>,
    #[serde(skip)]
    #[ts(skip)]
    pub(crate) raw_mode_trims_whitespace: bool,
    #[serde(skip)]
    #[ts(skip)]
    pub(crate) raw_mode_ignores_separators: bool,
    #[serde(skip)]
    #[ts(skip)]
    pub(crate) raw_mode_fallback: Option<&'static str>,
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

    /// Read the first declared mode option as the native connector receives it.
    pub fn raw_mode_option<'a>(&self, spec: &'a crate::ConnectionSpec) -> Option<&'a str> {
        self.mode_aliases
            .iter()
            .find_map(|name| spec.option(name))
            .filter(|value| !self.raw_mode_ignores_separators || !value.trim().is_empty())
    }

    /// Decode raw connection-string and saved values, leaving the import vocabulary independent.
    pub fn raw_mode(&self, value: &str) -> Option<&ConnectionSecurityMode> {
        let value = if self.raw_mode_trims_whitespace { value.trim() } else { value };
        let matches = |name: &str| {
            if self.raw_mode_ignores_separators {
                normalized(name) == normalized(value)
            } else {
                name.eq_ignore_ascii_case(value)
            }
        };
        self.modes
            .iter()
            .find(|mode| matches(&mode.value) || mode.raw_aliases.iter().any(|name| matches(name)))
            .or_else(|| {
                let fallback = self.raw_mode_fallback?;
                self.modes.iter().find(|mode| mode.value == fallback)
            })
    }

    /// Whether this value selects the built-in roots instead of a CA file.
    pub fn is_system_ca(&self, value: &str) -> bool {
        value == "system" && self.has_system_ca_selector()
    }

    /// Match complete declared mode names and aliases when importing settings.
    pub fn import_mode(&self, value: &str) -> Option<&ConnectionSecurityMode> {
        let value = value.trim();
        self.modes.iter().find(|mode| {
            mode.value.eq_ignore_ascii_case(value) || mode.aliases.iter().any(|alias| alias.eq_ignore_ascii_case(value))
        })
    }

    /// The reserved root-store value supported by the CA-dependent wire policy.
    pub fn has_system_ca_selector(&self) -> bool {
        self.modes.iter().any(|mode| mode.ca_verifies_certificate)
    }

    /// Keep a declared CA-dependent verification level even when the CA itself is omitted.
    pub fn mode_with_imported_ca<'a>(
        &'a self,
        mode: &'a ConnectionSecurityMode,
        ca_declared: bool,
    ) -> &'a ConnectionSecurityMode {
        if ca_declared && mode.ca_verifies_certificate {
            return self
                .modes
                .iter()
                .find(|mode| mode.verifies_chain && !mode.verifies_identity)
                .expect("a CA-dependent descriptor can verify the certificate chain");
        }
        mode
    }
}
