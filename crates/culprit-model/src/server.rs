use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{Capability, Engine, EngineId, MissingCapability, Platform, ProductDescriptor, ServerPolicyInput};

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ServerInfo {
    pub engine: EngineId,
    pub product: String,
    pub version: String,
    pub edition: Option<String>,
    /// The managed service it runs on, as a person names it ("Amazon RDS"). For sentences; [`ServerInfo::platform`]
    /// is what code asks.
    pub cloud: Option<String>,
    /// The managed service it runs on (`None`: a server you run yourself).
    pub platform: Option<Platform>,
    /// The database name reported by the server for the session the provider reached.
    pub database: String,
    pub database_size_bytes: Option<f64>,
    pub started_at: Option<String>,
    pub read_only_session: bool,
    pub capabilities: Vec<Capability>,
    pub missing: Vec<MissingCapability>,
}

/// Whether a server version string ("5.7.44-log", "10.5.29-MariaDB-ubu2004", "8.0.36") is at least `wanted`. Text
/// that doesn't start with a version counts as new enough, so an unknown build is never refused for its age.
pub fn version_at_least(version: &str, wanted: [u32; 3]) -> bool {
    let numbers: Vec<u32> = version
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .next()
        .unwrap_or_default()
        .split('.')
        .map_while(|p| p.parse().ok())
        .collect();
    if numbers.is_empty() {
        return true;
    }
    let have = [0, 1, 2].map(|i| numbers.get(i).copied().unwrap_or(0));
    have >= wanted
}

/// A bounded numeric version token at the start of a native banner.
pub fn typed_numeric_version(raw: &str) -> Option<&str> {
    let token = raw.split_whitespace().next()?;
    if token.len() > 32 {
        return None;
    }
    let mut parts = 0usize;
    let mut first_len = 0usize;
    for part in token.split('.') {
        parts += 1;
        if parts > 4 || part.is_empty() || part.len() > 6 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if parts == 1 {
            first_len = part.len();
        }
    }
    if parts == 1 && first_len > 4 {
        return None;
    }
    Some(token)
}

fn is_pure_numeric_version(raw: &str) -> bool {
    typed_numeric_version(raw) == Some(raw)
}

fn is_numbered_build(raw: &str) -> bool {
    let Some((base, build)) = raw.split_once("-b") else { return false };
    is_pure_numeric_version(base) && (1..=6).contains(&build.len()) && build.bytes().all(|b| b.is_ascii_digit())
}

fn is_compatibility_version(raw: &str, profile: &crate::Profile) -> bool {
    let Some(label) = profile.connection.display.compatibility_label else { return false };
    let Some((release, compatible)) = raw.strip_suffix(')').and_then(|s| s.split_once(" (")) else {
        return false;
    };
    let Some(version) = compatible.strip_prefix(label).and_then(|s| s.strip_prefix(' ')) else {
        return false;
    };
    (is_pure_numeric_version(release) || is_numbered_build(release)) && is_pure_numeric_version(version)
}

/// Keep the version used by release-gated advice when the vendor appends a private build or package name.
fn public_release(raw: &str) -> &str {
    if is_numbered_build(raw) {
        return raw;
    }
    let release = raw.split_once('-').map_or(raw, |(release, _)| release);
    typed_numeric_version(release).unwrap_or(crate::REDACTED_PLACEHOLDER)
}

/// Publish an engine-declared product label with an optional, fully validated version.
pub fn sanitize_product_label(product: &str, profile: &crate::Profile) -> String {
    let trimmed = product.trim();
    let products = profile.products();
    let ordered = products
        .iter()
        .filter(|descriptor| descriptor.prefix.is_some())
        .chain(products.iter().filter(|descriptor| descriptor.prefix.is_none()));
    let mut matched_variant: Option<&'static str> = None;
    for descriptor in ordered {
        for candidate in descriptor.prefix.into_iter().chain(std::iter::once(descriptor.label)) {
            if trimmed == candidate {
                return descriptor.label.to_owned();
            }
            if let Some(rest) = trimmed.strip_prefix(candidate).and_then(|rest| rest.strip_prefix(' ')) {
                if is_pure_numeric_version(rest) || is_compatibility_version(rest, profile) {
                    return format!("{} {rest}", descriptor.label);
                }
                if descriptor.prefix.is_some() && matched_variant.is_none() {
                    matched_variant = Some(descriptor.label);
                }
            }
        }
    }
    matched_variant.unwrap_or_else(|| profile.label()).to_owned()
}

impl ServerInfo {
    /// Publish only owner-declared labels and numeric versions. A native edition may be an arbitrary server comment.
    pub fn redact_banner(&mut self, profile: &crate::Profile) {
        self.set_platform_with_profile(self.platform, profile);
        if self.cloud.as_ref() != Some(&self.product) {
            self.product = sanitize_product_label(&self.product, profile);
        }
        self.version = public_release(&self.version).to_owned();
        self.edition =
            self.edition.take().filter(|label| profile.connection.display.public_editions.contains(&label.as_str()));
    }

    pub fn has(&self, capability: Capability) -> bool {
        self.capabilities.contains(&capability)
    }

    /// The managed service it runs on, as the provider detected it.
    pub fn platform(&self) -> Option<Platform> {
        self.platform
    }

    /// Set the platform and its display label using this server's admitted profile.
    pub fn set_platform_in(&mut self, platform: Option<Platform>, engine: crate::Engine) -> crate::Result<()> {
        crate::ResolvedServer::open(self, engine)?;
        self.set_platform_with_profile(platform, engine.spec());
        Ok(())
    }

    fn set_platform_with_profile(&mut self, platform: Option<Platform>, profile: &crate::Profile) {
        self.platform = platform;
        self.cloud = platform.map(|p| p.label_in(profile).to_string());
    }

    /// Whether it runs on `platform`.
    pub fn on(&self, platform: Platform) -> bool {
        self.platform() == Some(platform)
    }

    /// Whether it runs on a managed service at all: no superuser, no configuration file, no operating system.
    pub fn is_managed(&self) -> bool {
        self.platform.is_some()
    }
}

#[derive(Clone, Copy)]
pub struct ResolvedServer<'a> {
    wire: &'a ServerInfo,
    engine: Engine,
}

impl<'a> ResolvedServer<'a> {
    pub fn open(wire: &'a ServerInfo, engine: Engine) -> crate::Result<Self> {
        if wire.engine != engine.id() {
            return Err(crate::invalid_source());
        }
        Ok(Self { wire, engine })
    }

    pub fn wire(&self) -> &'a ServerInfo {
        self.wire
    }

    pub fn engine(&self) -> Engine {
        self.engine
    }

    pub fn product_descriptor(&self) -> Option<&'static ProductDescriptor> {
        self.engine.spec().product(&self.wire.product)
    }

    pub fn name(&self) -> &'static str {
        self.product_descriptor().map_or_else(|| self.engine.label(), |product| product.label)
    }

    pub fn server_policy(&self) -> Result<ServerPolicyInput<'a>, crate::roster::EngineRefusal> {
        self.engine.spec().server_policy(self.wire)
    }
}

#[cfg(test)]
mod tests;
