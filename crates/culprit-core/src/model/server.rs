use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{Capability, Engine, MissingCapability};

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
pub struct ServerInfo {
    pub engine: Engine,
    pub product: String,
    pub version: String,
    pub edition: Option<String>,
    /// The managed service it runs on, as a person names it ("Amazon RDS"). For sentences; [`ServerInfo::platform`]
    /// is what code asks.
    pub cloud: Option<String>,
    /// The managed service it runs on (`None`: a server you run yourself).
    pub platform: Option<crate::platform::Platform>,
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

impl ServerInfo {
    pub fn has(&self, capability: Capability) -> bool {
        self.capabilities.contains(&capability)
    }

    /// The managed service it runs on, as the provider detected it.
    pub fn platform(&self) -> Option<crate::platform::Platform> {
        self.platform
    }

    /// Record the managed service it runs on, with the label `cloud` shows for it, as a provider does.
    pub fn set_platform(&mut self, platform: Option<crate::platform::Platform>) {
        self.platform = platform;
        self.cloud = platform.map(|p| p.label(self.engine).to_string());
    }

    /// Whether it runs on `platform`.
    pub fn on(&self, platform: crate::platform::Platform) -> bool {
        self.platform() == Some(platform)
    }

    /// Whether it runs on a managed service at all: no superuser, no configuration file, no operating system.
    pub fn is_managed(&self) -> bool {
        self.platform.is_some()
    }

    /// The identified product, independently of the provider's execution family.
    pub fn database_product(&self) -> Option<crate::DatabaseProduct> {
        self.engine.spec().product(&self.product).map(|product| product.id)
    }

    /// The server's product name in sentences, from its provider's declared identities.
    pub fn name(&self) -> &'static str {
        self.engine.spec().product(&self.product).map_or_else(|| self.engine.label(), |product| product.label)
    }

    /// MariaDB, which Culprit reads through the MySQL provider: where the two differ (histograms, userstat, ignored
    /// indexes), the rules ask this.
    pub fn is_mariadb(&self) -> bool {
        self.database_product() == Some(crate::DatabaseProduct::Mariadb)
    }
}
