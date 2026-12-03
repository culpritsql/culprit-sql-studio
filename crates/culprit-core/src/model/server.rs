use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{Capability, Engine, MissingCapability};
use crate::engines::ProductDescriptor;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
        self.set_platform_with_profile(platform, self.engine.spec());
    }

    /// Set the platform and its display label using this server's admitted profile.
    pub fn set_platform_in(
        &mut self,
        platform: Option<crate::platform::Platform>,
        engine: crate::ResolvedEngine,
    ) -> crate::Result<()> {
        crate::ResolvedServer::open(self, engine)?;
        self.set_platform_with_profile(platform, engine.spec());
        Ok(())
    }

    fn set_platform_with_profile(&mut self, platform: Option<crate::platform::Platform>, profile: &crate::Profile) {
        self.platform = platform;
        self.cloud = platform.map(|p| p.label_in(profile).to_string());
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
    pub fn product_descriptor(&self) -> Option<&'static ProductDescriptor> {
        self.engine.spec().product(&self.product)
    }

    /// The server's product name in sentences, from its provider's declared identities.
    pub fn name(&self) -> &'static str {
        self.product_descriptor().map_or_else(|| self.engine.label(), |product| product.label)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_review_platform_refuses_a_foreign_owner_without_mutation() {
        let wire: serde_json::Value =
            serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
        let mut server: ServerInfo = serde_json::from_value(wire["server"].clone()).unwrap();
        let roster = crate::builtin_roster();
        let foreign = roster.require(&Engine::Mysql).unwrap();
        let before = serde_json::to_vec(&server).unwrap();
        let expected = crate::ResolvedServer::open(&server, foreign).err().unwrap();
        let error = server.set_platform_in(Some(crate::Platform::AzureDatabase), foreign).unwrap_err();
        assert_eq!(serde_json::to_vec(&error).unwrap(), serde_json::to_vec(&expected).unwrap());
        assert_eq!(serde_json::to_vec(&server).unwrap(), before);
    }

    #[test]
    fn scoped_platform_label_matches_saved_for_each_engine() {
        let wire: serde_json::Value =
            serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap();
        let server: ServerInfo = serde_json::from_value(wire["server"].clone()).unwrap();
        for owner in crate::builtin_roster().engines() {
            let mut saved = server.clone();
            saved.engine = owner.id();
            let mut scoped = saved.clone();
            for platform in [Some(crate::Platform::AzureDatabase), Some(crate::Platform::AmazonRds), None] {
                scoped.set_platform_in(platform, owner).unwrap();
                saved.set_platform(platform);
                assert_eq!(serde_json::to_value(&scoped).unwrap(), serde_json::to_value(&saved).unwrap());
            }
        }
    }
}
