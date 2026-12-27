use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    Capability, Engine, EngineId, MissingCapability, Platform, ProductDescriptor, ServerPolicyInput,
    identity::{DatabaseIdentity, DatabaseLocation},
};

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

impl ServerInfo {
    /// The product, version and edition are the server's own words and stay. An administrator can write a comment into
    /// them, so a password in one goes.
    pub fn clean_banner(&mut self) {
        for text in [&mut self.product, &mut self.version].into_iter().chain(&mut self.edition).chain(&mut self.cloud) {
            *text = crate::without_secrets(text).into_owned();
        }
    }

    /// The database that was read, with what the read found out about its place. Without that it only has its name, and
    /// compares with nothing.
    pub fn database_read(&self, identity: Option<&DatabaseIdentity>) -> DatabaseIdentity {
        identity.cloned().unwrap_or_else(|| DatabaseIdentity {
            engine: self.engine.clone(),
            database: self.database.clone(),
            location: DatabaseLocation::Unknown,
            incarnation: None,
        })
    }

    /// How long the server had been up at that time.
    pub fn hours_up(&self, at: &str) -> Option<f64> {
        let started = crate::format::epoch_seconds(self.started_at.as_deref()?)?;
        let hours = (crate::format::epoch_seconds(at)? - started) / 3_600.0;
        (hours >= 0.0).then_some(hours)
    }

    pub fn has(&self, capability: Capability) -> bool {
        self.capabilities.contains(&capability)
    }

    /// What was read supplies this, so nothing may say any more that it is missing.
    pub fn deliver(&mut self, capability: Capability) {
        if !self.has(capability) {
            self.capabilities.push(capability);
        }
        self.missing.retain(|missing| missing.capability != capability);
    }

    /// What was read shows that this is missing, and why.
    pub fn lose(&mut self, missing: MissingCapability) {
        self.capabilities.retain(|capability| *capability != missing.capability);
        self.missing.retain(|known| known.capability != missing.capability);
        self.missing.push(missing);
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
