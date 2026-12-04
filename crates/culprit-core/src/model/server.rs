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
        let roster = crate::Roster::new([self.engine]).expect("one server owner");
        let owner = roster.require(&self.engine).expect("the server owner was installed");
        owner.spec().product(&self.product)
    }

    /// The server's product name in sentences, from its provider's declared identities.
    pub fn name(&self) -> &'static str {
        let roster = crate::Roster::new([self.engine]).expect("one server owner");
        let owner = roster.require(&self.engine).expect("the server owner was installed");
        owner.spec().server_policy(self).name()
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
        let mut expected = [
            "14336fcd38cd10d99192bbe75c43baa543074beb0ad4e8cd51d1f830090038ee",
            "121685e9eb3d75c361a4798f6442f0113ed024c4ea8b8a8ffe76fe83f24e0442",
            "b8001959203642e7febe8079b651af5ac86e6edb98c0048efa468af91c9d6dbe",
            "a18c671639aa964b3d5af877e10ec2b6f193ecad4908db6cad8a1ae09637a5cb",
            "b14d93153df3e9071490291806d815fbff4ad28bf45920c443d0c16f4baf3a2e",
            "a0bbafa09b88fb3529d789da0579905d582828ae1f9b8d044528e19f330e1b26",
            "83067788ffa2eb52571f06f471ff6ccf46ef4048c415eabb53553fe79b1ed4b8",
            "536d144536a3a4c1494478b8b5f21dbd59f94330e4a8642c802e417a155cc4c9",
            "1327ee302f66eb83d06633b8311349eb7f94d5ae056716139f37ae502aa5c106",
            "8d921f12d38430226d1e609a976c099184a098819a529f1e412998e121397e70",
            "91ab871df010c094504fb411d16305f959a7dbc2bfa7d2b0ec789715a1403d2f",
            "b74f8ad9b45e632e44d943be5107fdca7c60a0733812afbc21afaa74234739fd",
            "e7551e3d9d99454529f848aa199ff3d680c4b2d81aed33b9299265fa50ebd8ea",
            "dcb400f4c9b07d98964e31a85179ef68c160ac0d9a6966b4c914e43c26295427",
            "a8501f32057cab5dbdfaed510030be0218113c5a35902f9f89a659802b7bbdd4",
            "2931146c527549e8899d5ba563820187356c9beaec224707fd2c244bae1e9960",
            "18bd19e0ae278251772da95875d18e8b93651658c1592eb5e7df80915a3f13fe",
            "980626892bd995f74ec2fa87a65adba4eba13719f41ecb9534bf6e3a731fe6d2",
        ]
        .into_iter();
        let wire: serde_json::Value =
            serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap();
        let server: ServerInfo = serde_json::from_value(wire["server"].clone()).unwrap();
        for owner in crate::builtin_roster().engines() {
            let mut scoped = server.clone();
            scoped.engine = owner.id();
            for platform in [Some(crate::Platform::AzureDatabase), Some(crate::Platform::AmazonRds), None] {
                scoped.set_platform_in(platform, owner).unwrap();
                assert_eq!(
                    crate::telemetry::digest(&serde_json::to_vec(&serde_json::to_value(&scoped).unwrap()).unwrap()),
                    expected.next().unwrap()
                );
            }
        }
        assert!(expected.next().is_none());
    }
}
