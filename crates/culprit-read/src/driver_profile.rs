//! A standalone driver admits its own static profile. Workspace callers supply
//! the engine admitted by their operation directly to the driver instead.
use culprit_model::{Profile, ResolvedEngine, Roster};
use std::sync::OnceLock;

pub struct DriverProfile {
    profile: &'static Profile,
    owner: OnceLock<ResolvedEngine>,
}

impl DriverProfile {
    pub const fn new(profile: &'static Profile) -> Self {
        Self { profile, owner: OnceLock::new() }
    }

    pub fn roster(&self) -> Roster {
        Roster::new([self.profile], &[self.profile.id]).expect("the native profile must declare a product")
    }

    pub fn owner(&self) -> ResolvedEngine {
        *self.owner.get_or_init(|| self.roster().require(self.profile.id).expect("a native profile admits its own id"))
    }
}
