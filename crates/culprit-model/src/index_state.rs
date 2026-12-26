use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum IndexState {
    Active,
    Disabled,
    Invalid,
    /// Its build was running when the index was read, so no query can use it yet.
    Building,
    /// Invalid, and nobody could see from where the index was read whether its build still runs.
    MaybeBuilding,
    Invisible,
    Ignored,
}

impl IndexState {
    /// Whether somebody may just be building it. Until that ends, nobody may drop it, and it can't replace another index.
    pub fn may_be_building(self) -> bool {
        matches!(self, Self::Building | Self::MaybeBuilding)
    }
}
