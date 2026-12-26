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
    /// The index of a partitioned table, and some partitions have no part of it yet. Queries on the others use theirs.
    Incomplete,
    Invisible,
    Ignored,
}

impl IndexState {
    /// Whether somebody may still finish it. Until then nobody may drop it, and it can't replace another index. Only the
    /// read of the index can know this.
    pub fn is_unfinished(self) -> bool {
        matches!(self, Self::Building | Self::MaybeBuilding | Self::Incomplete)
    }
}
