//! PostgreSQL relation lock identities and conflict modes.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::oid;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct PostgresRelationLockTag {
    pub database_oid: String,
    pub relation_oid: String,
}
impl PostgresRelationLockTag {
    pub fn is_valid(&self) -> bool {
        oid(&self.database_oid, false) && oid(&self.relation_oid, true)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "kind", content = "native", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum PostgresRelationLockMode {
    AccessShare,
    RowShare,
    RowExclusive,
    ShareUpdateExclusive,
    Share,
    ShareRowExclusive,
    Exclusive,
    AccessExclusive,
    Unknown(String),
}
impl PostgresRelationLockMode {
    pub fn from_native(native: &str) -> Self {
        match native {
            "AccessShareLock" => Self::AccessShare,
            "RowShareLock" => Self::RowShare,
            "RowExclusiveLock" => Self::RowExclusive,
            "ShareUpdateExclusiveLock" => Self::ShareUpdateExclusive,
            "ShareLock" => Self::Share,
            "ShareRowExclusiveLock" => Self::ShareRowExclusive,
            "ExclusiveLock" => Self::Exclusive,
            "AccessExclusiveLock" => Self::AccessExclusive,
            _ => Self::Unknown(native.into()),
        }
    }
    pub fn native(&self) -> &str {
        match self {
            Self::AccessShare => "AccessShareLock",
            Self::RowShare => "RowShareLock",
            Self::RowExclusive => "RowExclusiveLock",
            Self::ShareUpdateExclusive => "ShareUpdateExclusiveLock",
            Self::Share => "ShareLock",
            Self::ShareRowExclusive => "ShareRowExclusiveLock",
            Self::Exclusive => "ExclusiveLock",
            Self::AccessExclusive => "AccessExclusiveLock",
            Self::Unknown(native) => native,
        }
    }
    fn position(&self) -> Option<usize> {
        Some(match self {
            Self::AccessShare => 0,
            Self::RowShare => 1,
            Self::RowExclusive => 2,
            Self::ShareUpdateExclusive => 3,
            Self::Share => 4,
            Self::ShareRowExclusive => 5,
            Self::Exclusive => 6,
            Self::AccessExclusive => 7,
            Self::Unknown(_) => return None,
        })
    }
    /// PostgreSQL's documented relation-mode conflict table. Unknown future modes never establish compatibility.
    pub fn conflicts_with(&self, other: &Self) -> Option<bool> {
        const CONFLICTS: [u8; 8] = [128, 192, 240, 248, 236, 252, 254, 255];
        Some(CONFLICTS[self.position()?] & (1 << other.position()?) != 0)
    }
    pub fn is_valid(&self) -> bool {
        let text = self.native();
        !text.is_empty() && text.len() <= 128 && !text.chars().any(char::is_control)
    }
}
