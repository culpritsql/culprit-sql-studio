//! A Query Store population selects native counters and their replica dimension.
use crate::row::{NativeRow, invalid_data};
use culprit_model::{NativeIdentity, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Population {
    /// The native runtime layout has no replica dimension. This is not an invented replica ID.
    Unpartitioned,
    ReplicaGroup(i64),
    /// One native acquisition groups rows by their actual replica ID. This is never a selected/exported identity.
    AllGroups,
}

impl Population {
    /// IDs come only from native catalog rows or a fully drained window summary. Keep one predicate per aggregate;
    /// the group never becomes a query/plan identity or a physical compute-member identity.
    pub fn predicate(self, alias: &str) -> String {
        match self {
            Self::Unpartitioned | Self::AllGroups => "1=1".into(),
            Self::ReplicaGroup(group) => format!("{alias}.replica_group_id={group}"),
        }
    }

    pub fn identity(self) -> Result<Option<NativeIdentity>> {
        match self {
            Self::Unpartitioned => Ok(None),
            Self::ReplicaGroup(group) => Ok(Some(NativeIdentity::new(group.to_string()))),
            Self::AllGroups => Err(invalid_data()),
        }
    }

    pub fn projection(self, alias: &str) -> String {
        match self {
            Self::Unpartitioned => "CAST(NULL AS bigint) AS replica_group_id".into(),
            Self::ReplicaGroup(_) | Self::AllGroups => format!("{alias}.replica_group_id"),
        }
    }

    pub fn group_by(self, alias: &str) -> String {
        match self {
            Self::Unpartitioned => String::new(),
            Self::ReplicaGroup(_) | Self::AllGroups => format!(",{alias}.replica_group_id"),
        }
    }

    /// Whether a plan is forced. Query Store has one flag for all replica groups and sets it when a plan is forced for
    /// any of them. Without it, the plan is forced for none. With it, nobody knows for which ones.
    pub fn forcing(self, flag: &str) -> String {
        match self {
            Self::Unpartitioned => flag.into(),
            Self::ReplicaGroup(_) | Self::AllGroups => format!("CASE WHEN {flag}=0 THEN 0 END"),
        }
    }

    pub fn from_row(row: &NativeRow) -> Result<Self> {
        match crate::row::optional_integer(row, "replica_group_id")? {
            Some(group) if group >= 0 => Ok(Self::ReplicaGroup(group)),
            None => Ok(Self::Unpartitioned),
            _ => Err(invalid_data()),
        }
    }
}
