//! What the index of a partitioned table still lacks.
//!
//! Such an index is a set of indexes, one for each partition, and each is attached to it. Created for the table alone, it
//! has none of them. The server calls it invalid until the last one is attached.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct MissingIndexParts {
    /// How many partitions have no finished part, although they can have one.
    pub count: u32,
    /// The first of them. A partition comes before its own partitions.
    pub listed: Vec<MissingIndexPart>,
    /// It enforces a constraint. Then only the index of a constraint can be attached to it.
    pub of_a_constraint: bool,
    /// A partition that is a foreign table. It can't have an index, so the whole one stays invalid.
    pub foreign: Option<RelationName>,
    /// No partition lacks its part, but the server hasn't looked since. It does when this part is attached once more.
    pub attach_again: Option<AttachedIndexPart>,
}

impl MissingIndexParts {
    /// Every partition that can have a part has a finished one. There is nothing left to do for this index.
    pub fn has_all_it_can(&self) -> bool {
        self.count == 0 && self.foreign.is_some()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct AttachedIndexPart {
    pub part: RelationName,
    pub part_of: RelationName,
}

/// A table or an index. A partition can be in another schema than its table, and so can its indexes.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct RelationName {
    pub schema: String,
    pub name: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct MissingIndexPart {
    pub schema: String,
    pub table: String,
    pub partition: PartitionKind,
    pub part_of: PartOwner,
    /// The index that the partition has for it, although that isn't enough yet.
    pub present: Option<PresentIndexPart>,
}

impl MissingIndexPart {
    /// An index that will do once it's built: somebody builds it, or that failed, and then it has a finding of its own.
    pub fn awaited(&self) -> Option<&PresentIndexPart> {
        let present = self.present.as_ref()?;
        (self.partition == PartitionKind::Table && !present.attached && !present.valid).then_some(present)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate, generic_id)]
pub enum PartitionKind {
    Table,
    /// It has partitions of its own, so its part has parts, too.
    Partitioned,
}

/// A partition that gets a part of a new index, too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewIndexPart<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    /// What the engine calls such a table. A partition can have partitions of its own.
    pub kind: Option<&'a str>,
    /// The name of its part, which is in the schema of the partition.
    pub name: String,
    /// The partition above it, by its place in the same list, where it comes first. `None` is the table itself.
    pub below: Option<usize>,
}

/// The index that a part has to be attached to.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum PartOwner {
    Index(RelationName),
    /// That of the partition above it, which is missing as well: its place in the list.
    Listed(u32),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct PresentIndexPart {
    pub name: String,
    pub attached: bool,
    /// Its own build ended well.
    pub valid: bool,
}
