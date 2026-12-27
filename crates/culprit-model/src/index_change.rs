//! What somebody has to know right before they change an index, because the list of indexes doesn't show it.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// An operation on an index of a table that has begun and hasn't ended. While there is one, the engine may refuse every
/// other change of that table's indexes. The index may be a new one, which no list of indexes has yet.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub struct UnfinishedIndexOperation {
    pub index: String,
    /// Somebody or a time limit stopped it for now. It goes on only when somebody resumes it.
    pub paused: bool,
    pub started_at: String,
    pub percent_done: u8,
}

/// What somebody is about to do with the indexes of a table.
#[derive(Clone, Copy)]
pub enum IndexStep<'a> {
    /// Create one. Somebody else may be building the same one, and most engines list an index only when it's built.
    Create,
    /// Build one again that the engine doesn't use as it is. Somebody else may have begun with that already.
    Rebuild,
    /// Drop these. Nobody was building them when they were read, but a build can have begun since, or have ended well.
    DropInvalid { indexes: &'a [String], read_at: &'a str },
    /// Change any of them, although this operation hasn't ended.
    Change { schema: &'a str, table: &'a str, unfinished: &'a UnfinishedIndexOperation },
}
