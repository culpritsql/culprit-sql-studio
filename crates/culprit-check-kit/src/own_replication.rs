//! Rows about replicas and their links in a form that only one engine has.
//!
//! Some of them say something only together with the member of the server that answered. Their read records which one,
//! and the engine compares both.
use crate::replication::Details;
use culprit_model::{Result, replication::ReplicationCondition};
use culprit_protocol::{
    DatasetFields, NativeReadContext, StateSnapshotDescription, source_observation::CollectionSource,
};

/// What such a row says about itself.
pub trait ReplicationRow {
    fn key(&self) -> String;
    fn is_valid(&self) -> bool;
    /// Whether the engine reads such a row from a source with this name, or leaves the name to whoever reads it.
    fn accepts_source(&self, source: &str) -> bool;
    /// Whether it says nothing without the member that answered.
    fn needs_member(&self) -> bool;
    fn conditions(&self) -> Vec<ReplicationCondition>;
    fn details(&self) -> Details;
}

pub trait OwnReplication: Sized {
    type Row<'a>: ReplicationRow
    where
        Self: 'a;

    /// `None` for any other fact.
    fn replication_row(&self) -> Option<Self::Row<'_>>;

    /// Whether a read recorded with this which member answered, and was that member's. `None` for any other fact.
    fn names_member_of<Dataset>(
        &self,
        source: &impl CollectionSource,
        snapshot: &StateSnapshotDescription<DatasetFields<Dataset>>,
    ) -> Option<bool>;

    /// Whether it names the member that a read here reached. False for any other fact.
    fn names_member_at(&self, context: &NativeReadContext) -> bool;

    /// Whether the member that `member` names gave this row to the read here.
    fn was_given_by(&self, member: &Self, context: &NativeReadContext) -> bool;

    /// Hides what a shared copy of a row, or of the member's name, may not show. An error for any other fact.
    fn redact_replication_for_sharing(&mut self) -> Result<()>;
}
