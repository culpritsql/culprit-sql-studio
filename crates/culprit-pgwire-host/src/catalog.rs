//! Native catalog metadata has one query/decoder per relation. User expressions are an explicit read policy.
use crate::{
    helpers::{flag, one},
    read::QueryRead,
};
use culprit_core::{Result, telemetry::SnapshotDataset};

pub use culprit_protocol::CatalogDefinitionKind as Kind;

pub trait KindExt {
    fn dataset(self) -> SnapshotDataset;
}

impl KindExt for Kind {
    fn dataset(self) -> SnapshotDataset {
        match self {
            Self::Columns => SnapshotDataset::Columns,
            Self::ForeignKeys => SnapshotDataset::ForeignKeys,
            Self::Checks | Self::UnvalidatedChecks | Self::UnvalidatedConstraints => SnapshotDataset::CheckConstraints,
            Self::Objects => SnapshotDataset::Objects,
            Self::Triggers => SnapshotDataset::Triggers,
            Self::Partitions => SnapshotDataset::Partitions,
            Self::Statistics => SnapshotDataset::Statistics,
        }
    }
}
pub async fn statistics_visible<R: QueryRead>(reader: &mut R, sql: &str) -> Result<bool> {
    flag(&one(reader, sql).await?, "visible")
}
