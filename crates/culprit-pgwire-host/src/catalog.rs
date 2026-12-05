//! Bind portable catalog kinds to their saved capture datasets.
use culprit_core::telemetry::SnapshotDataset;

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
