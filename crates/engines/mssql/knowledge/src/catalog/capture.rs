//! Original SQL Server catalog rows and the scope observed by their held reader.
use super::*;
pub const INDEX_OPERATIONS_SOURCE: &str = "index operations";
use crate::reads::PageOpening;
use culprit_protocol::{CollectionTarget, DatasetFields, SourcePartition};
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CatalogRead {
    Tables,
    Indexes,
    Statistics,
    Columns,
    CheckConstraints,
    ForeignKeys,
    Objects,
    Triggers,
    Partitions,
}
impl CatalogRead {
    pub const fn dataset<D>(self) -> DatasetFields<D> {
        match self {
            Self::Tables => DatasetFields::Tables,
            Self::Indexes => DatasetFields::Indexes,
            Self::Statistics => DatasetFields::Statistics,
            Self::Columns => DatasetFields::Columns,
            Self::CheckConstraints => DatasetFields::CheckConstraints,
            Self::ForeignKeys => DatasetFields::ForeignKeys,
            Self::Objects => DatasetFields::Objects,
            Self::Triggers => DatasetFields::Triggers,
            Self::Partitions => DatasetFields::Partitions,
        }
    }

    pub const fn source(self) -> &'static str {
        match self {
            Self::Tables => crate::read_sources::catalog::TABLES.id,
            Self::Indexes => crate::read_sources::catalog::INDEXES.id,
            Self::Statistics => crate::read_sources::catalog::STATISTICS.id,
            Self::Columns => crate::read_sources::catalog::COLUMNS.id,
            Self::CheckConstraints => crate::read_sources::catalog::CHECK_CONSTRAINTS.id,
            Self::ForeignKeys => crate::read_sources::catalog::FOREIGN_KEYS.id,
            Self::Objects => crate::read_sources::catalog::OBJECTS.id,
            Self::Triggers => crate::read_sources::catalog::TRIGGERS.id,
            Self::Partitions => crate::read_sources::catalog::PARTITIONS.id,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Tables => "table-state",
            Self::Indexes => "index-state",
            Self::Statistics => "statistics-state",
            Self::Columns => "column-state",
            Self::CheckConstraints => "check-constraint-state",
            Self::ForeignKeys => "foreign-key-state",
            Self::Objects => "object-metadata-state",
            Self::Triggers => "trigger-state",
            Self::Partitions => "partition-boundary-state",
        }
    }
}
pub struct CatalogHeader {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub observed_from: String,
}
impl PageOpening for CatalogHeader {
    fn owner(&self) -> (&CollectionTarget, &SourcePartition) {
        (&self.target, &self.partition)
    }

    fn observed_from(&self) -> &str {
        &self.observed_from
    }
}
#[derive(serde::Serialize)]
#[serde(untagged)]
pub enum CatalogRow {
    Table(Box<tables::MssqlTableSnapshot>),
    Index(Box<indexes::MssqlIndexSnapshot>),
    Statistics(Box<statistics::MssqlStatisticsSnapshot>),
    Column(Box<columns::MssqlColumnDefinition>),
    CheckConstraint(Box<check_constraints::MssqlCheckConstraint>),
    ForeignKey(Box<foreign_keys::MssqlForeignKey>),
    Object(Box<objects::MssqlCatalogObject>),
    Trigger(Box<triggers::MssqlDmlTrigger>),
    Partition(Box<partitions::MssqlPartitionBoundary>),
}
impl CatalogRow {
    /// An empty list has no counters to report. Only a retained index can carry this omission.
    pub(crate) fn usage_withheld(&self) -> bool {
        matches!(self, Self::Index(index) if index.usage == indexes::MssqlIndexUsage::NotCollected)
    }

    pub fn complete_scope(&self) -> bool {
        match self {
            Self::Table(v) => {
                v.heap_configuration.as_ref().is_none_or(|configuration| configuration.partitions_complete)
            }
            Self::Index(v) => v.configuration.as_ref().is_none_or(|configuration| configuration.partitions_complete),
            Self::Statistics(v) => v.properties_available,
            Self::Trigger(v) => v.event_metadata_complete(),
            Self::Partition(v) => v.value_identity_complete(),
            Self::Column(_) | Self::CheckConstraint(_) | Self::ForeignKey(_) | Self::Object(_) => true,
        }
    }
}
