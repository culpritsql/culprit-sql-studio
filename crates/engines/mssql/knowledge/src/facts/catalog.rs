//! SQL Server owns catalog row admission, stable keys, validity and expression redaction.
//! Bind a decoded row once, then use the same read association for immediate and retained rows.
use super::MssqlFact;
use crate::catalog::capture::{CatalogRead, CatalogRow};
use crate::dataset::MssqlDataset;
use culprit_model::{Result, error_detail::CollectionStop};
use culprit_mssql_portable::reports::statements::RowName;
use culprit_protocol::DatasetFields;

impl<Request, Source, Row> From<CatalogRow> for MssqlFact<Request, Source, Row> {
    fn from(row: CatalogRow) -> Self {
        match row {
            CatalogRow::Table(table) => Self::MssqlTable(table),
            CatalogRow::Index(index) => Self::MssqlIndex(index),
            CatalogRow::IndexOperations(operations) => Self::MssqlIndexOperations(operations),
            CatalogRow::Statistics(statistics) => Self::MssqlStatistics(statistics),
            CatalogRow::Column(column) => Self::MssqlColumn(column),
            CatalogRow::CheckConstraint(check) => Self::MssqlCheckConstraint(check),
            CatalogRow::ForeignKey(key) => Self::MssqlForeignKey(key),
            CatalogRow::Object(object) => Self::MssqlObject(object),
            CatalogRow::Trigger(trigger) => Self::MssqlDmlTrigger(trigger),
            CatalogRow::Partition(boundary) => Self::MssqlPartitionBoundary(boundary),
        }
    }
}

impl<Request, Source, Row> MssqlFact<Request, Source, Row> {
    pub fn catalog_read(&self) -> Option<CatalogRead> {
        Some(match self {
            Self::MssqlTable(_) => CatalogRead::Tables,
            Self::MssqlIndex(_) => CatalogRead::Indexes,
            Self::MssqlIndexOperations(_) => CatalogRead::IndexOperations,
            Self::MssqlStatistics(_) => CatalogRead::Statistics,
            Self::MssqlColumn(_) => CatalogRead::Columns,
            Self::MssqlForeignKey(_) => CatalogRead::ForeignKeys,
            Self::MssqlCheckConstraint(_) => CatalogRead::CheckConstraints,
            Self::MssqlDmlTrigger(_) => CatalogRead::Triggers,
            Self::MssqlPartitionBoundary(_) => CatalogRead::Partitions,
            Self::MssqlObject(_) => CatalogRead::Objects,
            _ => return None,
        })
    }

    pub fn catalog_dataset(&self) -> Option<DatasetFields<MssqlDataset>> {
        Some(self.catalog_read()?.dataset(MssqlDataset::IndexOperations))
    }

    /// Retained structural assessments do not consume native operation counters.
    pub fn retained_catalog_dataset<D>(&self) -> Option<DatasetFields<D>> {
        self.catalog_dataset()?.try_map_native(|_| None)
    }

    pub fn definition_key(&self) -> Result<String> {
        match self {
            Self::MssqlForeignKey(key) => key.identity.key(),
            Self::MssqlColumn(column) => column.key(),
            Self::MssqlCheckConstraint(constraint) => constraint.identity.key(),
            Self::MssqlObject(object) => object.identity.key(),
            Self::MssqlDmlTrigger(trigger) => trigger.identity.key(),
            Self::MssqlPartitionBoundary(boundary) => boundary.key(),
            Self::MssqlCachedDefinition(definition) => definition.context.identity.row_name().map(RowName::into_text),
            Self::MssqlRetainedPlan(definition) => definition.context.identity.row_name().map(RowName::into_text),
            Self::MssqlStatementPlan(named) => named.key(),
            _ => Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error())),
        }
    }
    pub fn is_valid_definition(&self) -> bool {
        match self {
            Self::MssqlForeignKey(key) => key.is_valid(),
            Self::MssqlColumn(column) => column.is_valid(),
            Self::MssqlCheckConstraint(constraint) => constraint.is_valid(),
            Self::MssqlObject(object) => object.is_valid(),
            Self::MssqlDmlTrigger(trigger) => trigger.identity.is_valid() && trigger.is_valid(),
            Self::MssqlPartitionBoundary(boundary) => boundary.is_valid(),
            Self::MssqlCachedDefinition(definition) => definition.is_valid(),
            Self::MssqlRetainedPlan(definition) => definition.is_valid(),
            Self::MssqlStatementPlan(named) => named.is_valid(),
            _ => false,
        }
    }
    pub fn redact_definition(&mut self, grammar: &culprit_model::GrammarProfile) -> Result<()> {
        match self {
            Self::MssqlCheckConstraint(constraint) => constraint.definition.redact(grammar),
            Self::MssqlCachedDefinition(definition) => definition.redact(),
            Self::MssqlRetainedPlan(definition) => definition.redact(),
            Self::MssqlStatementPlan(named) => named.redact(),
            Self::MssqlPartitionBoundary(boundary) => {
                if let Some(value) = &mut boundary.display_value {
                    value.redact_partition_bound(grammar);
                }
            }
            Self::MssqlColumn(column) => {
                for expression in [&mut column.default, &mut column.computed].into_iter().flatten() {
                    expression.redact(grammar);
                }
            }
            Self::MssqlForeignKey(_) | Self::MssqlObject(_) | Self::MssqlDmlTrigger(_) => {}
            _ => return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error())),
        }
        Ok(())
    }
}
