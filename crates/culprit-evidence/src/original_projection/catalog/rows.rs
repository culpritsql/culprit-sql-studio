//! Materialized catalog rows are independent of their concrete table and index
//! extensions. The archive keeps their receipts separately from the rows consumed by checks.

use culprit_model::{
    catalog::{ColumnInfo, ConstraintIssue, ForeignKey, Setting, StatisticsInfo},
    resources::SequenceCapacity,
};
use culprit_protocol::{ProjectedCatalog, ProjectedCatalogRow};

/// One native row may contribute several objects. A constraint name contributes
/// only a reference, never a claim that the engine distrusts the constraint.
#[derive(Clone)]
pub struct CatalogRows<Table, Index> {
    pub tables: Vec<Table>,
    pub indexes: Vec<Index>,
    pub columns: Vec<ColumnInfo>,
    pub statistics: Vec<StatisticsInfo>,
    pub settings: Vec<Setting>,
    pub foreign_keys: Vec<ForeignKey>,
    pub constraints: Vec<ConstraintIssue>,
    pub sequences: Vec<SequenceCapacity>,
}

impl<Table, Index> Default for CatalogRows<Table, Index> {
    fn default() -> Self {
        Self {
            tables: Vec::new(),
            indexes: Vec::new(),
            columns: Vec::new(),
            statistics: Vec::new(),
            settings: Vec::new(),
            foreign_keys: Vec::new(),
            constraints: Vec::new(),
            sequences: Vec::new(),
        }
    }
}

impl<Table, Index> CatalogRows<Table, Index> {
    /// For whoever only shows them. The checks also have to say where each object comes from.
    pub fn show<T: Into<Table>, I: Into<Index>>(&mut self, projected: ProjectedCatalog<T, I>) {
        projected.rows.into_iter().for_each(|(_, row)| self.insert(row));
    }

    pub(super) fn insert<T: Into<Table>, I: Into<Index>>(&mut self, row: ProjectedCatalogRow<T, I>) {
        match row {
            ProjectedCatalogRow::Table(table) => self.tables.push((*table).into()),
            ProjectedCatalogRow::Index(index) | ProjectedCatalogRow::IndexWithoutNames(index) => {
                self.indexes.push((*index).into());
            }
            ProjectedCatalogRow::Column(column) => self.columns.push(column),
            ProjectedCatalogRow::ForeignKey(key) => self.foreign_keys.push(key),
            ProjectedCatalogRow::Constraint(issue) => self.record_issue(issue),
            ProjectedCatalogRow::ConstraintName { .. } => {}
            ProjectedCatalogRow::Statistics(stat) => self.statistics.push(stat),
            ProjectedCatalogRow::Sequence(sequence) => self.sequences.push(sequence),
        }
    }

    /// The relationship read and the constraint read can describe the same
    /// unvalidated foreign key. Merge only that issue and keep both receipts.
    fn record_issue(&mut self, issue: ConstraintIssue) {
        if let Some(existing) = self.constraints.iter_mut().find(|existing| {
            existing.schema == issue.schema
                && existing.table == issue.table
                && existing.name == issue.name
                && existing.kind == issue.kind
        }) {
            existing.inheritance_child |= issue.inheritance_child;
            existing.disabled |= issue.disabled;
        } else {
            self.constraints.push(issue);
        }
    }
}
