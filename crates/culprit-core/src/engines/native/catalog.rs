//! Use the admitted catalog layout for table definitions, indexes, drift and advice.

pub trait NativeCatalogPolicy: Send + Sync {
    /// Choose the source for this table's definition using the selected owner's catalog.
    fn table_ddl_source(
        &self,
        _table: &crate::TableStat,
        _primary_key: Option<&crate::IndexStat>,
    ) -> culprit_model::catalog::TableDdlSource {
        culprit_model::catalog::TableDdlSource::catalog()
    }

    /// Catalog key layout (ordered vs hash-prefixed vs unknown) for an index on this engine.
    fn index_key_layout<'a>(&self, _index: &'a crate::IndexStat) -> culprit_checks::indexes::catalog::KeyLayout<'a> {
        culprit_checks::indexes::catalog::KeyLayout::Ordered
    }

    /// The target catalog must support the source index's definition before drift can offer SQL.
    fn permits_drift_index(&self, _target: Option<&crate::TableStat>, _source: &crate::IndexStat) -> bool {
        true
    }

    fn permits_table_index_advice(&self, snapshot: &crate::SnapshotDraft, schema: &str, table: &str) -> bool {
        crate::analysis::checks::own::permits_index_on(snapshot, schema, table)
    }
}

impl NativeCatalogPolicy for super::Portable {}
