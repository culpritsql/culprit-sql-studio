//! Use the admitted catalog layout for table definitions, indexes, drift and advice.

pub trait NativeCatalogPolicy: Send + Sync {
    /// The catalog layout determines which observations can prove a partition expiry.
    fn partition_policy(&self) -> Option<culprit_check_kit::partition_tail::PartitionPolicy> {
        None
    }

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

    fn permits_table_index_advice(&self, _snapshot: &crate::SnapshotDraft, _schema: &str, _table: &str) -> bool {
        true
    }

    /// Engine-declared message key (`since`, `key`) explaining why an unread index backing a foreign
    /// key cannot be dropped when the storage engine requires a backing index.
    fn required_foreign_key_index_note(&self) -> Option<culprit_model::i18n::CatalogKey<'static>> {
        None
    }

    /// Only owners with a native optimizer request source contribute these candidates.
    fn optimizer_candidates(
        &self,
        _source: crate::ResolvedSnapshot<'_>,
        _plans: culprit_model::engine_access::CheckPlans<'_>,
        _findings: &culprit_check_kit::index_findings::links::CatalogLinks<'_>,
    ) -> Vec<culprit_model::reports::advice::IndexCandidate> {
        Vec::new()
    }
}

impl NativeCatalogPolicy for super::Portable {}
