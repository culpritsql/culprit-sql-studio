//! Native datasets and evidence eligibility for warehouse replay.
use crate::{
    catalog::{
        columns::MssqlColumnDefinition,
        indexes::{MssqlIndexParentKind, MssqlIndexSnapshot},
        projection::{MssqlIndexPresentation, ProjectedIndex},
    },
    dataset::MssqlDataset,
    plan_cache::memory::CacheEntryMemoryFocus,
};
use culprit_model::{
    catalog::{CatalogExpression, ColumnInfo},
    plan::DefinitionPayload,
};
use culprit_protocol::{
    CollectionTarget, DiagnosticCaptureRef, OperationalWindowRead, QueryHistoryDescription, SourcePartition,
    WarehousePrimary,
};

/// A declaration on the authenticated primary only permits opening a candidate companion.
/// The analysis still binds its exact rows, capture identity and measurement scope.
pub enum PrimaryObservation<'a> {
    Snapshot {
        dataset: MssqlDataset,
        cache_focus: Option<&'a CacheEntryMemoryFocus>,
        activity: Option<&'a DiagnosticCaptureRef>,
    },
    History(&'a QueryHistoryDescription),
}

impl PrimaryObservation<'_> {
    pub fn companion_primary(self, target: &CollectionTarget, partition: &SourcePartition) -> Option<WarehousePrimary> {
        if target.database()?.engine != crate::ID {
            return None;
        }
        match self {
            Self::History(history) if *partition == SourcePartition::Target && history.is_valid() => {
                Some(WarehousePrimary::QueryRuntime)
            }
            Self::Snapshot { dataset: MssqlDataset::QueryCompilation, .. } => Some(WarehousePrimary::QueryCompilation),
            Self::Snapshot { dataset: MssqlDataset::CachedRuntime, .. } => Some(WarehousePrimary::CachedStatements),
            Self::Snapshot { dataset: MssqlDataset::PageWaitTargets, activity: Some(_), .. } => {
                Some(WarehousePrimary::PageWaits)
            }
            Self::Snapshot { dataset: MssqlDataset::CacheEntryMemory, cache_focus: Some(_), .. } => {
                Some(WarehousePrimary::CacheEntryMemory)
            }
            _ => None,
        }
    }
}

pub trait WarehouseDataset: Sized {
    fn warehouse_operational_read(self) -> Option<OperationalWindowRead>;
    fn warehouse_spill_definitions(self) -> bool;
}

impl WarehouseDataset for MssqlDataset {
    fn warehouse_operational_read(self) -> Option<OperationalWindowRead> {
        match self {
            Self::CurrentRequestMemory => Some(OperationalWindowRead::RequestGrants),
            Self::CachedRuntime => Some(OperationalWindowRead::CompletedSpills),
            _ => None,
        }
    }

    fn warehouse_spill_definitions(self) -> bool {
        matches!(self, Self::CachedDefinitions)
    }
}

/// A definition capture must be independent of the runtime capture and advertise a supported source.
pub fn spill_definition_candidate(
    distinct_capture: bool,
    has_definitions: bool,
    supported_source: impl FnOnce() -> bool,
) -> bool {
    distinct_capture && has_definitions && supported_source()
}

pub fn table_catalog_includes_index(indexed_view: bool) -> bool {
    !indexed_view
}

/// Descriptive replay may show an index or column without its unavailable expression.
/// It cannot infer filter matches, a read time, or a default from missing text.
fn expression_text(expression: Option<&CatalogExpression>) -> Option<String> {
    match &expression?.payload {
        DefinitionPayload::Available { text, .. } => Some(text.clone()),
        _ => None,
    }
}

impl MssqlIndexSnapshot {
    pub fn warehouse_index(&self) -> Option<ProjectedIndex> {
        if !table_catalog_includes_index(self.parent_kind == MssqlIndexParentKind::IndexedView) {
            return None;
        }
        self.clone().into_index_stat(MssqlIndexPresentation {
            filter: expression_text(self.filter.as_ref()),
            filter_facts: None,
            last_read: None,
            counters_since: None,
            created_at_latest: None,
        })
    }
}

impl MssqlColumnDefinition {
    pub fn warehouse_column(&self) -> ColumnInfo {
        self.clone().into_column_info(expression_text(self.default.as_ref()))
    }
}

#[cfg(test)]
#[test]
fn companion_reads_require_the_native_database_and_exact_declared_scope() {
    use culprit_model::{DatabaseIdentity, EngineId};

    let primary = |engine, dataset| {
        let target = DatabaseIdentity::server(engine, "app", "example.invalid", 1433, None).into();
        PrimaryObservation::Snapshot { dataset, cache_focus: None, activity: None }
            .companion_primary(&target, &SourcePartition::Target)
    };
    assert_eq!(primary(crate::ID, MssqlDataset::QueryCompilation), Some(WarehousePrimary::QueryCompilation));
    assert_eq!(primary(crate::ID, MssqlDataset::CachedRuntime), Some(WarehousePrimary::CachedStatements));
    assert_eq!(primary(EngineId::from_static("other-owner"), MssqlDataset::QueryCompilation), None);
    assert_eq!(primary(crate::ID, MssqlDataset::CacheEntryMemory), None);
    assert_eq!(primary(crate::ID, MssqlDataset::PageWaitTargets), None);
    assert_eq!(primary(crate::ID, MssqlDataset::CachedDefinitions), None);
}
