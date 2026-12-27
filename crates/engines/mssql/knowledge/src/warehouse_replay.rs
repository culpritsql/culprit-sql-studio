//! Evidence eligibility for warehouse replay.
use crate::{dataset::MssqlDataset, plan_cache::memory::CacheEntryMemoryFocus};
use culprit_protocol::{
    CollectionTarget, DiagnosticCaptureRef, QueryHistoryDescription, SourcePartition, WarehousePrimary,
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

/// A definition capture must be independent of the runtime capture and advertise a supported source.
pub fn spill_definition_candidate(
    distinct_capture: bool,
    has_definitions: bool,
    supported_source: impl FnOnce() -> bool,
) -> bool {
    distinct_capture && has_definitions && supported_source()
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
