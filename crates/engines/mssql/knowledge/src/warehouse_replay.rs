//! Evidence eligibility for warehouse replay.
use crate::{dataset::MssqlDataset, facts::MssqlFact, plan_cache::memory::CacheEntryMemoryFocus};
use culprit_protocol::{
    CollectionTarget, DatasetFields, DiagnosticCaptureRef, QueryHistoryDescription, SourcePartition, WarehousePrimary,
    captured_snapshot::HeaderSource, own_focus::BuildsOn, source_observation::CollectionSource,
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

pub fn companion_primary<Source, Request, Row>(
    source: &Source,
    scope: Option<&MssqlFact<Request, Source, Row>>,
) -> Option<WarehousePrimary>
where
    Source: CollectionSource + HeaderSource<NativeDataset: From<MssqlDataset> + PartialEq>,
    MssqlFact<Request, Source, Row>: BuildsOn,
{
    let (target, partition) = source.target_partition();
    if let Some(history) = source.query_history() {
        return PrimaryObservation::History(history).companion_primary(target, partition);
    }
    let snapshot = source.operational_header()?;
    let dataset = [
        MssqlDataset::QueryCompilation,
        MssqlDataset::CachedRuntime,
        MssqlDataset::PageWaitTargets,
        MssqlDataset::CacheEntryMemory,
    ]
    .into_iter()
    .find(|&candidate| snapshot.dataset == DatasetFields::Native(candidate.into()))?;
    let cache_focus = match scope {
        Some(MssqlFact::CacheEntryMemoryScope { focus }) if source.execution_context().is_none() => {
            Some(focus.as_ref())
        }
        _ => None,
    };
    let activity = scope.and_then(BuildsOn::built_from).map(|built| built.poll);
    PrimaryObservation::Snapshot { dataset, cache_focus, activity: activity.as_ref() }
        .companion_primary(target, partition)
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
