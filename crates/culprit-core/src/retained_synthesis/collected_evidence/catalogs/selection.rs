use super::{
    CollectionDescription, OriginalProjection, Result, RetainedAccess, SnapshotCaptureHeader, SnapshotDataset,
    SourceObservation, StateSnapshotDescription,
};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::collected_evidence::invalid;
use culprit_evidence::original_projection::catalog::{CatalogPolicy, CatalogScope, CatalogSource, ReadOwner};
use culprit_model::derived_diagnosis::DerivedContextIssue as Issue;
use culprit_model::locate_error;
use culprit_protocol::CatalogHeads;

pub fn dataset(original: &dyn OriginalProjection<NativeProjection>) -> Option<SnapshotDataset> {
    catalog_snapshot(original.source()).map(|snapshot| snapshot.dataset)
}

/// Classify catalog reads once for both input provenance and catalog projection.
/// Settings have a separate evaluator and object definitions can contribute context.
pub(crate) fn catalog_snapshot(source: &CollectionDescription) -> Option<&StateSnapshotDescription> {
    source.observation.snapshot().filter(|snapshot| {
        supports_standalone(snapshot.dataset)
            || matches!(snapshot.dataset, SnapshotDataset::Settings | SnapshotDataset::Objects)
    })
}

pub(crate) fn supports_standalone(dataset: SnapshotDataset) -> bool {
    matches!(
        dataset,
        SnapshotDataset::Tables
            | SnapshotDataset::Indexes
            | SnapshotDataset::Columns
            | SnapshotDataset::Statistics
            | SnapshotDataset::ForeignKeys
            | SnapshotDataset::CheckConstraints
            | SnapshotDataset::Triggers
            | SnapshotDataset::Partitions
            | SnapshotDataset::Sequences
    )
}

pub(crate) fn policy(engine: RetainedAccess<'_>) -> CatalogPolicy {
    let owner = crate::native_spec(engine.owner());
    CatalogPolicy {
        requires_local_owner_without_incarnation: owner.requires_local_catalog_owner_without_incarnation(),
        shares_cluster_catalog: owner.shares_cluster_catalog_across_nodes(),
    }
}

impl CatalogSource for CollectionDescription {
    const SETTINGS: Self::Dataset = SnapshotDataset::Settings;

    fn catalog_scope(&self) -> Option<CatalogScope<'_>> {
        self.partition_is_consistent().then(|| CatalogScope {
            name: &self.source,
            partition: &self.partition,
            owner: read_owner(self),
        })
    }
}

fn read_owner(source: &CollectionDescription) -> Option<ReadOwner<'_>> {
    if let Some(history) = source.query_history() {
        return history.acquisition_owner.as_deref().map(ReadOwner::HistoryAcquisition);
    }
    if source.observation.activity().is_some() {
        return source.activity_read_context().ok().map(ReadOwner::Observation);
    }
    if let Some(context) = source.observation.snapshot_acquisition_context() {
        return Some(ReadOwner::CatalogAcquisition(context));
    }
    if let Some(context) = source.observation.execution_context() {
        return Some(ReadOwner::Observation(context.clone()));
    }
    let context = source.snapshot_read_context().ok()?;
    match source.observation {
        SourceObservation::Snapshot {
            header: Some(SnapshotCaptureHeader::LocalResource { .. }), scope: None, ..
        } => Some(ReadOwner::LocalResource(context)),
        _ => Some(ReadOwner::Snapshot(context)),
    }
}

pub(super) struct CatalogSelection<'a> {
    pub originals: Vec<(u16, &'a dyn OriginalProjection<NativeProjection>)>,
    pub issues: Vec<Issue>,
}

pub(super) fn heads<'a>(
    primary: &dyn OriginalProjection<NativeProjection>,
    originals: &[&'a dyn OriginalProjection<NativeProjection>],
    engine: RetainedAccess<'_>,
) -> Result<CatalogSelection<'a>> {
    select(primary, originals, engine, CatalogHeads::as_of(primary.collected_from())?)
}

fn select<'a>(
    primary: &dyn OriginalProjection<NativeProjection>,
    originals: &[&'a dyn OriginalProjection<NativeProjection>],
    engine: RetainedAccess<'_>,
    mut heads: CatalogHeads<'a, dyn OriginalProjection<NativeProjection> + 'a, SnapshotDataset>,
) -> Result<CatalogSelection<'a>> {
    let policy = policy(engine);
    for (index, &original) in originals.iter().enumerate() {
        if original.capture() == primary.capture() {
            continue;
        }
        let Some(dataset) = dataset(original) else { continue };
        heads.consider(
            original,
            dataset,
            index,
            original.collected_until(),
            policy.qualify(primary.source(), original.source()).is_some(),
        )?;
    }
    let (selected, issues) = heads.finish();
    let originals = selected.into_iter().map(|head| (head.input, head.original)).collect();
    Ok(CatalogSelection { originals, issues })
}

pub(super) fn heads_including_primary<'a, 'r>(
    primary: &'a dyn OriginalProjection<NativeProjection>,
    originals: &[&'a dyn OriginalProjection<NativeProjection>],
    admit: impl FnOnce() -> Result<RetainedAccess<'r>>,
) -> Result<(CatalogSelection<'a>, RetainedAccess<'r>)> {
    let primary_dataset = dataset(primary).ok_or_else(|| locate_error!(invalid()))?;
    let heads = CatalogHeads::with_primary(primary, primary_dataset, primary.collected_until())?;
    if originals.first().is_some_and(|head| head.original() != primary.original()) {
        return Err(locate_error!(invalid()));
    }
    validate_catalog_envelope(primary)?;
    if !primary.source().partition.is_qualified() {
        return Err(locate_error!(invalid()));
    }
    let companions = originals
        .iter()
        .skip(1)
        .copied()
        .filter(|candidate| candidate.capture() != primary.capture() && dataset(*candidate).is_some());
    for candidate in companions.clone() {
        validate_catalog_envelope(candidate)?;
    }
    let engine = admit()?;
    for candidate in companions {
        engine.roster().admit_value(candidate.source())?;
    }
    Ok((select(primary, originals, engine, heads)?, engine))
}

fn validate_catalog_envelope(original: &dyn OriginalProjection<NativeProjection>) -> Result<()> {
    let source = original.source();
    let header = source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    if source.target.database().is_none()
        || !source.target.is_valid()
        || !source.partition_is_consistent()
        || !original.original().is_valid()
        || original.original().source_scope_id != source.captured_range()?.scope_id
        || !header.is_valid()
        || original.records().len() > header.records as usize
    {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}
