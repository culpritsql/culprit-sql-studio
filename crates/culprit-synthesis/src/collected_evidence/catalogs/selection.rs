use super::*;
use culprit_core::DerivedContextIssue as Issue;
use culprit_core::evidence::NativeProjection;
use culprit_model::locate_error;

pub fn dataset(original: &dyn OriginalProjection<NativeProjection>) -> Option<SnapshotDataset> {
    let dataset = original.source().observation.snapshot()?.dataset;
    matches!(
        dataset,
        SnapshotDataset::Tables
            | SnapshotDataset::Indexes
            | SnapshotDataset::Columns
            | SnapshotDataset::Statistics
            | SnapshotDataset::Settings
            | SnapshotDataset::ForeignKeys
            | SnapshotDataset::CheckConstraints
            | SnapshotDataset::Objects
            | SnapshotDataset::Triggers
            | SnapshotDataset::Partitions
            | SnapshotDataset::Sequences
    )
    .then_some(dataset)
}

#[cfg(test)]
pub fn same_scope(
    primary: &dyn OriginalProjection<NativeProjection>,
    original: &dyn OriginalProjection<NativeProjection>,
) -> bool {
    let fixture_roster = culprit_portable_roster::builtin_roster();
    same_scope_with(
        primary,
        original,
        RetainedAccess::resolve(Some(&fixture_roster), primary.source().target.engine()).expect("fixture owner"),
    )
}

pub(crate) fn same_scope_with(
    primary: &dyn OriginalProjection<NativeProjection>,
    original: &dyn OriginalProjection<NativeProjection>,
    engine: RetainedAccess<'_>,
) -> bool {
    let Some(database) = primary.source().target.database() else { return false };
    if primary.source().target != original.source().target
        || !primary.source().partition_is_consistent()
        || !original.source().partition_is_consistent()
        || !primary.source().partition.is_qualified()
        || !original.source().partition.is_qualified()
    {
        return false;
    }
    let requires_local_owner = match engine {
        RetainedAccess::Admitted { owner, .. } => {
            culprit_core::native_spec(owner).requires_local_catalog_owner_without_incarnation()
        }
    };
    let has_local_owner = requires_local_owner
        || matches!(primary.source().partition, SourcePartition::InstanceLocal { .. })
        || matches!(original.source().partition, SourcePartition::InstanceLocal { .. })
        || primary.source().observation.snapshot_acquisition_context().is_some()
        || original.source().observation.snapshot_acquisition_context().is_some();
    if database.incarnation.is_none() && has_local_owner {
        return same_local_catalog_owner(primary.source(), original.source());
    }
    if primary.source().partition == original.source().partition {
        let primary_writable = writable_hint(primary.source());
        let catalog_writable = writable_hint(original.source());
        return match (primary_writable, catalog_writable) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        };
    }
    if database.incarnation.is_some()
        && match engine {
            RetainedAccess::Admitted { owner, .. } => {
                culprit_core::native_spec(owner).shares_cluster_catalog_across_nodes()
            }
        }
        && original.source().partition == SourcePartition::Target
        && dataset(original) != Some(SnapshotDataset::Settings)
    {
        return true;
    }
    // This is the recorded acquisition owner only, never a historical query executor/replica assignment.
    database.incarnation.is_some()
        && primary.source().query_history().and_then(|history| history.acquisition_owner.as_deref()).is_some_and(
            |owner| {
                owner.has_qualified_local_owner()
                    && owner.target == original.source().target
                    && owner.partition == original.source().partition
            },
        )
}

fn writable_hint(source: &CollectionDescription) -> Option<bool> {
    source
        .observation
        .snapshot_acquisition_context()
        .and_then(|c| c.database_writable)
        .or_else(|| NativeReadContext::from_snapshot(source).ok().and_then(|c| c.database_writable))
}

fn same_local_catalog_owner(primary: &CollectionDescription, catalog: &CollectionDescription) -> bool {
    if !matches!(
        catalog.observation,
        SourceObservation::Snapshot {
            header: Some(SnapshotCaptureHeader::LocalResource { .. } | SnapshotCaptureHeader::Acquisition { .. }),
            scope: None,
            ..
        }
    ) {
        return false;
    }
    let Some(catalog_owner) = catalog
        .observation
        .snapshot_acquisition_context()
        .cloned()
        .or_else(|| NativeReadContext::from_snapshot(catalog).ok())
    else {
        return false;
    };
    let primary_owner = if let Some(history) = primary.query_history() {
        history.acquisition_owner.as_deref().cloned()
    } else if primary.observation.activity().is_some() {
        NativeReadContext::from_activity(primary).ok()
    } else {
        primary
            .observation
            .snapshot_acquisition_context()
            .cloned()
            .or_else(|| primary.observation.execution_context().cloned())
            .or_else(|| NativeReadContext::from_snapshot(primary).ok())
    };
    // Local partitions encode the source-observed DB recovery/file identity as well as its member/process.
    // Known equal endpoint roles do not establish continuous role or historical execution ownership.
    primary_owner.is_some_and(|owner| {
        owner.same_local_database_owner(&catalog_owner)
            && owner.database_writable.is_some()
            && owner.database_writable == catalog_owner.database_writable
    })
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
    let as_of = validation::time(primary.collected_from())?;
    let mut heads: Vec<(SnapshotDataset, u16, &'a dyn OriginalProjection<NativeProjection>, bool)> = Vec::new();
    let mut issues = Vec::new();
    for (index, &original) in originals.iter().enumerate() {
        if original.capture() == primary.capture() {
            continue;
        }
        let Some(dataset) = dataset(original) else {
            continue;
        };
        if !same_scope_with(primary, original, engine) {
            issue(&mut issues, Issue::UnqualifiedCatalogScope);
            continue;
        }
        let Ok(until) = validation::time(original.collected_until()) else {
            issue(&mut issues, Issue::UnknownCatalogClock);
            continue;
        };
        if until > as_of {
            issue(&mut issues, Issue::CatalogNotRetainedAsOf);
            continue;
        }
        let index = index.try_into().map_err(|_| locate_error!(invalid()))?;
        if let Some(head) = heads.iter_mut().find(|head| head.0 == dataset) {
            let current = validation::time(head.2.collected_until())?;
            if until > current {
                *head = (dataset, index, original, false);
            } else if until == current {
                head.3 = true;
            }
        } else {
            heads.push((dataset, index, original, false));
        }
    }
    let mut selected = Vec::new();
    for (_, index, original, ambiguous) in heads {
        if ambiguous {
            issue(&mut issues, Issue::AmbiguousCatalog);
        } else {
            selected.push((index, original));
        }
    }
    Ok(CatalogSelection { originals: selected, issues })
}

pub(super) fn heads_including_primary<'a, 'r>(
    primary: &'a dyn OriginalProjection<NativeProjection>,
    originals: &[&'a dyn OriginalProjection<NativeProjection>],
    admit: impl FnOnce() -> Result<RetainedAccess<'r>>,
) -> Result<(CatalogSelection<'a>, RetainedAccess<'r>)> {
    let as_of = validation::time(primary.collected_until())?;
    let primary_dataset = dataset(primary).ok_or_else(|| locate_error!(invalid()))?;
    if originals.first().is_some_and(|head| head.original() != primary.original()) {
        return Err(locate_error!(invalid()));
    }
    validate_catalog_envelope(primary)?;
    if !primary.source().partition.is_qualified() {
        return Err(locate_error!(invalid()));
    }
    for candidate in originals.iter().skip(1).copied().filter(|candidate| candidate.capture() != primary.capture()) {
        if dataset(candidate).is_some() {
            validate_catalog_envelope(candidate)?;
        }
    }
    let engine = admit()?;
    let mut heads: Vec<(SnapshotDataset, u16, &'a dyn OriginalProjection<NativeProjection>, bool)> =
        vec![(primary_dataset, 0, primary, false)];
    let mut issues = Vec::new();
    for (index, &original) in originals.iter().enumerate().skip(1) {
        if original.capture() == primary.capture() {
            continue;
        }
        let Some(ds) = dataset(original) else {
            continue;
        };
        if let Some(roster) = engine.roster() {
            roster.admit_value(original.source())?;
        }
        let qualification = if same_scope_with(primary, original, engine) {
            validation::time(original.collected_until())
                .map_err(|_| Issue::UnknownCatalogClock)
                .and_then(|until| if until <= as_of { Ok(until) } else { Err(Issue::CatalogNotRetainedAsOf) })
        } else {
            Err(Issue::UnqualifiedCatalogScope)
        };
        let until = match qualification {
            Ok(until) => until,
            Err(problem) => {
                issue(&mut issues, problem);
                continue;
            }
        };
        if ds == primary_dataset {
            continue;
        }
        let index = index.try_into().map_err(|_| locate_error!(invalid()))?;
        if let Some(head) = heads.iter_mut().find(|head| head.0 == ds) {
            let current = validation::time(head.2.collected_until())?;
            if until > current {
                *head = (ds, index, original, false);
            } else if until == current {
                head.3 = true;
            }
        } else {
            heads.push((ds, index, original, false));
        }
    }
    let mut selected = Vec::new();
    for (_, index, original, ambiguous) in heads {
        if ambiguous {
            issue(&mut issues, Issue::AmbiguousCatalog);
        } else {
            selected.push((index, original));
        }
    }
    Ok((CatalogSelection { originals: selected, issues }, engine))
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
fn issue(issues: &mut Vec<Issue>, issue: Issue) {
    if !issues.contains(&issue) {
        issues.push(issue);
    }
}
