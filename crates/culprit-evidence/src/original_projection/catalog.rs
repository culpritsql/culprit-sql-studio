//! A catalog is an acquisition-time observation. Its source must qualify for the
//! primary database independently of clock order, completeness or input position.
pub mod history;
pub mod pair;
pub mod provenance;
pub mod rows;
pub mod selection;
mod subjects;

use super::state::SnapshotEnvelope;
use culprit_protocol::synthesis_catalog::{CatalogPolicy, SavedObject};
use culprit_protocol::{
    CollectionTarget, DatasetFields, NativeDatasetRules, NativeReadContext, SourcePartition, StateSnapshotDescription,
};

/// A row of the saved captures that can say which object it describes.
pub trait CatalogRow {
    fn saved_object(&self) -> Option<SavedObject<'_>>;
}

pub trait CatalogSource: SnapshotEnvelope<Dataset = DatasetFields<Self::NativeDataset>> {
    type NativeDataset: NativeDatasetRules + Eq;

    fn catalog_snapshot(&self) -> Option<&StateSnapshotDescription<Self::Dataset>> {
        self.snapshot().filter(|header| header.dataset.is_catalog())
    }

    fn supports_standalone_catalog(&self) -> bool {
        self.target().database().is_some()
            && self.snapshot().is_some_and(|header| header.dataset.supports_standalone_catalog())
    }

    /// An inconsistent native partition cannot contribute a catalog or receive one.
    fn catalog_scope(&self) -> Option<CatalogScope<'_>>;
}

pub struct CatalogScope<'a> {
    pub name: &'a str,
    pub partition: &'a SourcePartition,
    pub owner: Option<ReadOwner<'a>>,
}

/// Only a history acquisition, never the execution observed in that history,
/// can bind a cluster-wide primary to a local catalog.
pub enum ReadOwner<'a> {
    HistoryAcquisition(&'a NativeReadContext),
    CatalogAcquisition(&'a NativeReadContext),
    LocalResource(NativeReadContext),
    Snapshot(NativeReadContext),
    Observation(NativeReadContext),
}

impl ReadOwner<'_> {
    fn context(&self) -> &NativeReadContext {
        match self {
            Self::HistoryAcquisition(owner) | Self::CatalogAcquisition(owner) => owner,
            Self::LocalResource(owner) | Self::Snapshot(owner) | Self::Observation(owner) => owner,
        }
    }

    fn snapshot_writable(&self) -> Option<bool> {
        match self {
            Self::CatalogAcquisition(_) | Self::LocalResource(_) | Self::Snapshot(_) => {
                self.context().database_writable
            }
            Self::HistoryAcquisition(_) | Self::Observation(_) => None,
        }
    }
}

impl CatalogScope<'_> {
    fn is_local(&self) -> bool {
        matches!(self.partition, SourcePartition::InstanceLocal { .. })
    }

    fn names_its_process(&self) -> bool {
        self.is_local() || matches!(self.owner, Some(ReadOwner::CatalogAcquisition(_)))
    }

    /// What one server process says of itself is only true for that process, and its settings are such a thing. The
    /// tables are those of the whole database, but two reads that name different processes may be of two servers that had
    /// this address one after the other.
    fn needs_same_process(&self, catalog: &Self, is_settings: bool) -> bool {
        catalog.is_local()
            || (self.names_its_process() && catalog.names_its_process())
            || (self.is_local() && is_settings)
    }

    /// Whether settings from two times can be compared. Many of them only change when the server starts again, and it stays
    /// the same server then.
    fn same_server(&self, earlier: &Self) -> bool {
        if !self.names_its_process() && !earlier.names_its_process() {
            return self.compatible_roles(earlier);
        }
        let (Some(now), Some(then)) = (&self.owner, &earlier.owner) else { return false };
        let (now, then) = (now.context(), then.context());
        now.partition.same_member(&then.partition)
            && now.database_writable.is_some()
            && now.database_writable == then.database_writable
    }

    /// Whether one process read both, in the same role. Then it doesn't matter whether one of them was filed under the
    /// whole database.
    fn same_local_owner(&self, catalog: &Self) -> bool {
        let Some(primary) = &self.owner else { return false };
        let Some(acquisition @ (ReadOwner::LocalResource(_) | ReadOwner::CatalogAcquisition(_))) = &catalog.owner
        else {
            return false;
        };
        let primary = primary.context();
        let acquired = acquisition.context();
        primary.same_local_database_owner(acquired)
            && primary.database_writable.is_some()
            && primary.database_writable == acquired.database_writable
    }

    fn compatible_roles(&self, catalog: &Self) -> bool {
        let primary = self.owner.as_ref().and_then(ReadOwner::snapshot_writable);
        let acquired = catalog.owner.as_ref().and_then(ReadOwner::snapshot_writable);
        primary.zip(acquired).is_none_or(|(a, b)| a == b)
    }
}

/// Where a catalog of the same database can be filed. [`qualify`] still judges each one that is there.
pub fn places<S: CatalogSource>(primary: &S) -> Vec<SourcePartition> {
    let Some(scope) = primary.target().database().and(primary.catalog_scope()) else { return Vec::new() };
    if !scope.partition.places_database(primary.target()) {
        return Vec::new();
    }
    let mut places = vec![scope.partition.clone()];
    let read_by = scope.owner.as_ref().map(|owner| owner.context().partition.clone());
    for place in std::iter::once(SourcePartition::Target).chain(read_by) {
        if place.places_database(primary.target()) && !places.contains(&place) {
            places.push(place);
        }
    }
    places
}

/// Whether the candidate describes the database of the primary, by what the engine declares about its catalogs.
pub fn qualify<'a, S: CatalogSource>(
    policy: &CatalogPolicy,
    primary: &S,
    candidate: &'a S,
) -> Option<CatalogScope<'a>> {
    let database = primary.target().database()?;
    let dataset = &candidate.snapshot()?.dataset;
    if primary.target() != candidate.target() {
        return None;
    }
    let source = primary.catalog_scope()?;
    let catalog = candidate.catalog_scope()?;
    if !source.partition.places_database(primary.target()) || !catalog.partition.places_database(candidate.target()) {
        return None;
    }
    let is_settings = dataset == &DatasetFields::Settings;
    let compares_settings =
        is_settings && primary.snapshot().is_some_and(|header| header.dataset == DatasetFields::Settings);
    let of_the_cluster = policy.shares_cluster_catalog && catalog.partition == &SourcePartition::Target && !is_settings;
    let qualified = if of_the_cluster {
        true
    } else if database.incarnation.is_none() {
        if policy.requires_local_owner_without_incarnation {
            source.same_local_owner(&catalog)
        } else if compares_settings {
            source.same_server(&catalog)
        } else if source.needs_same_process(&catalog, is_settings) {
            source.same_local_owner(&catalog)
        } else {
            source.compatible_roles(&catalog)
        }
    } else if source.partition == catalog.partition {
        source.compatible_roles(&catalog)
    } else {
        read_from(&source, &catalog, candidate.target()) || (source.is_local() && source.same_local_owner(&catalog))
    };
    qualified.then_some(catalog)
}

/// Whether the history of the whole database was read from the server that the catalog is of.
fn read_from(source: &CatalogScope<'_>, catalog: &CatalogScope<'_>, target: &CollectionTarget) -> bool {
    matches!(source.owner, Some(ReadOwner::HistoryAcquisition(owner))
        if owner.names_its_database()
            && &owner.target == target
            && &owner.partition == catalog.partition)
}

#[cfg(test)]
mod tests;
