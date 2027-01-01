//! A catalog can speak for another capture only where its owner can vouch for the same database.
use super::*;
use crate::original_projection::test_support::{Dataset, NoNativeDataset, context};
use culprit_model::{NativeIdentity, identity::DatabaseLocation};

const DATABASE: CatalogPolicy = CatalogPolicy::NOTHING_SAVED;
const CLUSTER: CatalogPolicy = CatalogPolicy { shares_cluster_catalog: true, ..DATABASE };

struct Read<'a> {
    header: StateSnapshotDescription<Dataset>,
    target: &'a CollectionTarget,
    partition: &'a SourcePartition,
    acquired: Option<&'a NativeReadContext>,
}

impl SnapshotEnvelope for Read<'_> {
    type Dataset = Dataset;
    fn snapshot(&self) -> Option<&StateSnapshotDescription<Self::Dataset>> {
        Some(&self.header)
    }
    fn target(&self) -> &CollectionTarget {
        self.target
    }
}

impl CatalogSource for Read<'_> {
    type NativeDataset = NoNativeDataset;
    fn catalog_scope(&self) -> Option<CatalogScope<'_>> {
        let owner = self.acquired.map(|read| {
            if self.header.dataset.is_catalog() {
                ReadOwner::CatalogAcquisition(read)
            } else {
                ReadOwner::HistoryAcquisition(read)
            }
        });
        Some(CatalogScope { name: "fixture", partition: self.partition, owner })
    }
}

impl<'a> Read<'a> {
    fn of(dataset: Dataset, owner: &'a NativeReadContext) -> Self {
        Self {
            header: StateSnapshotDescription {
                dataset,
                observed_from: owner.observed_from.clone(),
                observed_until: owner.observed_until.clone(),
                records: 0,
                sources: vec![],
            },
            target: &owner.target,
            partition: &owner.partition,
            acquired: Some(owner),
        }
    }

    fn database_wide(mut self) -> Self {
        self.partition = &SourcePartition::Target;
        self
    }

    fn without_owner(mut self) -> Self {
        self.acquired = None;
        self
    }
}

fn restarted() -> NativeReadContext {
    let mut later = context(3, 4);
    let SourcePartition::InstanceLocal { epoch, .. } = &mut later.partition else { unreachable!() };
    *epoch = Some("restarted".into());
    later
}

#[test]
fn settings_can_cross_a_restart_only_on_the_same_member_in_the_same_known_role() {
    let before = context(1, 2);
    let settings = Read::of(Dataset::Settings, &before);
    let mut later = restarted();
    let matches =
        |owner: &NativeReadContext| qualify(&DATABASE, &Read::of(Dataset::Settings, owner), &settings).is_some();
    assert!(matches(&later));
    assert!(qualify(&DATABASE, &Read::of(Dataset::Tables, &later), &settings).is_none());
    assert!(qualify(&DATABASE, &settings, &Read::of(Dataset::Tables, &later)).is_none());
    later.database_writable = Some(false);
    assert!(!matches(&later));
    later.database_writable = None;
    assert!(!matches(&later));
    let unknown = Read::of(Dataset::Settings, &later);
    assert!(qualify(&DATABASE, &unknown, &unknown).is_none());
    let mut another = restarted();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut another.partition else { unreachable!() };
    member.native = NativeIdentity::new("secondary");
    assert!(!matches(&another));
}

#[test]
fn a_cluster_can_share_tables_without_sharing_a_members_settings() {
    let old = context(1, 2);
    let current = restarted();
    let primary = Read::of(Dataset::StatementCounters, &current);
    let local = Read::of(Dataset::Tables, &old);
    assert!(qualify(&CLUSTER, &primary, &local).is_none());
    let tables = local.database_wide();
    assert!(qualify(&CLUSTER, &primary, &tables).is_some());
    let settings = Read::of(Dataset::Settings, &old).database_wide();
    assert!(qualify(&CLUSTER, &primary, &settings).is_none());
    assert!(qualify(&DATABASE, &primary, &tables).is_none());
    assert!(qualify(&DATABASE, &primary, &tables.without_owner()).is_some());
    assert!(qualify(&DATABASE, &primary, &settings.without_owner()).is_none());
}

#[test]
fn a_catalog_acquisition_can_name_a_process_even_in_the_database_namespace() {
    let earlier = context(1, 2);
    let later = restarted();
    let primary = Read::of(Dataset::Indexes, &later).database_wide();
    let tables = Read::of(Dataset::Tables, &earlier).database_wide();
    assert!(qualify(&DATABASE, &primary, &tables).is_none());
    assert!(qualify(&DATABASE, &primary, &tables.without_owner()).is_some());
    let earlier_settings = Read::of(Dataset::Settings, &earlier).database_wide().without_owner();
    let current = Read::of(Dataset::Settings, &later).database_wide();
    assert!(qualify(&DATABASE, &current, &earlier_settings).is_none());
    assert!(qualify(&DATABASE, &current.without_owner(), &earlier_settings).is_some());
}

#[test]
fn matching_names_cannot_cover_a_missing_generation_or_a_different_database() {
    let owner = context(1, 2);
    let mut other = owner.clone();
    let CollectionTarget::Database(database) = &mut other.target else { unreachable!() };
    database.database = "elsewhere".into();
    let unqualified = SourcePartition::InstanceLocal { member: None, epoch: None };
    let primary = Read::of(Dataset::Tables, &owner);
    let foreign = Read::of(Dataset::Indexes, &other).database_wide();
    assert!(qualify(&CLUSTER, &primary, &foreign).is_none());
    let missing = Read { partition: &unqualified, ..Read::of(Dataset::Tables, &owner) };
    assert!(places(&missing).is_empty());
    assert!(qualify(&CLUSTER, &missing, &Read::of(Dataset::Tables, &owner).database_wide()).is_none());
    assert!(qualify(&DATABASE, &primary, &missing).is_none());
    assert_eq!(places(&primary), [owner.partition.clone(), SourcePartition::Target]);
}

#[test]
fn a_database_incarnation_allows_local_context_from_the_actual_history_reader() {
    let mut owner = context(1, 2);
    let CollectionTarget::Database(database) = &mut owner.target else { unreachable!() };
    database.incarnation = Some("one".into());
    let history = Read::of(Dataset::StatementCounters, &owner).database_wide();
    let catalog = Read::of(Dataset::Tables, &owner);
    assert_eq!(places(&history), [SourcePartition::Target, owner.partition.clone()]);
    assert!(qualify(&DATABASE, &history, &catalog).is_some());
    assert!(qualify(&DATABASE, &catalog, &catalog).is_some());
    let mut unrelated = restarted();
    unrelated.target = owner.target.clone();
    assert!(qualify(&DATABASE, &history, &Read::of(Dataset::Tables, &unrelated)).is_none());
    let mut wrong_target = context(1, 2);
    let foreign =
        Read { acquired: Some(&wrong_target), ..Read::of(Dataset::StatementCounters, &owner).database_wide() };
    assert!(qualify(&DATABASE, &foreign, &catalog).is_none());
    wrong_target.partition = SourcePartition::InstanceLocal { member: None, epoch: None };
    let unknown =
        Read { acquired: Some(&wrong_target), ..Read::of(Dataset::StatementCounters, &owner).database_wide() };
    assert_eq!(places(&unknown), [SourcePartition::Target]);
}

#[test]
fn a_read_of_one_process_goes_with_what_that_process_read_for_the_whole_database() {
    let of_generation = |mut owner: NativeReadContext| {
        let CollectionTarget::Database(database) = &mut owner.target else { unreachable!() };
        database.incarnation = Some("one".into());
        owner
    };
    let owner = of_generation(context(1, 2));
    let jobs = Read::of(Dataset::StatementCounters, &owner);
    let goes_with = |catalog: &NativeReadContext| {
        [Dataset::Settings, Dataset::Tables]
            .map(|dataset| qualify(&DATABASE, &jobs, &Read::of(dataset, catalog).database_wide()).is_some())
    };
    assert_eq!(goes_with(&owner), [true, true]);
    assert_eq!(goes_with(&of_generation(restarted())), [false, false]);
    let mut replica = owner.clone();
    replica.database_writable = Some(false);
    assert_eq!(goes_with(&replica), [false, false]);
    let unnamed = Read::of(Dataset::Settings, &owner).database_wide().without_owner();
    assert!(qualify(&DATABASE, &jobs, &unnamed).is_none());
}

#[test]
fn a_copy_that_hides_its_start_has_the_tables_of_its_database_only_if_that_has_an_id_of_its_own() {
    let mut owner = context(1, 2);
    let SourcePartition::InstanceLocal { epoch, .. } = &mut owner.partition else { unreachable!() };
    *epoch = None;
    for incarnation in [None, Some("one")] {
        let CollectionTarget::Database(database) = &mut owner.target else { unreachable!() };
        database.incarnation = incarnation.map(Into::into);
        let catalog = Read::of(Dataset::Tables, &owner);
        let history = Read::of(Dataset::StatementCounters, &owner).database_wide();
        for primary in [&catalog, &history] {
            assert_eq!(qualify(&DATABASE, primary, &catalog).is_some(), incarnation.is_some(), "{incarnation:?}");
            assert_eq!(places(primary).contains(&owner.partition), incarnation.is_some(), "{incarnation:?}");
        }
    }
    // Nobody promises that the ID of a restored database is a new one. So the address and the copy have to be the same too.
    let settings = Read::of(Dataset::Settings, &owner);
    assert!(qualify(&DATABASE, &settings, &settings).is_some());
    let mut elsewhere = owner.clone();
    let CollectionTarget::Database(database) = &mut elsewhere.target else { unreachable!() };
    database.location = DatabaseLocation::Server { host: "another-server".into(), port: 1000, instance: None };
    let mut another_copy = owner.clone();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut another_copy.partition else {
        unreachable!()
    };
    member.native = NativeIdentity::new("another-copy");
    for other in [&elsewhere, &another_copy] {
        assert!(qualify(&DATABASE, &settings, &Read::of(Dataset::Settings, other)).is_none(), "{other:?}");
    }
}

mod settings;
