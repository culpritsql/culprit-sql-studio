use super::*;
use crate::original_projection::test_support::{Capture, Dataset, Domain};
use culprit_model::StateSourceCoverage;
use culprit_protocol::SourcePartition;

#[test]
fn the_judged_catalog_must_be_first_and_have_a_qualified_partition() {
    let orders = Capture::snapshot(Dataset::Tables, 4);
    let primary = orders.original();
    let mut previous = Capture::snapshot(Dataset::Columns, 2);
    let earlier = previous.original();
    assert!(CatalogInputs::<Domain>::standalone(&primary, &[&primary, &earlier]).is_ok());
    assert!(CatalogInputs::<Domain>::standalone(&primary, &[&earlier, &primary]).is_err());

    // An unqualified companion is kept for the coverage report. It cannot itself be judged.
    previous.source.context.partition = SourcePartition::InstanceLocal { member: None, epoch: None };
    let unqualified = previous.original();
    assert!(CatalogInputs::<Domain>::standalone(&primary, &[&primary, &unqualified]).is_ok());
    assert!(CatalogInputs::<Domain>::standalone(&unqualified, &[&unqualified]).is_err());
}

#[test]
fn a_complete_catalog_needs_both_a_complete_native_read_and_all_its_rows() {
    let mut saved = Capture::snapshot(Dataset::Columns, 1).definitions(&["id"]);
    let mut original = saved.original();
    assert!(complete_catalog(&original));
    original.rows.clear();
    assert!(!complete_catalog(&original));

    saved.header().sources = vec![StateSourceCoverage::observed("statements".into(), 1, false)];
    assert!(!complete_catalog(&saved.original()));
}

#[test]
fn a_gone_row_cannot_make_its_catalog_look_like_another_database() {
    // The test reader returns a database number for each saved object.
    let first = Capture::snapshot(Dataset::Columns, 4).definitions(&["old", "shop", "shop-key"]);
    let same = Capture::snapshot(Dataset::ForeignKeys, 3).definitions(&["shop"]);
    let other = Capture::snapshot(Dataset::CheckConstraints, 2).definitions(&["other"]);
    let (first, same, other) = (first.original(), same.original(), other.original());
    let mut selection = CatalogSelection {
        primary: &first,
        role: CatalogRole::Primary,
        originals: vec![(0, &first), (1, &same), (2, &other)],
        incomplete: vec![],
        issues: vec![],
        gone: BTreeMap::from([(0, BTreeSet::from([0]))]),
        left_out: BTreeMap::from([(0, BTreeSet::from([2]))]),
    };
    selection.keep_one_subject(|object| {
        let database = object.id.split('-').next();
        SavedNumbers { database, ..Default::default() }
    });
    let selected = selection.into_parts();
    assert_eq!(selected.issues, [Issue::ChangedCatalogSubject]);
    let included = selected.originals.iter().map(|one| (one.input, one.kept().collect::<Vec<_>>()));
    assert_eq!(included.collect::<Vec<_>>(), [(0, vec![1]), (1, vec![0])]);
}
