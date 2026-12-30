use super::{point, pool, reads::*};
use crate::reads::OwnRead;
use crate::sources::{CONFIGURED_LOG_RATES, DATABASE_PROPERTIES, SUSPECT_PAGES};
use std::collections::BTreeSet;

#[test]
fn a_read_declares_the_sources_of_its_families_and_no_others() {
    fn named(families: Vec<point::Family>, others: &[&'static str]) -> BTreeSet<&'static str> {
        families.into_iter().map(|family| family.source().name).chain(others.iter().copied()).collect()
    }
    // Both come with the proof of the database.
    let of_the_proof = [DATABASE_PROPERTIES.name, CONFIGURED_LOG_RATES.name];
    for (declared, read) in [
        (DatabaseOperational::SOURCES, named(point::families(), &of_the_proof)),
        (InstanceOperational::SOURCES, named(point::shared_families(), &[])),
        (PoolOperational::SOURCES, named(pool::FAMILIES.into(), &[])),
    ] {
        assert_eq!(declared.iter().copied().collect::<BTreeSet<_>>(), read);
        assert_eq!(declared.len(), read.len(), "a source stands twice in {declared:?}");
    }
}

#[test]
fn unselected_operational_families_never_collect_suspect_page_history() {
    let local = point::families().into_iter().find(|family| family.source().name == SUSPECT_PAGES.name).unwrap();
    assert!(matches!(local.availability(true), point::Availability::NotApplicable));
    assert!(point::shared_families().iter().all(|family| family.source().name != SUSPECT_PAGES.name));
}
