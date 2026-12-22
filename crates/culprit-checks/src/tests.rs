//! Each check of this package needs a scan that makes it report, or it could stop reporting unnoticed.

use culprit_check_kit::{
    index_definition::KeyLayout,
    test_support::{FixtureScan, checks_without_a_scan},
};

use crate::indexes::{AdmittedCatalog, CatalogFacts, catalog::Usage};

mod indexes;
mod posture;
mod queries;
mod regression;
mod server;
mod workload;

/// Checks that only the demo scans make report. Write a scan and drop the line; never add one.
const ONLY_IN_THE_DEMO: &[&str] = &["filtered-scan", "plan-insights", "plan-warnings"];

/// The fixture's catalog, read in full, with ordered indexes whose reads were counted for `watched_days`.
fn admitted_catalog(fixture: &FixtureScan, watched_days: f64) -> AdmittedCatalog<'_> {
    let facts = CatalogFacts {
        catalog_available: true,
        layouts: vec![KeyLayout::Ordered; fixture.base().fields().indexes.len()],
        usage: Usage { all_read_members: true, watched_days: Some(watched_days) },
    };
    AdmittedCatalog::admit(&fixture.scan(), &fixture.contributed(facts)).unwrap()
}

#[test]
fn every_check_has_a_scan_that_makes_it_report() {
    let missing = checks_without_a_scan(env!("CARGO_MANIFEST_DIR"));
    assert_eq!(missing, ONLY_IN_THE_DEMO, "a check without `assert_reports`, or a line to drop from the list");
}
