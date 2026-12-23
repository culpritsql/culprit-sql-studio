//! Each check of this package needs a scan that makes it report, or it could stop reporting unnoticed.

use culprit_check_kit::{
    index_definition::KeyLayout,
    test_support::{FixtureScan, checks_without_a_scan},
};
use culprit_model::{Severity, finding::Actionability};

use crate::{
    indexes::{AdmittedCatalog, CatalogFacts, catalog::Usage, filter_groups::PreparedScans},
    pipeline::finalize_and_rank_findings,
};

mod indexes;
mod plans;
mod posture;
pub(crate) mod queries;
mod regression;
mod server;
mod workload;

/// The fixture's catalog, read in full, with ordered indexes whose reads were counted for `watched_days`.
fn admitted_catalog(fixture: &FixtureScan, watched_days: f64) -> AdmittedCatalog<'_> {
    let facts = CatalogFacts {
        catalog_available: true,
        layouts: vec![KeyLayout::Ordered; fixture.base().fields().indexes.len()],
        usage: Usage { all_read_members: true, watched_days: Some(watched_days) },
    };
    AdmittedCatalog::admit(&fixture.scan(), &fixture.contributed(facts)).unwrap()
}

/// The full scans of that catalog, with an index to look for on every table.
fn prepared_scans(fixture: &FixtureScan) -> PreparedScans<'_> {
    let catalog = admitted_catalog(fixture, 10.0);
    PreparedScans::admit(catalog, &fixture.scan(), fixture.roster(), |_, _| true).unwrap()
}

#[test]
fn every_check_has_a_scan_that_makes_it_report() {
    assert_eq!(checks_without_a_scan(env!("CARGO_MANIFEST_DIR")), [""; 0], "a check without `assert_reports`");
}

/// A small improvement can wait. What is graded higher needs attention, whatever its check said.
#[test]
fn only_a_low_improvement_stays_optional() {
    for (severity, kept) in [
        (Severity::Low, Actionability::OptionalImprovement),
        (Severity::Medium, Actionability::NeedsAttention),
        (Severity::High, Actionability::NeedsAttention),
    ] {
        let mut found = workload::spill(1.0);
        found[0].severity = severity;
        found[0].actionability = Actionability::OptionalImprovement;
        finalize_and_rank_findings(&mut found, |finding| finding, |finding| finding);
        assert_eq!(found[0].actionability, kept, "{severity:?}");
    }
}
