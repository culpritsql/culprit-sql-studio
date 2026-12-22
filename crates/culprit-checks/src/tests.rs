//! Each check of this package needs a scan that makes it report, or it could stop reporting unnoticed.

use std::{collections::BTreeSet, fs, path::Path};

use culprit_check_kit::{index_definition::KeyLayout, test_support::FixtureScan};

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

fn sources(directory: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(sources(&path));
        } else if !path.ends_with("src/tests.rs") {
            found.push(fs::read_to_string(path).unwrap());
        }
    }
    found
}

/// The ID in each `CheckDecl::new(CheckId::parse(…))` of a file, written there or in a constant beside it.
fn declared(source: &str) -> impl Iterator<Item = &str> {
    let quoted = |after: &'static str, text| str::split_once(text, after).and_then(|(_, id)| id.split('"').next());
    source.split("CheckDecl::new(").skip(1).map(move |declaration| {
        let id = declaration.split("CheckId::parse(").nth(1).unwrap_or(declaration);
        let id = if id.starts_with('"') { quoted("\"", id) } else { quoted("const ID: &str = \"", source) };
        id.expect("a declaration names its check")
    })
}

fn reported(source: &str) -> impl Iterator<Item = &str> {
    let calls = source.split("assert_reports(").skip(1);
    calls.filter_map(|finding| finding.trim_start().strip_prefix('"')?.split(':').next())
}

/// Reading the sources also finds a check that was written but never registered.
#[test]
fn every_check_has_a_scan_that_makes_it_report() {
    let sources = sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"));
    let declared: BTreeSet<_> = sources.iter().flat_map(|source| declared(source)).collect();
    let reported: BTreeSet<_> = sources.iter().flat_map(|source| reported(source)).collect();
    assert!(declared.len() > 30, "the declarations have moved: {declared:?}");

    let missing: Vec<_> = declared.difference(&reported).copied().collect();
    assert_eq!(missing, ONLY_IN_THE_DEMO, "a check without `assert_reports`, or a line to drop from the list");
}
