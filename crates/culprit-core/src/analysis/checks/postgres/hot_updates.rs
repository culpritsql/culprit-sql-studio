//! Bind enforced foreign-key positions to the owner check's admitted catalog.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::{Contributed, Scan};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, SnapshotBase, t};
use culprit_postgres_knowledge::hot_updates::HotUpdatesDiagnosis;

pub fn hot_updates_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: CheckId::parse("hot-updates").expect("declared check ID"),
        title: t!("check.hot_updates.info.title"),
        category: Category::Maintenance,
        engines: vec![culprit_portable_roster::engine_ids::POSTGRES],
        requires: vec![],
        description: t!("check.hot_updates.info.description"),
    })
}

check!(
    HotUpdatesCheck: hot_updates_info,
    kit = run,
    evidence = &[Evidence::IndexCatalog, Evidence::Tables(culprit_check_kit::evidence::requirements::TableMeasure::HotUpdates)],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> HotUpdatesDiagnosis {
    let snapshot = source.wire();
    let mut enforced = crate::analysis::checks::indexes::enforced_foreign_keys(snapshot).peekable();
    let keys = snapshot
        .foreign_keys
        .iter()
        .enumerate()
        .filter_map(|(position, key)| {
            if std::ptr::eq(*enforced.peek()?, key) {
                enforced.next();
                Some(position)
            } else {
                None
            }
        })
        .collect();
    HotUpdatesDiagnosis::bind(Contributed::new(crate::analysis::portable::scan_origin(source, base), keys))
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}
