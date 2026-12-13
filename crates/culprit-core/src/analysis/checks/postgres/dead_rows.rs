//! Register the PostgreSQL owner's dead-row diagnosis with this snapshot's cleanup evidence.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::TableMeasure;
use culprit_check_kit::{Contributed, Scan};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{Capability, CheckId, SnapshotBase, t};
use culprit_postgres_knowledge::dead_rows::DeadRowsDiagnosis;

const ID: &str = "dead-rows";

pub fn dead_rows_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.dead_rows.info.title"),
        category: Category::Maintenance,
        engines: vec![culprit_portable_roster::engine_ids::POSTGRES],
        requires: vec![Capability::TableStats],
        description: t!("check.dead_rows.info.description"),
    })
}

check!(
    DeadRowsCheck: dead_rows_info,
    kit = run,
    evidence = &[Evidence::Tables(TableMeasure::DeadRows), Evidence::Settings],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> DeadRowsDiagnosis {
    DeadRowsDiagnosis::bind(
        CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(
            crate::analysis::portable::scan_origin(source, base),
            super::super::maintenance::data_cleanup_holders(source.wire()),
        ),
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    Ok(culprit_checks::analyze(scan, source.roster(), &[&bind(source, scan.base())])?
        .into_iter()
        .map(Finding::from)
        .collect())
}

#[cfg(test)]
pub(crate) fn dead_rows(snapshot: &crate::SnapshotDraft) -> Vec<Finding> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let source = crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
    let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
    let contributions = culprit_check_kit::Contributions::default();
    run(source, &inputs.scan(&contributions).unwrap()).unwrap()
}
