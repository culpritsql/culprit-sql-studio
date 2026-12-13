//! Register the PostgreSQL analysis of heap updates on the admitted scan.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Scan;
use culprit_model::finding::CheckInfo;
use culprit_model::t;
use culprit_postgres_knowledge::hot_updates::HotUpdatesDiagnosis;

pub fn hot_updates_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    HotUpdatesDiagnosis::declaration().info(
        engines.roster().engines(),
        t!("check.hot_updates.info.title"),
        t!("check.hot_updates.info.description"),
    )
}

check!(
    HotUpdatesCheck: hot_updates_info,
    kit = run,
    evidence = &[Evidence::IndexCatalog, Evidence::Tables(culprit_check_kit::evidence::requirements::TableMeasure::HotUpdates)],
);

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &HotUpdatesDiagnosis::default())
}
