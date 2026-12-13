//! Register the SQL Server owner's tier limit diagnosis.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Scan;
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, t};
use culprit_mssql::pressure_checks::tier_limit::TierLimitDiagnosis;

const ID: &str = "tier-limit";

pub fn tier_limit_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.tier_limit.info.title"),
        category: Category::Configuration,
        engines: vec![culprit_portable_roster::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.tier_limit.info.description"),
    })
}

check!(
    TierLimitCheck: tier_limit_info,
    kit = run,
    evidence = &[Evidence::Pressure { signal: None, timed_files: false, complete: false }],
);

pub(crate) fn bind() -> TierLimitDiagnosis {
    TierLimitDiagnosis::new(CheckId::parse(ID).expect("declared check ID"))
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind())
}

#[cfg(test)]
pub(crate) fn tier_limit(snapshot: &crate::SnapshotDraft) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&TierLimitCheck, snapshot)
}
