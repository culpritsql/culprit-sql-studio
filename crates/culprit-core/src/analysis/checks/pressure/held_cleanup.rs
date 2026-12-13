//! Supply the admitted transaction and original retention evidence to the portable check.

use super::{Category, CheckInfo, Finding, t};
#[cfg(test)]
use crate::SnapshotDraft as Snapshot;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::{Contributed, Scan};
use culprit_model::SnapshotBase;
use std::sync::LazyLock;

pub(super) static DECLARATION: LazyLock<culprit_check_kit::CheckDecl> = LazyLock::new(|| {
    culprit_checks::held_cleanup::declaration(culprit_model::CheckId::parse(ID).expect("declared check ID"))
});
use culprit_checks::held_cleanup::HeldCleanupDiagnosis;

const ID: &str = "held-cleanup";

pub fn held_cleanup_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.held_cleanup.info.title"),
        category: Category::Maintenance,
        engines: engines.where_supported(|s| s.operational_signals),
        requires: vec![],
        description: t!("check.held_cleanup.info.description"),
    }
}

check!(
    HeldCleanupCheck: held_cleanup_info,
    kit = run,
    evidence = &[Evidence::Pressure { signal: None, timed_files: false, complete: false }],
);

pub(crate) fn bind(
    source: crate::ResolvedSnapshot<'_>,
    base: &SnapshotBase,
) -> culprit_model::error::Result<HeldCleanupDiagnosis> {
    let owner = crate::native_spec(source.engine());
    let retained = owner.cleanup_check_evidence(source)?;
    Ok(HeldCleanupDiagnosis::bind(
        &DECLARATION,
        Contributed::new(crate::analysis::portable::scan_origin(source, base), retained),
        owner.cleanup_check_words(),
    ))
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base())?)
}

#[cfg(test)]
pub(crate) fn held_cleanup(snapshot: &Snapshot) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&HeldCleanupCheck, snapshot)
}
