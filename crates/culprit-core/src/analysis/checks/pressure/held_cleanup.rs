//! Supply the admitted transaction and original retention evidence to the portable check.

use super::{CheckInfo, Finding, t};
#[cfg(test)]
use crate::SnapshotDraft as Snapshot;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Contributed;
use culprit_checks::held_cleanup::HeldCleanupDiagnosis;
use culprit_model::SnapshotBase;

pub fn held_cleanup_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_checks::held_cleanup::DECLARATION.info(
        engines.roster().engines(),
        t!("check.held_cleanup.info.title"),
        t!("check.held_cleanup.info.description"),
    )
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
        Contributed::new(crate::analysis::portable::scan_origin(source, base), retained),
        owner.cleanup_check_words(),
    ))
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.base())?)
}

#[cfg(test)]
pub(crate) fn held_cleanup(snapshot: &Snapshot) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&HeldCleanupCheck, snapshot)
}
