//! Supply the admitted transaction and original retention evidence to the portable check.

use super::Finding;
#[cfg(test)]
use crate::SnapshotDraft as Snapshot;
use crate::analysis::checks::context::CheckContext;
use crate::engines::cleanup::CleanupEngine;
use culprit_check_kit::Contributed;
use culprit_checks::held_cleanup::HeldCleanupDiagnosis;
use culprit_model::SnapshotBase;

check!(HeldCleanupCheck: culprit_checks::held_cleanup::DECLARATION, kit = run);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> HeldCleanupDiagnosis {
    let engine = source.engine().id();
    let holders = CleanupEngine::of(&engine).map(|own| (own.holders)(source.wire())).unwrap_or_default();
    HeldCleanupDiagnosis::bind(
        Contributed::new(crate::analysis::portable::scan_origin(source, base), holders),
        crate::own_policies(&engine).cleanup,
    )
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.base()))
}

#[cfg(test)]
pub(crate) fn held_cleanup(snapshot: &Snapshot) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&HeldCleanupCheck, snapshot)
}
