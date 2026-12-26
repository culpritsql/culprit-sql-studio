//! Supply the admitted transaction and original retention evidence to the portable check.

use super::Finding;
#[cfg(test)]
use crate::SnapshotDraft as Snapshot;
use crate::analysis::checks::context::CheckContext;
use culprit_check_kit::Contributed;
use culprit_checks::held_cleanup::HeldCleanupDiagnosis;
use culprit_model::SnapshotBase;

check!(HeldCleanupCheck: culprit_checks::held_cleanup::DECLARATION, kit = run);

pub(crate) fn bind(
    source: crate::ResolvedSnapshot<'_>,
    base: &SnapshotBase,
) -> culprit_model::error::Result<HeldCleanupDiagnosis> {
    let engine = source.engine();
    let retained = crate::native_spec(engine).cleanup().check_evidence(source)?;
    Ok(HeldCleanupDiagnosis::bind(
        Contributed::new(crate::analysis::portable::scan_origin(source, base), retained),
        crate::own_policies(&engine.id()).cleanup,
    ))
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.base())?)
}

#[cfg(test)]
pub(crate) fn held_cleanup(snapshot: &Snapshot) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&HeldCleanupCheck, snapshot)
}
