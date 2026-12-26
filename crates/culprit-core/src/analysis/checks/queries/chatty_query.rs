//! Bind the admitted statement owner and wait policy for the round-trip diagnosis.

use super::Finding;
use crate::analysis::checks::context::CheckContext;

use culprit_checks::chatty_query::ChattyDiagnosis;

check!(ChattyQueryCheck: culprit_checks::chatty_query::DECLARATION, kit = run);

pub(crate) fn bind<'a>(source: crate::ResolvedSnapshot<'a>, base: &culprit_model::SnapshotBase) -> ChattyDiagnosis<'a> {
    ChattyDiagnosis::bind(
        crate::analysis::portable::scan_origin(source, base),
        source.plans(),
        crate::own_policies(&source.engine().id()).waits.history,
    )
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.base()))
}

#[cfg(test)]
mod tests;
