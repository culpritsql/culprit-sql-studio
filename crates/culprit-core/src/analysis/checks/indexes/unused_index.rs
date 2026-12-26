//! The shared rule for unused indexes, with what only the engine of the scan finds beside it.

use super::Finding;
use crate::analysis::checks::{context::CheckContext, own::WithOwn};
use culprit_check_kit::SharedCheck;
use culprit_checks::indexes::{CatalogCheck, CatalogRule, unused::DECLARATION};

check!(UnusedIndexCheck: DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind_unused(context)?)
}

pub(crate) fn bind_unused<'a>(
    context: &CheckContext<'a>,
) -> culprit_model::error::Result<WithOwn<'a, CatalogCheck<'a>>> {
    let shared = CatalogCheck::bind(context.catalog()?, CatalogRule::Unused);
    WithOwn::bind(SharedCheck::UnusedIndex, &DECLARATION, shared, context)
}

/// The unused-index findings of `snapshot`: its cases, each worded.
#[cfg(test)]
pub(crate) fn unused_index(snapshot: &crate::SnapshotDraft) -> Vec<Finding> {
    {
        let snapshot: &crate::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        super::diagnosis::run_registered(
            culprit_checks::indexes::unused::DECLARATION.id.as_str(),
            snapshot,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
    }
}
