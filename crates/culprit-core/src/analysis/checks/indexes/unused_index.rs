//! The shared rule for unused indexes. What only the engine of the scan finds beside it is in the engine's own list.

use super::Finding;
use crate::analysis::checks::context::CheckContext;
use culprit_checks::indexes::{CatalogCheck, CatalogRule, unused::DECLARATION};

check!(UnusedIndexCheck: DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&CatalogCheck::bind(context.catalog()?, CatalogRule::Unused))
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
