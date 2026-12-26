//! The shared rule for unused indexes, with what only the engine of the scan finds beside it.

use super::Finding;
use crate::analysis::checks::context::CheckContext;
use culprit_check_kit::{Check as PortableCheck, CheckDecl, Scan, SharedCheck};
use culprit_checks::indexes::{CatalogCheck, CatalogRule};

check!(UnusedIndexCheck: culprit_checks::indexes::unused::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind_unused(context)?)
}

pub(crate) struct UnusedCheck<'a> {
    portable: CatalogCheck<'a>,
    own: Option<Box<dyn PortableCheck + 'a>>,
}

impl PortableCheck for UnusedCheck<'_> {
    fn declaration(&self) -> &CheckDecl {
        self.portable.declaration()
    }
    fn run(&self, scan: &Scan<'_>) -> culprit_model::error::Result<culprit_check_kit::Findings> {
        let mut findings = self.portable.run(scan)?;
        if let Some(own) = &self.own {
            findings.extend(own.run(scan)?);
        }
        Ok(findings)
    }
}

pub(crate) fn bind_unused<'a>(context: &CheckContext<'a>) -> culprit_model::error::Result<UnusedCheck<'a>> {
    let shared = &*culprit_checks::indexes::unused::DECLARATION;
    let own = crate::analysis::checks::own::beside(SharedCheck::UnusedIndex, shared, context)?;
    Ok(UnusedCheck { portable: CatalogCheck::bind(context.catalog()?, CatalogRule::Unused), own })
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
