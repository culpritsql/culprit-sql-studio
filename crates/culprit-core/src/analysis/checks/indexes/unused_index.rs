//! Compose the portable usage diagnosis and the owner's invalid-index contribution in one slot.

use super::Finding;
use crate::analysis::checks::context::CheckContext;
use culprit_check_kit::{Check as PortableCheck, CheckDecl, Scan};
use culprit_checks::indexes::{CatalogCheck, CatalogRule, filter_groups::PreparedScans};

check!(UnusedIndexCheck: culprit_checks::indexes::unused::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind_unused(context.source, context.scans()?)?)
}

pub(crate) struct UnusedCheck<'a> {
    portable: CatalogCheck<'a>,
    invalid: Option<Box<dyn PortableCheck + 'a>>,
}

impl PortableCheck for UnusedCheck<'_> {
    fn declaration(&self) -> &CheckDecl {
        self.portable.declaration()
    }
    fn run(&self, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<culprit_check_kit::Finding>> {
        let mut findings = self.portable.run(scan)?;
        if let Some(invalid) = &self.invalid {
            findings.extend(invalid.run(scan)?);
        }
        Ok(findings)
    }
}

pub(crate) fn bind_unused<'a>(
    source: crate::ResolvedSnapshot<'a>,
    scans: &PreparedScans<'a>,
) -> culprit_model::error::Result<UnusedCheck<'a>> {
    let catalog = scans.catalog();
    let invalid = crate::native_spec(source.engine()).checks().invalid_index(source, scans)?;
    Ok(UnusedCheck { portable: CatalogCheck::bind(catalog.clone(), CatalogRule::Unused), invalid })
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
