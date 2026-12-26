//! Attach the qualified original native statement-cache row to its Kit finding.

use crate::analysis::checks::context::CheckContext;

use crate::analysis::checks::pressure::*;
use culprit_mssql::memory_grant::MemoryGrantDiagnosis;

check!(MemoryGrantCheck: culprit_mssql::memory_grant::DECLARATION, kit = run);

pub(crate) fn bind<'a>(
    source: crate::ResolvedSnapshot<'a>,
    base: &culprit_model::SnapshotBase,
) -> MemoryGrantDiagnosis<'a> {
    let snapshot = source.wire();
    let reads = snapshot.pressure.iter().flat_map(|pressure| &pressure.native.grants);
    MemoryGrantDiagnosis::bind(
        crate::analysis::portable::scan_origin(source, base),
        reads,
        snapshot
            .source_outcome(culprit_mssql::read_sources::activity::STATEMENT_GRANTS.id)
            .map(|outcome| outcome.state),
    )
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    let found = bind(context.source, context.base()).run_with_receipts(context.scan())?;
    Ok(context.list(found.map(|(finding, reference)| {
        let mut finding = Finding::from(finding);
        finding.facts.statement_grant = Some(reference);
        finding
    })))
}

#[cfg(test)]
pub(crate) fn memory_grant(snapshot: &Snapshot) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&MemoryGrantCheck, snapshot)
}

#[cfg(test)]
mod scope_tests;
