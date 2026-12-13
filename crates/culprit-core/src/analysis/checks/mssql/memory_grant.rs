//! Attach the qualified original native statement-cache row to its Kit finding.

use culprit_model::{
    finding::{Category, CheckInfo},
    key, t,
};

use crate::analysis::checks::pressure::*;
use crate::{analysis::evidence::Requirement as Evidence, source_id};
use culprit_check_kit::Scan;
use culprit_mssql::memory_grant::MemoryGrantDiagnosis;

const ID: &str = "memory-grant";

pub fn memory_grant_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.memory_grant.info.title"),
        category: Category::Queries,
        engines: vec![culprit_portable_roster::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.memory_grant.info.description"),
    })
}

check!(
    MemoryGrantCheck: memory_grant_info,
    kit = run,
    evidence = &[Evidence::Source(source_id::GRANTS), Evidence::Incomplete(key!("evidence.statement_grants_historical"))],
);

pub(crate) fn bind<'a>(
    source: crate::ResolvedSnapshot<'a>,
    base: &culprit_model::SnapshotBase,
) -> MemoryGrantDiagnosis<'a> {
    let snapshot = source.wire();
    let reads = snapshot
        .pressure
        .iter()
        .flat_map(|pressure| &pressure.native.grants)
        .filter_map(|read| read.retained_read().ok());
    MemoryGrantDiagnosis::bind(
        crate::analysis::portable::scan_origin(source, base),
        reads,
        snapshot.source_outcome(source_id::GRANTS).map(|outcome| outcome.state),
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    Ok(bind(source, scan.base())
        .run_with_receipts(scan)?
        .into_iter()
        .map(|(finding, reference)| {
            let mut finding = Finding::from(finding);
            finding.facts.statement_grant = Some(reference);
            finding
        })
        .collect())
}

#[cfg(test)]
pub(crate) fn memory_grant(snapshot: &Snapshot) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&MemoryGrantCheck, snapshot)
}

#[cfg(test)]
mod scope_tests;
