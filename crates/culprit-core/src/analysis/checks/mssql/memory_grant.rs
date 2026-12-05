//! Attach the qualified original native statement-cache row to its Kit finding.

use crate::analysis::checks::pressure::*;
use crate::{
    StatementGrantReference, analysis::evidence::Requirement as Evidence, analysis::views::statement_grants, source_id,
    telemetry::SourceObservation,
};
use culprit_check_kit::{Contributed, Scan};
use culprit_mssql::memory_grant::{MemoryGrantDiagnosis, RetainedEntry};

const ID: &str = "memory-grant";

pub fn memory_grant_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.memory_grant.info.title"),
        category: Category::Queries,
        engines: vec![crate::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.memory_grant.info.description"),
    })
}

check!(
    MemoryGrantCheck: memory_grant_info,
    kit = run,
    evidence = &[Evidence::Source(source_id::GRANTS), Evidence::Incomplete(key!("evidence.statement_grants_historical"))],
);

type NativeReferences = Vec<StatementGrantReference>;

pub(crate) fn bind(
    source: crate::ResolvedSnapshot<'_>,
    base: &crate::SnapshotBase,
) -> (MemoryGrantDiagnosis, NativeReferences) {
    let mut entries = Vec::new();
    let mut references = Vec::new();
    let snapshot = source.wire();
    let outcome = snapshot.source_outcome(source_id::GRANTS);
    if let Some(pressure) = &snapshot.pressure {
        for grant in pressure
            .native
            .grants
            .iter()
            .filter_map(|read| statement_grants::read_cases(read, true).ok())
            .flatten()
            .filter(|grant| !grant.row.context.origin.is_culprit())
        {
            let SourceObservation::Snapshot { snapshot: description, .. } = &grant.snapshot.description.observation
            else {
                continue;
            };
            let mut states = description.sources.iter().map(|source| source.state).collect::<Vec<_>>();
            states.extend(outcome.map(|source| source.state));
            let receipt_index = references.len();
            references.push(StatementGrantReference {
                snapshot_key: grant.snapshot_key.clone(),
                observation_key: grant.observation_key,
                capture: grant.snapshot.capture.clone(),
                identity: grant.row.context.identity.clone(),
            });
            entries.push(RetainedEntry {
                receipt_index,
                clocks_key: grant.snapshot_key,
                entry_key: grant.entry_key,
                counters: statement_grants::grant_counters(grant.row),
                statement: grant.row.statement.clone(),
                qualified: grant.snapshot.description.is_partition_qualified(),
                source_known: outcome.is_some(),
                states,
            });
        }
    }
    let diagnosis =
        MemoryGrantDiagnosis::bind(Contributed::new(crate::analysis::portable::scan_origin(source, base), entries));
    (diagnosis, references)
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> crate::Result<Vec<Finding>> {
    let (diagnosis, references) = bind(source, scan.base());
    diagnosis
        .run_with_receipts(scan)?
        .into_iter()
        .map(|(finding, index)| {
            let reference = references.get(index).ok_or(culprit_model::EngineRefusal::InvalidSource)?;
            let mut finding = Finding::from(finding);
            finding.facts.statement_grant = Some(reference.clone());
            Ok(finding)
        })
        .collect()
}

#[cfg(test)]
pub(crate) fn memory_grant(snapshot: &Snapshot) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&MemoryGrantCheck, snapshot)
}

#[cfg(test)]
mod scope_tests;
