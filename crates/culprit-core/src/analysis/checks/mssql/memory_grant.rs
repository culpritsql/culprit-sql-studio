//! Attach the qualified original native statement-cache row to its Kit finding.

use culprit_model::{
    finding::{Category, CheckInfo},
    key, t,
};

use crate::analysis::checks::pressure::*;
use crate::{
    StatementGrantReference, analysis::evidence::Requirement as Evidence, source_id, telemetry::SourceObservation,
};
use culprit_check_kit::{Contributed, Scan};
use culprit_mssql::memory_grant::{MemoryGrantDiagnosis, RetainedEntry, grant_counters};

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

type NativeReferences = Vec<StatementGrantReference>;

pub(crate) fn bind(
    source: crate::ResolvedSnapshot<'_>,
    base: &culprit_model::SnapshotBase,
) -> (MemoryGrantDiagnosis, NativeReferences) {
    let mut entries = Vec::new();
    let mut references = Vec::new();
    let snapshot = source.wire();
    let outcome = snapshot.source_outcome(source_id::GRANTS);
    if let Some(pressure) = &snapshot.pressure {
        for read in &pressure.native.grants {
            if !read.is_valid_read(true) {
                continue;
            }
            let Ok(snapshot_key) = read.key() else {
                continue;
            };
            let Ok(rows) = read
                .observations
                .iter()
                .map(|row| Ok((row, row.context.identity.key()?, read.entry_key(row)?)))
                .collect::<culprit_model::error::Result<Vec<_>>>()
            else {
                continue;
            };
            let SourceObservation::Snapshot { snapshot: description, .. } = &read.description.observation else {
                continue;
            };
            let mut states = description.sources.iter().map(|source| source.state).collect::<Vec<_>>();
            states.extend(outcome.map(|source| source.state));
            let qualified = read.description.is_partition_qualified();
            for (row, observation_key, entry_key) in rows {
                if row.context.origin.is_culprit() {
                    continue;
                }
                let receipt_index = references.len();
                references.push(StatementGrantReference {
                    snapshot_key: snapshot_key.clone(),
                    observation_key,
                    capture: read.capture.clone(),
                    identity: row.context.identity.clone(),
                });
                entries.push(RetainedEntry {
                    receipt_index,
                    clocks_key: snapshot_key.clone(),
                    entry_key,
                    counters: grant_counters(row),
                    statement: row.statement.clone(),
                    qualified,
                    source_known: outcome.is_some(),
                    states: states.clone(),
                });
            }
        }
    }
    let diagnosis =
        MemoryGrantDiagnosis::bind(Contributed::new(crate::analysis::portable::scan_origin(source, base), entries));
    (diagnosis, references)
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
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
