//! Native response limits and retained report limits are independent: shared payloads can recur in many reports.
use super::*;
use culprit_core::serialization::{JsonSizeError, json_size};
use serde::Serialize;

const MAX_RETAINED_WORKLOAD_BYTES: usize = 64 * 1024 * 1024;
const MAX_POPULATION_SNAPSHOT_BYTES: usize = 128 * 1024 * 1024;

pub(super) struct WorkloadBudget {
    remaining: usize,
    exhausted: bool,
}
impl Default for WorkloadBudget {
    fn default() -> Self {
        Self { remaining: MAX_RETAINED_WORKLOAD_BYTES, exhausted: false }
    }
}
impl WorkloadBudget {
    pub(super) fn exhausted(&self) -> bool {
        self.exhausted
    }
    pub(super) fn retain(
        &mut self,
        workload: &Workload,
        statements: &std::collections::HashMap<String, crate::query_store::costs::CompilationStatement>,
    ) -> Result<()> {
        match serialized_size(&(workload, statements), self.remaining) {
            Ok(bytes) => {
                self.remaining -= bytes;
                Ok(())
            }
            Err(error) => {
                self.exhausted = true;
                Err(error)
            }
        }
    }
}

pub(super) fn project(
    shared: ScanEvidence,
    workloads: Workloads,
    options: &SnapshotOptions,
) -> Result<PopulationAcquisition> {
    project_with_limit(shared, workloads, options, MAX_POPULATION_SNAPSHOT_BYTES)
}

fn project_with_limit(
    mut shared: ScanEvidence,
    workloads: Workloads,
    options: &SnapshotOptions,
    limit: usize,
) -> Result<PopulationAcquisition> {
    shared.base.runtime_populations = workloads.catalog.clone();
    let common_bytes = serialized_size(&shared.clone().finish(options)?, limit)?;
    let mut remaining = limit;
    let mut populations = Vec::with_capacity(workloads.populations.len());
    // Reserve an honest unavailable result for every selector before retaining any full shared-payload copy.
    let unavailable = workloads
        .populations
        .iter()
        .map(|(selector, _)| {
            let selected = SnapshotOptions { workload_population: Some(selector.clone()), ..options.clone() };
            let snapshot = limited_snapshot(&shared, &selected)?;
            let bytes = serialized_size(&snapshot, remaining)?;
            remaining = remaining.checked_sub(bytes).ok_or_else(|| CollectionStop::ByteLimit.error())?;
            Ok((snapshot, selected, bytes))
        })
        .collect::<Result<Vec<_>>>()?;
    let requested_workload_bytes = serialized_size(&workloads.requested.workload, remaining)?;
    remaining = remaining
        .checked_sub(common_bytes + requested_workload_bytes)
        .ok_or_else(|| CollectionStop::ByteLimit.error())?;

    for ((_, part), (limited, selected, reserved)) in workloads.populations.into_iter().zip(unavailable) {
        let workload_bytes = serialized_size(&part.workload, limit)?;
        let full_bytes = common_bytes.saturating_add(workload_bytes);
        let additional = full_bytes.saturating_sub(reserved);
        if additional <= remaining {
            remaining -= additional;
            let mut selected_scan = shared.clone();
            part.apply(&mut selected_scan, &selected)?;
            populations.push(selected_scan.finish(&selected)?);
        } else {
            // The selector remains available for a later explicit request without borrowing healthy-empty facts.
            populations.push(limited);
        }
    }
    workloads.requested.apply(&mut shared, options)?;
    PopulationAcquisition::from_mssql_pairs(shared.finish(options)?, populations, workloads.catalog, options, limit)
}

fn limited_snapshot(shared: &ScanEvidence, options: &SnapshotOptions) -> Result<Snapshot> {
    let reason = CollectionStop::ByteLimit.error().message_source();
    let shared = &shared.base;
    let mut server = shared.server.clone();
    for capability in std::mem::take(&mut server.capabilities) {
        server.missing.retain(|missing| missing.capability != capability);
        server.missing.push(MissingCapability::new(capability, reason.clone()));
    }
    let mut scan = ScanEvidence::new(
        shared.id.clone(),
        shared.connection.clone(),
        shared.environment,
        shared.taken_at.clone(),
        shared.duration_ms,
        server,
    );
    scan.base.identity = shared.identity.clone();
    scan.base.runtime_populations = shared.runtime_populations.clone();
    scan.base.sources = shared
        .sources
        .iter()
        .map(|source| culprit_model::SourceOutcome {
            source: source.source.clone(),
            state: culprit_model::SourceState::Unavailable,
            reason: Some(culprit_model::LocalizedText::new(reason.clone())),
        })
        .collect();
    let mut coverage = Coverage::default();
    coverage.source_failed(&sources::QUERY_STORE, &CollectionStop::ByteLimit.error());
    scan.apply_coverage(coverage);
    scan.finish(options)
}

fn serialized_size(value: &impl Serialize, limit: usize) -> Result<usize> {
    json_size(value, limit).map_err(|error| match error {
        JsonSizeError::LimitExceeded => CollectionStop::ByteLimit.error(),
        JsonSizeError::Serialization => crate::read::invalid_data(),
    })
}

#[cfg(test)]
mod tests;
