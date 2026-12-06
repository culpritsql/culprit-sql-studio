//! Preserve the requested SQL Server workload and each separately admitted replica group within one report budget.
use super::MssqlScanBindings;
use crate::{
    Capability, MissingCapability, PopulationAcquisition, Result, Snapshot, SnapshotAcquisition, SnapshotNative,
};
use culprit_model::{Coverage, SnapshotBase, SnapshotBaseFields, WorkloadKind, snapshot_options::SnapshotOptions};
use culprit_mssql::scan::{MssqlAcquisition, PopulationWorkloads, WorkloadRead, database_fields, serialized_size};
use culprit_protocol::CollectionStop;

use culprit_mssql::scan::MAX_POPULATION_SNAPSHOT_BYTES;

#[derive(Clone)]
struct SharedScan {
    base: SnapshotBaseFields,
    native: SnapshotNative,
}

impl SharedScan {
    fn from_readings(
        mut base: SnapshotBaseFields,
        originals: culprit_mssql::scan::MssqlScanOriginals,
        bindings: MssqlScanBindings,
        followup: Vec<Coverage>,
    ) -> Self {
        let mut native = SnapshotNative::empty(base.server.engine.clone());
        let storage = native.bind_mssql_scan(&mut base, originals, bindings);
        let mut scan = Self { base, native };
        scan.apply_coverage(storage);
        for coverage in followup {
            scan.apply_coverage(coverage);
        }
        scan
    }

    fn apply_coverage(&mut self, coverage: Coverage) {
        coverage.apply_to(&mut self.base.server, &mut self.base.notes, &mut self.base.sources);
    }
    fn apply_workload(&mut self, read: WorkloadRead, options: &SnapshotOptions) -> Result<()> {
        // Connected-member wait totals cannot stand in for a selected Query Store group's missing/empty waits.
        if read.workload.as_ref().is_some_and(|workload| workload.kind == Some(WorkloadKind::QueryStore))
            || options.workload_population.is_some()
            || !read.waits.is_empty()
        {
            self.native.wait_categories.clear();
            self.base.waits = read.waits;
        }
        self.base.workload = self.native.record_mssql_workload(read.workload)?;
        self.apply_coverage(read.coverage);
        Ok(())
    }

    fn finish(mut self, options: &SnapshotOptions) -> Result<Snapshot> {
        self.base.scan_request = self.native.record_request(options);
        Snapshot::from_parts(SnapshotBase::assemble(self.base, Coverage::default())?, self.native)
    }
}

impl SnapshotAcquisition {
    pub fn from_mssql_readings(
        input: MssqlAcquisition,
        bindings: MssqlScanBindings,
        options: &SnapshotOptions,
    ) -> Result<Self> {
        let mut shared = SharedScan::from_readings(input.base, input.originals, bindings, input.followup_coverage);
        shared.base.runtime_populations = input.workloads.catalog;
        shared.apply_workload(input.workloads.requested, options)?;
        Self::from_mssql(shared.finish(options)?)
    }
}

impl PopulationAcquisition {
    pub fn from_mssql_readings(
        input: MssqlAcquisition,
        bindings: MssqlScanBindings,
        options: &SnapshotOptions,
    ) -> Result<Self> {
        let shared = SharedScan::from_readings(input.base, input.originals, bindings, input.followup_coverage);
        project_with_limit(shared, input.workloads, options, MAX_POPULATION_SNAPSHOT_BYTES)
    }

    #[cfg(feature = "test-support")]
    pub fn from_mssql_fixture_workloads(
        shared: &Snapshot,
        workloads: PopulationWorkloads,
        options: &SnapshotOptions,
        byte_limit: usize,
    ) -> Result<Self> {
        let shared = SharedScan { base: shared.base().fields().clone(), native: shared.native().clone() };
        project_with_limit(shared, workloads, options, byte_limit)
    }
}
fn project_with_limit(
    mut shared: SharedScan,
    workloads: PopulationWorkloads,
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
            selected_scan.apply_workload(part, &selected)?;
            populations.push(selected_scan.finish(&selected)?);
        } else {
            // The selector remains available for a later explicit request without borrowing healthy-empty facts.
            populations.push(limited);
        }
    }
    shared.apply_workload(workloads.requested, options)?;
    PopulationAcquisition::from_mssql_pairs(shared.finish(options)?, populations, workloads.catalog, options, limit)
}

fn limited_snapshot(shared: &SharedScan, options: &SnapshotOptions) -> Result<Snapshot> {
    let reason = CollectionStop::ByteLimit.error().message_source();
    let shared = &shared.base;
    let mut server = shared.server.clone();
    for capability in std::mem::take(&mut server.capabilities) {
        server.missing.retain(|missing| missing.capability != capability);
        server.missing.push(MissingCapability::new(capability, reason.clone()));
    }
    let fields = database_fields(
        shared.id.clone(),
        shared.connection.clone(),
        shared.environment,
        shared.taken_at.clone(),
        shared.duration_ms,
        server,
    );
    let mut scan = SharedScan { native: SnapshotNative::empty(fields.server.engine.clone()), base: fields };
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
    coverage.source_failed(&culprit_mssql::query_store::QUERY_STORE, &CollectionStop::ByteLimit.error());
    scan.apply_coverage(coverage);
    scan.finish(options)
}
