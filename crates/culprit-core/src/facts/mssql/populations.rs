//! Preserve the requested SQL Server workload and each separately admitted replica group within one report budget.
use crate::{PopulationAcquisition, Result, Snapshot, SnapshotAcquisition, SnapshotNative};
use culprit_model::{Coverage, SnapshotBase, SnapshotBaseFields, snapshot_options::SnapshotOptions};
use culprit_mssql::scan::{
    MAX_POPULATION_SNAPSHOT_BYTES, MssqlAcquisition, PopulationWorkloads, WorkloadRead, limited_population_fields,
    retain_populations, serialized_size,
};

#[derive(Clone)]
struct SharedScan {
    base: SnapshotBaseFields,
    native: SnapshotNative,
}

impl SharedScan {
    fn from_readings(
        mut base: SnapshotBaseFields,
        originals: culprit_mssql::scan::MssqlScanOriginals,
        followup: Vec<Coverage>,
    ) -> Self {
        let mut native = SnapshotNative::empty(base.server.engine.clone());
        let storage = native.bind_mssql_scan(&mut base, originals);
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
        if read.replaces_shared_waits(options) {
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
    pub fn from_mssql_readings(input: MssqlAcquisition, options: &SnapshotOptions) -> Result<Self> {
        let mut shared = SharedScan::from_readings(input.base, input.originals, input.followup_coverage);
        shared.base.runtime_populations = input.workloads.catalog;
        shared.apply_workload(input.workloads.requested, options)?;
        Self::from_mssql(shared.finish(options)?)
    }
}

impl PopulationAcquisition {
    pub fn from_mssql_readings(input: MssqlAcquisition, options: &SnapshotOptions) -> Result<Self> {
        let shared = SharedScan::from_readings(input.base, input.originals, input.followup_coverage);
        project_with_limit(shared, input.workloads, options, MAX_POPULATION_SNAPSHOT_BYTES)
    }

    #[cfg(any(test, feature = "test-support"))]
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
    let populations = retain_populations(
        workloads.populations,
        &workloads.requested.workload,
        options,
        common_bytes,
        limit,
        |selected| {
            let fields = limited_population_fields(&shared.base);
            SharedScan { native: SnapshotNative::empty(fields.server.engine.clone()), base: fields }.finish(selected)
        },
        |part, selected| {
            let mut selected_scan = shared.clone();
            selected_scan.apply_workload(part, selected)?;
            selected_scan.finish(selected)
        },
    )?;
    shared.apply_workload(workloads.requested, options)?;
    PopulationAcquisition::from_mssql_pairs(shared.finish(options)?, populations, workloads.catalog, options, limit)
}

#[cfg(test)]
mod tests;
