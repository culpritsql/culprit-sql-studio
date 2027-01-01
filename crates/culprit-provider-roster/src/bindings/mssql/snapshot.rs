//! Join a finished SQL Server scan to its snapshot, and each group of replicas to its own, within one limit for a report.
use crate::mssql::bind_plan;
use culprit_core::{
    NativeQueryCosts, PopulationAcquisition, Snapshot, SnapshotAcquisition, SnapshotNative, WorkloadNative,
    adapter_capture,
};
use culprit_model::{
    Coverage, SnapshotBase, SnapshotBaseFields, error::Result, snapshot_options::SnapshotOptions, workload,
};
use culprit_mssql::{
    scan::{
        MAX_POPULATION_SNAPSHOT_BYTES, MssqlAcquisition, MssqlScanOriginals, PopulationWorkloads, WorkloadRead,
        limited_population_fields, retain_populations, serialized_size,
    },
    scan_workload,
};

mod pressure;
mod readings;

pub(crate) fn bind(input: MssqlAcquisition, options: &SnapshotOptions) -> Result<SnapshotAcquisition> {
    let mut shared = SharedScan::from_readings(input.base, input.originals, input.followup_coverage)?;
    shared.base.runtime_populations = input.workloads.catalog;
    shared.apply_workload(input.workloads.requested, options)?;
    shared.finish(options).map(SnapshotAcquisition::from)
}

pub(crate) fn bind_populations(input: MssqlAcquisition, options: &SnapshotOptions) -> Result<PopulationAcquisition> {
    let shared = SharedScan::from_readings(input.base, input.originals, input.followup_coverage)?;
    project_with_limit(shared, input.workloads, options, MAX_POPULATION_SNAPSHOT_BYTES)
}

/// Keep SQL Server's plans, its remote reads and its compile history next to the query they belong to.
pub(crate) fn split_workload(
    workload: Option<scan_workload::Workload>,
) -> Result<(Option<workload::Workload>, WorkloadNative)> {
    adapter_capture::split_workload(workload, bind_plan, |(costs, plans, waits), native| {
        let plans = native.keep_remote_reads(plans);
        let costs = costs.map(|costs| {
            native.costs = costs.compile_history.map(NativeQueryCosts::from);
            costs.measurements
        });
        (costs, plans, waits)
    })
}

#[derive(Clone)]
struct SharedScan {
    base: SnapshotBaseFields,
    native: SnapshotNative,
}

impl SharedScan {
    fn from_readings(
        mut base: SnapshotBaseFields,
        originals: MssqlScanOriginals,
        followup: Vec<Coverage>,
    ) -> Result<Self> {
        let mut native = SnapshotNative::empty(base.server.engine.clone());
        let storage = readings::attach(&mut native, &mut base, originals)?;
        let mut scan = Self { base, native };
        scan.apply_coverage(storage);
        for coverage in followup {
            scan.apply_coverage(coverage);
        }
        Ok(scan)
    }

    fn apply_coverage(&mut self, coverage: Coverage) {
        coverage.apply_to(&mut self.base.server, &mut self.base.notes, &mut self.base.sources, &mut self.base.closed);
    }

    fn apply_workload(&mut self, read: WorkloadRead, options: &SnapshotOptions) -> Result<()> {
        if read.replaces_shared_waits(options) {
            self.native.wait_categories.clear();
            self.base.waits = read.waits;
        }
        (self.base.workload, self.native.workload) = split_workload(read.workload)?;
        self.apply_coverage(read.coverage);
        Ok(())
    }

    fn finish(mut self, options: &SnapshotOptions) -> Result<Snapshot> {
        self.base.scan_request = self.native.record_request(options);
        Snapshot::from_parts(SnapshotBase::assemble(self.base, Coverage::default())?, self.native)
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
    PopulationAcquisition::from_checked(shared.finish(options)?, populations, workloads.catalog, options, limit)
}

#[cfg(test)]
mod tests;
