//! Bind SQL Server plans and statement companions at their retained query and variant positions.
use super::super::SnapshotNative;
use crate::{NativeQueryCosts, adapter_capture::split_workload, facts::mssql::bind_plan};
use culprit_model::{error::Result, workload};
use culprit_mssql::scan_workload;

impl SnapshotNative {
    pub fn record_mssql_workload(
        &mut self,
        workload: Option<scan_workload::Workload>,
    ) -> Result<Option<workload::Workload>> {
        let (portable, native) = split_workload(workload, bind_plan, |(costs, plans, waits), native| {
            let plans = native.keep_remote_reads(plans);
            let costs = costs.map(|costs| {
                native.costs = costs.compile_history.map(NativeQueryCosts::Mssql);
                costs.measurements
            });
            (costs, plans, waits)
        })?;
        self.workload = native;
        Ok(portable)
    }
}
