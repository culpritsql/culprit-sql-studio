//! Bind SQL Server plans and statement companions at their retained query and variant positions.
use super::super::{SnapshotNative, WorkloadNative, workload_rows};
use crate::{QueryCostsNative, facts::mssql::bind_plan};
use culprit_model::error::Result;
use culprit_model::workload::{self, QueryEvidence};
use culprit_mssql::scan_workload;

impl SnapshotNative {
    pub fn record_mssql_workload(
        &mut self,
        workload: Option<scan_workload::Workload>,
    ) -> Result<Option<workload::Workload>> {
        let mut native = WorkloadNative::default();
        let portable = workload
            .map(|workload| workload.try_map_queries(|position, query| split_query(&mut native, position, query)))
            .transpose()?;
        self.workload = native;
        Ok(portable)
    }
}

fn split_query(
    native: &mut WorkloadNative,
    position: usize,
    query: scan_workload::QueryStat,
) -> Result<workload::QueryStat> {
    query.try_map_evidence(|id, plan_id, row| {
        let bound = workload_rows::split_plans(row.plan, row.plan_history, bind_plan, position, id, plan_id)?;
        let mut attachments = bound.attachments;
        let plans = row
            .plans
            .into_iter()
            .enumerate()
            .map(|(index, variant)| {
                if let Some(reads) = variant.page_server_reads {
                    attachments.variant_page_server_reads.insert(index, reads);
                }
                variant.runtime
            })
            .collect();
        let costs = row.costs.map(|costs| {
            attachments.costs = costs
                .compile_history
                .map(|history| QueryCostsNative { compile_history: Some(history), ..Default::default() });
            costs.measurements
        });
        if let Some(attachments) = attachments.into_evidence() {
            native.queries.insert(position, attachments);
        }
        Ok(QueryEvidence {
            plan: bound.direct,
            plan_history: bound.history,
            plans,
            waits: row.waits,
            costs,
            temporary_work: row.temporary_work,
        })
    })
}
