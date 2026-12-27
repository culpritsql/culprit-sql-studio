use super::{Result, WorkloadNative, WorkloadPlanSlot, join_waits};
use crate::{PlanAttachment, QueryCosts, QueryNative, QueryStat, Workload, adapter_capture::split_workload};
use culprit_model::workload as portable_workload;
use culprit_model::workload::QueryEvidence;

pub(super) fn split(workload: Option<Workload>) -> Result<(Option<portable_workload::Workload>, WorkloadNative)> {
    split_workload(workload, Ok, |(costs, plans, waits), native| {
        let plans = native.keep_remote_reads(plans);
        let (waits, categories) = crate::WaitStat::split(waits);
        native.wait_categories = categories;
        let costs = costs.map(|costs| {
            native.costs = costs.native;
            costs.base
        });
        (costs, plans, waits)
    })
}

impl WorkloadNative {
    /// Carry the portable queries, costs and waits through the same position-bound assembly
    /// for retained readings and snapshot ingress. An empty companion supplies no native facts.
    pub(crate) fn join(self, workload: Option<portable_workload::Workload>) -> Result<Option<Workload>> {
        workload.map(|row| join_workload(row, self)).transpose()
    }
}

fn join_workload(row: portable_workload::Workload, mut native: WorkloadNative) -> Result<Workload> {
    row.try_map_queries(|position, row| join_query(position, row, native.queries.remove(&position).unwrap_or_default()))
}

fn join_query(position: usize, row: portable_workload::QueryStat, mut native: QueryNative) -> Result<QueryStat> {
    row.try_map_evidence(|id, plan_id, row| {
        let plan =
            PlanAttachment::restore(row.plan, native.direct_plan, position, id, WorkloadPlanSlot::Direct, plan_id)?;
        let plan_history = row
            .plan_history
            .map(|history| -> Result<_> {
                Ok(crate::PlanHistory {
                    source: history.source,
                    kind: history.kind,
                    note: history.note,
                    captured_plan: PlanAttachment::restore(
                        history.captured_plan,
                        native.history_plan,
                        position,
                        id,
                        WorkloadPlanSlot::History,
                        history.captured_plan_id.as_deref(),
                    )?,
                    captured_plan_id: history.captured_plan_id,
                })
            })
            .transpose()?;
        let plans = row
            .plans
            .into_iter()
            .enumerate()
            .map(|(i, row)| row.map_remote_reads(|_| native.variant_page_server_reads.remove(&i)))
            .collect();
        let waits = join_waits(row.waits, native.wait_categories);
        let costs = row.costs.map(|base| QueryCosts { base, native: native.costs });
        Ok(QueryEvidence { plan, plan_history, plans, waits, costs })
    })
}
