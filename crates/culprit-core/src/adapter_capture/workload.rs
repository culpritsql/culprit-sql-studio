use crate::{PlanAttachment, QueryNative, WorkloadNative, WorkloadPlanSlot};
use culprit_model::{
    Result,
    plan::PortablePlan,
    waits::WaitStat,
    workload::{self, QueryEvidence},
};
use culprit_portable_roster::BuiltinPlan as Plan;

/// What belongs to a statement besides its plans: costs, plan variants and waits.
type Measured<C, V, W> = (Option<C>, Vec<V>, Vec<W>);

/// Take the native plans and measurements out of an engine's own workload. Each stays bound to the statement and the
/// place in it where the engine reported it. `measured` splits what the engine measured, and keeps its native half.
pub fn split_workload<P, C, V, W>(
    workload: Option<workload::Workload<P, C, V, W>>,
    plan: impl Fn(P) -> Result<Plan>,
    measured: impl Fn(
        Measured<C, V, W>,
        &mut QueryNative,
    ) -> Measured<workload::QueryCosts, workload::PlanVariant, WaitStat>,
) -> Result<(Option<workload::Workload>, WorkloadNative)> {
    let mut native = WorkloadNative::default();
    let split = |position: usize, query: workload::QueryStat<P, C, V, W>| {
        query.try_map_evidence(|id, plan_id, row| {
            let direct = row.plan.map(&plan).transpose()?;
            let (direct, direct_plan) = split_plan(direct, position, id, WorkloadPlanSlot::Direct, plan_id)?;
            let mut evidence = QueryNative { direct_plan, ..Default::default() };
            let history = row
                .plan_history
                .map(|history| -> Result<_> {
                    let captured_id = history.captured_plan_id;
                    let captured = history.captured_plan.map(&plan).transpose()?;
                    let (captured_plan, attachment) =
                        split_plan(captured, position, id, WorkloadPlanSlot::History, captured_id.as_deref())?;
                    evidence.history_plan = attachment;
                    Ok(workload::PlanHistory {
                        source: history.source,
                        kind: history.kind,
                        note: history.note,
                        captured_plan_id: captured_id,
                        captured_plan,
                    })
                })
                .transpose()?;
            let (costs, plans, waits) = measured((row.costs, row.plans, row.waits), &mut evidence);
            if let Some(evidence) = evidence.into_evidence() {
                native.queries.insert(position, evidence);
            }
            Ok(QueryEvidence { plan: direct, plan_history: history, plans, waits, costs })
        })
    };
    let portable = workload.map(|workload| workload.try_map_queries(split)).transpose()?;
    Ok((portable, native))
}

fn split_plan(
    plan: Option<Plan>,
    query: usize,
    query_id: &str,
    slot: WorkloadPlanSlot,
    id: Option<&str>,
) -> Result<(Option<PortablePlan>, Option<PlanAttachment>)> {
    let Some(plan) = plan else { return Ok((None, None)) };
    let (portable, native) = plan.into_parts();
    let attachment =
        native.map(|facts| PlanAttachment::bind(&portable, facts, query, query_id, slot, id)).transpose()?;
    Ok((Some(portable), attachment))
}
