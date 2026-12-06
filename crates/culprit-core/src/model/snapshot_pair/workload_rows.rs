use super::{Result, WorkloadNative, WorkloadPlanSlot, join_waits, split_waits};
use crate::Plan;
use crate::{PlanAttachment, QueryCosts, QueryCostsNative, QueryNative, QueryStat, Workload};
use culprit_model::workload as portable_workload;
use culprit_model::{Counter, workload::QueryEvidence};

pub(super) fn split(workload: Option<Workload>) -> Result<(Option<portable_workload::Workload>, WorkloadNative)> {
    let mut native = WorkloadNative::default();
    let portable = workload.map(|row| split_workload(row, &mut native)).transpose()?;
    Ok((portable, native))
}

fn split_workload(row: Workload, native: &mut WorkloadNative) -> Result<portable_workload::Workload> {
    row.try_map_queries(|position, row| {
        let (portable, evidence) = split_query(position, row)?;
        if let Some(evidence) = evidence {
            native.queries.insert(position, evidence);
        }
        Ok(portable)
    })
}

pub(crate) fn join(workload: Option<portable_workload::Workload>, native: WorkloadNative) -> Result<Option<Workload>> {
    workload.map(|row| join_workload(row, native)).transpose()
}

fn join_workload(row: portable_workload::Workload, mut native: WorkloadNative) -> Result<Workload> {
    row.try_map_queries(|position, row| join_query(position, row, native.queries.remove(&position).unwrap_or_default()))
}

fn split_plan(
    plan: Option<Plan>,
    query: usize,
    query_id: &str,
    slot: WorkloadPlanSlot,
    id: Option<&str>,
) -> Result<(Option<crate::PortablePlan>, Option<PlanAttachment>)> {
    let Some(plan) = plan else { return Ok((None, None)) };
    let (portable, native) = plan.into_parts();
    let attachment =
        native.map(|facts| PlanAttachment::bind(&portable, facts, query, query_id, slot, id)).transpose()?;
    Ok((Some(portable), attachment))
}

pub(super) struct BoundPlans {
    pub direct: Option<crate::PortablePlan>,
    pub history: Option<portable_workload::PlanHistory>,
    pub attachments: QueryNative,
}

pub(super) fn split_plans<P>(
    plan: Option<P>,
    history: Option<portable_workload::PlanHistory<P>>,
    bind: impl Fn(P) -> Result<Plan>,
    position: usize,
    query_id: &str,
    plan_id: Option<&str>,
) -> Result<BoundPlans> {
    let (direct, direct_plan) =
        split_plan(plan.map(&bind).transpose()?, position, query_id, WorkloadPlanSlot::Direct, plan_id)?;
    let mut attachments = QueryNative { direct_plan, ..Default::default() };
    let history = history
        .map(|history| -> Result<_> {
            let (captured_plan, attachment) = split_plan(
                history.captured_plan.map(bind).transpose()?,
                position,
                query_id,
                WorkloadPlanSlot::History,
                history.captured_plan_id.as_deref(),
            )?;
            attachments.history_plan = attachment;
            Ok(portable_workload::PlanHistory {
                source: history.source,
                kind: history.kind,
                note: history.note,
                captured_plan_id: history.captured_plan_id,
                captured_plan,
            })
        })
        .transpose()?;
    Ok(BoundPlans { direct, history, attachments })
}

fn split_query(position: usize, row: QueryStat) -> Result<(portable_workload::QueryStat, Option<QueryNative>)> {
    let mut evidence = None;
    let portable = row.try_map_evidence(|id, plan_id, row| {
        let BoundPlans { direct: plan, history: plan_history, attachments: mut native } =
            split_plans(row.plan, row.plan_history, Ok, position, id, plan_id)?;
        let plans = row
            .plans
            .into_iter()
            .enumerate()
            .map(|(i, row)| {
                if let Some(facts) = row.page_server_reads {
                    native.variant_page_server_reads.insert(i, facts);
                }
                portable_workload::PlanVariant {
                    native_identity: row.native_identity,
                    id: row.id,
                    executions: row.executions,
                    total_time_ms: row.total_time_ms,
                    mean_time_ms: row.mean_time_ms,
                    first_seen: row.first_seen,
                    last_seen: row.last_seen,
                    is_forced: row.is_forced,
                    min_time_ms: row.min_time_ms,
                    max_time_ms: row.max_time_ms,
                    stddev_time_ms: row.stddev_time_ms,
                    compiled: row.compiled,
                    cpu_time_ms: row.cpu_time_ms,
                    logical_reads: row.logical_reads,
                }
            })
            .collect();
        let (waits, categories) = split_waits(row.waits);
        native.wait_categories = categories;
        let costs = row
            .costs
            .map(|mut row| {
                if row.compile_history.is_some() || row.clickhouse.is_some() || row.docdb.is_some() {
                    native.costs = Some(QueryCostsNative {
                        compile_history: row.compile_history.take(),
                        clickhouse: row.clickhouse.take(),
                        docdb: row.docdb.take(),
                    });
                }
                to_portable_costs(row)
            })
            .transpose()?;
        evidence = native.into_evidence();
        Ok(QueryEvidence {
            plan,
            plan_history,
            plans,
            waits,
            costs,
            temporary_work: row.temporary_work.map(portable_temporary).transpose()?,
        })
    })?;
    Ok((portable, evidence))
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
            .map(|(i, row)| crate::PlanVariant {
                native_identity: row.native_identity,
                id: row.id,
                executions: row.executions,
                total_time_ms: row.total_time_ms,
                mean_time_ms: row.mean_time_ms,
                first_seen: row.first_seen,
                last_seen: row.last_seen,
                is_forced: row.is_forced,
                min_time_ms: row.min_time_ms,
                max_time_ms: row.max_time_ms,
                stddev_time_ms: row.stddev_time_ms,
                compiled: row.compiled,
                cpu_time_ms: row.cpu_time_ms,
                logical_reads: row.logical_reads,
                page_server_reads: native.variant_page_server_reads.remove(&i),
            })
            .collect();
        let waits = join_waits(row.waits, native.wait_categories);
        let costs = row.costs.map(|costs| to_wire_costs(costs, native.costs.unwrap_or_default()));
        Ok(QueryEvidence {
            plan,
            plan_history,
            plans,
            waits,
            costs,
            temporary_work: row.temporary_work.map(wire_temporary),
        })
    })
}

fn to_portable_costs(row: QueryCosts) -> Result<portable_workload::QueryCosts> {
    Ok(portable_workload::QueryCosts {
        preceding_work: row.preceding_work.map(|baseline| portable_baseline(*baseline).map(Box::new)).transpose()?,
        parallel_workers: row.parallel_workers.map(portable_workers).transpose()?,
        failed: row.failed,
        aborted: row.aborted,
        aborted_mean_ms: row.aborted_mean_ms,
        warnings: row.warnings,
        top_error: row.top_error,
        plan_ms: row.plan_ms,
        plans: row.plans,
        jit_ms: row.jit_ms,
        jit_functions: row.jit_functions,
        log_bytes: row.log_bytes,
        log_share: row.log_share,
        log_full_pages: row.log_full_pages,
        row_bytes: row.row_bytes,
    })
}

fn to_wire_costs(row: portable_workload::QueryCosts, native: QueryCostsNative) -> QueryCosts {
    QueryCosts {
        preceding_work: row.preceding_work.map(|baseline| Box::new(wire_baseline(*baseline))),
        parallel_workers: row.parallel_workers.map(wire_workers),
        failed: row.failed,
        aborted: row.aborted,
        aborted_mean_ms: row.aborted_mean_ms,
        warnings: row.warnings,
        top_error: row.top_error,
        plan_ms: row.plan_ms,
        plans: row.plans,
        jit_ms: row.jit_ms,
        jit_functions: row.jit_functions,
        log_bytes: row.log_bytes,
        log_share: row.log_share,
        log_full_pages: row.log_full_pages,
        row_bytes: row.row_bytes,
        compile_history: native.compile_history,
        clickhouse: native.clickhouse,
        docdb: native.docdb,
    }
}

fn portable_workers(
    workers: crate::telemetry::ParallelWorkerCounts,
) -> Result<portable_workload::ParallelWorkerCounts> {
    Ok(portable_workload::ParallelWorkerCounts {
        requested: Counter::parse(&workers.requested)?,
        launched: Counter::parse(&workers.launched)?,
    })
}

fn wire_workers(workers: portable_workload::ParallelWorkerCounts) -> crate::telemetry::ParallelWorkerCounts {
    crate::telemetry::ParallelWorkerCounts { requested: workers.requested.into(), launched: workers.launched.into() }
}

fn portable_baseline(row: crate::signals::StatementWorkBaseline) -> Result<portable_workload::StatementWorkBaseline> {
    Ok(portable_workload::StatementWorkBaseline {
        from: row.from,
        until: row.until,
        executions: row.executions,
        mean_time_ms: row.mean_time_ms,
        temporary_work: row.temporary_work.map(portable_temporary).transpose()?,
        parallel_workers: row.parallel_workers.map(portable_workers).transpose()?,
    })
}

fn wire_baseline(row: portable_workload::StatementWorkBaseline) -> crate::signals::StatementWorkBaseline {
    crate::signals::StatementWorkBaseline {
        from: row.from,
        until: row.until,
        executions: row.executions,
        mean_time_ms: row.mean_time_ms,
        temporary_work: row.temporary_work.map(wire_temporary),
        parallel_workers: row.parallel_workers.map(wire_workers),
    }
}

pub(crate) fn portable_temporary(
    value: crate::StatementTemporaryWork,
) -> Result<portable_workload::StatementTemporaryWork> {
    use crate::StatementTemporaryWork as From;
    use portable_workload::StatementTemporaryWork as To;
    Ok(match value {
        From::BlockIo { source, bytes_per_block, read_blocks, written_blocks, read_time_ms, write_time_ms } => {
            To::BlockIo {
                source,
                bytes_per_block,
                read_blocks: read_blocks.as_deref().map(Counter::parse).transpose()?,
                written_blocks: written_blocks.as_deref().map(Counter::parse).transpose()?,
                read_time_ms,
                write_time_ms,
            }
        }
        From::TableCreation { source, created_tables, disk_tables, sort_merge_passes } => To::TableCreation {
            source,
            created_tables: created_tables.as_deref().map(Counter::parse).transpose()?,
            disk_tables: disk_tables.as_deref().map(Counter::parse).transpose()?,
            sort_merge_passes: sort_merge_passes.as_deref().map(Counter::parse).transpose()?,
        },
        From::SpaceUsage { source, bytes_per_page, usage_pages_total } => {
            To::SpaceUsage { source, bytes_per_page, usage_pages_total }
        }
    })
}

fn wire_temporary(value: portable_workload::StatementTemporaryWork) -> crate::StatementTemporaryWork {
    use crate::StatementTemporaryWork as To;
    use portable_workload::StatementTemporaryWork as From;
    match value {
        From::BlockIo { source, bytes_per_block, read_blocks, written_blocks, read_time_ms, write_time_ms } => {
            To::BlockIo {
                source,
                bytes_per_block,
                read_blocks: read_blocks.map(String::from),
                written_blocks: written_blocks.map(String::from),
                read_time_ms,
                write_time_ms,
            }
        }
        From::TableCreation { source, created_tables, disk_tables, sort_merge_passes } => To::TableCreation {
            source,
            created_tables: created_tables.map(String::from),
            disk_tables: disk_tables.map(String::from),
            sort_merge_passes: sort_merge_passes.map(String::from),
        },
        From::SpaceUsage { source, bytes_per_page, usage_pages_total } => {
            To::SpaceUsage { source, bytes_per_page, usage_pages_total }
        }
    }
}
