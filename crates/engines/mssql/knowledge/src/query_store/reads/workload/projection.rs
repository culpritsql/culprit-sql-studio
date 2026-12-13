//! Build query and variant records from measured native lifetimes.
use super::*;
pub(super) fn to_query_stat(
    q: &QueryAgg,
    text: Option<&crate::query_store::reads::definitions::Definition>,
    plan: Option<mssql::MssqlPlan>,
    waits: Vec<WaitStat>,
    grammar: &culprit_model::GrammarProfile,
) -> QueryStat {
    let executions = q.executions();
    let total_ms = q.total_ms();
    let mut variants: Vec<PlanVariant> = q
        .plans
        .iter()
        .map(|p| PlanVariant {
            runtime: culprit_model::workload::PlanVariant {
                native_identity: p.identity.clone(),
                id: p.plan_id.clone(),
                executions: p.executions,
                total_time_ms: p.total_ms,
                mean_time_ms: if p.executions > 0.0 { p.total_ms / p.executions } else { 0.0 },
                first_seen: p.first_seen.clone(),
                last_seen: p.last_seen.clone(),
                is_forced: p.forced,
                min_time_ms: p.min_ms,
                max_time_ms: Some(p.max_ms),
                stddev_time_ms: p.stddev_ms(),
                compiled: None,
                cpu_time_ms: Some(p.cpu_ms),
                logical_reads: Some(p.reads),
            },
            page_server_reads: p.page_server_reads.clone(),
        })
        .collect();
    variants.sort_by(|a, b| b.runtime.total_time_ms.total_cmp(&a.runtime.total_time_ms));
    let raw = text.and_then(|definition| definition.payload.text());
    let (parameters, sql) = split_parameters(raw.unwrap_or_default());
    let recompile_on_execution =
        raw.and_then(|raw| culprit_model::plan::DefinitionPayload::detect_recompile_on_execution(raw, grammar));
    QueryStat {
        native_identity: q.identity.clone(),
        native_plan_identity: plan.as_ref().and_then(|_| q.current_plan()).and_then(|plan| plan.identity.clone()),
        variant_family: text.and_then(|definition| definition.variant_family.clone()),
        plan_history: None,
        resolved_write_target: None,
        requests: None,
        id: q.query_id.clone(),
        query_hash: text.and_then(|definition| {
            definition
                .query
                .as_ref()
                .and_then(|query| query.qualifiers.get("query_hash"))
                .map(|hash| format!("0x{hash}"))
        }),
        text: sql,
        recompile_on_execution,
        parameters,
        object_name: text.and_then(|definition| definition.object_name.clone()),
        executions,
        total_time_ms: total_ms,
        mean_time_ms: if executions > 0.0 { total_ms / executions } else { 0.0 },
        max_time_ms: Some(q.plans.iter().map(|p| p.max_ms).fold(0.0, f64::max)),
        stddev_time_ms: q.stddev_ms(),
        cpu_time_ms: Some(q.sum(|p| p.cpu_ms)),
        rows: Some(q.sum(|p| p.rows)),
        logical_reads: Some(q.sum(|p| p.reads)),
        physical_reads: Some(q.sum(|p| p.physical_reads)),
        temporary_work: q.temporary_space_usage(),
        first_seen: q.first_seen(),
        last_seen: q.last_seen(),
        plans: variants,
        plan,
        waits,
        waits_coverage: None,
        trend: None,
        spread: q.min_ms().map(|min_ms| culprit_model::workload::Spread { min_ms: Some(min_ms), ..Default::default() }),
        costs: None,
        rows_affected: None,
        plan_id: None,
    }
}

/// Query Store keeps parameterized statements as `(@P1 nvarchar(4000),@P2 int)SELECT …`; split the declarations off.
pub fn split_parameters(text: &str) -> (Option<String>, String) {
    let trimmed = text.trim_start();
    if !trimmed.starts_with('(') || !trimmed.chars().take(200).any(|c| c == '@') {
        return (None, text.to_string());
    }
    let mut depth = 0usize;
    for (i, c) in trimmed.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    let declarations = &trimmed[1..i];
                    if !declarations.trim_start().starts_with('@') {
                        return (None, text.to_string());
                    }
                    return (Some(declarations.trim().to_string()), trimmed[i + 1..].trim_start().to_string());
                }
            }
            _ => {}
        }
    }
    (None, text.to_string())
}
