//! Bind each terminal query plan to its source row before decoding or comparing it.
use culprit_clickhouse_portable::plan::{ClickHousePlanFacts, parse_recorded};
use culprit_model::{DatabaseIdentity, ErrorCode, Period, Result, plan::PlanWire};
use culprit_protocol::{CollectionStop, SourceShutdown};

use super::{
    DeclaredRead, Identity, Parameters, Session, decode_response,
    execution::timestamp,
    instant, invalid_response, parameter,
    plan_comparison::{PLAN_AVAILABILITY_SQL, PlanAvailabilityRow, PlanComparison, TerminalPlanRow},
};
use crate::evidence::{ClickHouseExecution, ClickHousePlanComparison, ClickHouseRequestIdentity};

const MAX_SAMPLE_PLAN_BYTES: u32 = 256 * 1024;

/// How long each of two plans can be if both together may have so many bytes.
pub(super) fn most_bytes(both: u32) -> u32 {
    MAX_SAMPLE_PLAN_BYTES.min(both / 2)
}

pub(super) fn recorded_plan_parameters(
    owner: &Identity,
    family: &str,
    first: &ClickHouseRequestIdentity,
    second: &ClickHouseRequestIdentity,
    max_bytes: u32,
) -> Result<Parameters> {
    Ok(vec![
        ("from", parameter(timestamp(first.ended_us.min(second.ended_us))?)),
        ("until", parameter(timestamp(first.ended_us.max(second.ended_us))?)),
        ("first_id", first.query_id.clone()),
        ("first_start", parameter(timestamp(first.started_us)?)),
        ("first_end", parameter(timestamp(first.ended_us)?)),
        ("second_id", second.query_id.clone()),
        ("second_start", parameter(timestamp(second.started_us)?)),
        ("second_end", parameter(timestamp(second.ended_us)?)),
        ("max_bytes", max_bytes.to_string()),
        ("server", owner.server_uuid.clone()),
        ("node", owner.node.clone()),
        ("family", family.into()),
    ])
}

fn selected_row<'a>(
    rows: &'a [TerminalPlanRow],
    request: &ClickHouseRequestIdentity,
) -> Result<Option<&'a TerminalPlanRow>> {
    let mut hits = rows.iter().filter(|row| row.matches(request));
    let selected = hits.next();
    if hits.next().is_some() {
        return Err(invalid_response());
    }
    Ok(selected)
}

pub(super) fn select_terminal_plan(
    rows: &[TerminalPlanRow],
    examples: &[&ClickHouseExecution],
) -> Result<Option<PlanWire<ClickHousePlanFacts>>> {
    if rows.len() > examples.len() || rows.iter().any(|row| !examples.iter().any(|point| row.matches(&point.focus))) {
        return Err(invalid_response());
    }
    for sample in examples {
        let Some(row) = selected_row(rows, &sample.focus)? else { continue };
        let Some(raw) = row.payload(MAX_SAMPLE_PLAN_BYTES)? else { continue };
        let Some(parsed) = parse_recorded(raw)? else { continue };
        let mut plan = parsed.plan;
        plan.facts.recorded_execution = Some(Period {
            start: instant(timestamp(sample.focus.started_us)?),
            end: instant(timestamp(sample.focus.ended_us)?),
        });
        return PlanWire::from_parts(plan, parsed.native).map(Some);
    }
    Ok(None)
}

pub(super) fn compare_terminal_plans(
    rows: &[TerminalPlanRow],
    family: &str,
    earlier: &ClickHouseRequestIdentity,
    recent: &ClickHouseRequestIdentity,
    byte_budget: u32,
) -> Result<Option<ClickHousePlanComparison>> {
    if rows.len() > 2 || rows.iter().any(|row| !row.matches(earlier) && !row.matches(recent)) {
        return Err(invalid_response());
    }
    let max_bytes = most_bytes(byte_budget);
    let shape = |focus| -> Result<_> {
        let Some(row) = selected_row(rows, focus)? else { return Ok(None) };
        let Some(raw) = row.payload(max_bytes)? else { return Ok(None) };
        let parsed = parse_recorded(raw).map_err(|_| invalid_response())?;
        Ok(parsed.and_then(|parsed| parsed.native).and_then(|native| native.operator_shape))
    };
    let (Some(earlier_shape), Some(recent_shape)) = (shape(earlier)?, shape(recent)?) else { return Ok(None) };
    Ok(Some(ClickHousePlanComparison {
        family: family.into(),
        earlier: earlier.clone(),
        recent: recent.clone(),
        earlier_shape,
        recent_shape,
    }))
}

/// The plan of the slowest of these executions that has one.
pub async fn sample_examples(
    client: &impl Session,
    host: &str,
    port: u16,
    target: &DatabaseIdentity,
    query_id: &str,
    examples: &[ClickHouseExecution],
) -> Result<Option<PlanWire<ClickHousePlanFacts>>> {
    let mut examples = examples.iter().collect::<Vec<_>>();
    if examples.is_empty() {
        return Ok(None);
    }
    if examples.len() > 2
        || examples.iter().any(|point| !point.is_valid() || point.family != query_id || point.outcome != "QueryFinish")
    {
        return Err(invalid_response());
    }
    examples.sort_by_key(|e| std::cmp::Reverse(e.query_duration_ms));
    let Some(mut sources) = optional_rows::<PlanAvailabilityRow>(client, PLAN_AVAILABILITY_SQL, vec![]).await? else {
        return Ok(None);
    };
    if sources.len() != 1 {
        return Err(invalid_response());
    }
    let source = sources.pop().ok_or_else(invalid_response)?;
    let owner = source.owner;
    if &owner.target(host, port) != target
        || examples.iter().any(|point| point.focus.database != owner.database || point.focus.node != owner.node)
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    match source.present {
        0 => return Ok(None),
        1 => (),
        _ => return Err(invalid_response()),
    }
    read(client, &owner, query_id, &examples).await
}

async fn read(
    client: &impl Session,
    owner: &Identity,
    family: &str,
    examples: &[&ClickHouseExecution],
) -> Result<Option<PlanWire<ClickHousePlanFacts>>> {
    let first = &examples[0].focus;
    let second = &examples.last().ok_or_else(invalid_response)?.focus;
    let params = recorded_plan_parameters(owner, family, first, second, MAX_SAMPLE_PLAN_BYTES)?;
    let Some(rows) = optional_rows::<TerminalPlanRow>(client, PlanComparison::READ.sent(), params).await? else {
        return Ok(None);
    };
    select_terminal_plan(&rows, examples)
}

// Column visibility and permission to read the column can be granted independently.
async fn optional_rows<T: serde::de::DeserializeOwned>(
    client: &impl Session,
    sql: &'static str,
    parameters: Parameters,
) -> Result<Option<Vec<T>>> {
    match client.query(sql, parameters, PlanComparison::READ.reach).await {
        Ok(response) => Ok(Some(decode_response(&response)?)),
        Err(error) if error.code == ErrorCode::PermissionDenied && client.shutdown() == SourceShutdown::Quiescent => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}
