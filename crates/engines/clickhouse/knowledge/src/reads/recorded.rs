//! Bind each terminal query plan to its source row before decoding or comparing it.
use chrono::{DateTime, Utc};
use culprit_clickhouse_portable::plan::{ClickHousePlanFacts, parse_recorded};
use culprit_model::{Period, Result, plan::PlanWire};

use super::{IDENTITY_READS, Identity, Parameters, TerminalPlanRow, instant, invalid_response, parameter};
use crate::evidence::{
    ClickHouseExecution, ClickHouseIncident, ClickHouseInvestigation, ClickHousePlanComparison,
    ClickHouseRequestIdentity,
};

pub const MAX_SAMPLE_PLAN_BYTES: u32 = 256 * 1024;
pub const MAX_RETENTION_PARTS: u32 = 16;

pub fn required_queries(focus: &ClickHouseInvestigation) -> u32 {
    IDENTITY_READS + 1 + u32::from(focus.table.is_some())
}

pub fn keeps_retention_context(exception_name: &str) -> bool {
    matches!(
        ClickHouseIncident::from_exception_name(exception_name),
        Some(ClickHouseIncident::PartsLimit | ClickHouseIncident::DiskSpace)
    )
}

fn clock(micros: i64) -> Result<DateTime<Utc>> {
    DateTime::from_timestamp_micros(micros).ok_or_else(invalid_response)
}

pub fn recorded_plan_parameters(
    owner: &Identity,
    family: &str,
    first: &ClickHouseRequestIdentity,
    second: &ClickHouseRequestIdentity,
    max_bytes: u32,
) -> Result<Parameters> {
    Ok(vec![
        ("from", parameter(clock(first.ended_us.min(second.ended_us))?)),
        ("until", parameter(clock(first.ended_us.max(second.ended_us))?)),
        ("first_id", first.query_id.clone()),
        ("first_start", parameter(clock(first.started_us)?)),
        ("first_end", parameter(clock(first.ended_us)?)),
        ("second_id", second.query_id.clone()),
        ("second_start", parameter(clock(second.started_us)?)),
        ("second_end", parameter(clock(second.ended_us)?)),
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

pub fn select_terminal_plan(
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
            start: instant(clock(sample.focus.started_us)?),
            end: instant(clock(sample.focus.ended_us)?),
        });
        return PlanWire::from_parts(plan, parsed.native).map(Some);
    }
    Ok(None)
}

pub fn compare_terminal_plans(
    rows: &[TerminalPlanRow],
    family: &str,
    earlier: &ClickHouseRequestIdentity,
    recent: &ClickHouseRequestIdentity,
    byte_budget: u32,
) -> Result<Option<ClickHousePlanComparison>> {
    if rows.len() > 2 || rows.iter().any(|row| !row.matches(earlier) && !row.matches(recent)) {
        return Err(invalid_response());
    }
    let max_bytes = MAX_SAMPLE_PLAN_BYTES.min(byte_budget / 2);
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
