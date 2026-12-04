//! Read only the terminal request identities retained by this scan. A family hash on its own cannot identify a plan.
use super::*;
use crate::client::invalid_response;
use crate::identity::{Identity, instant, parameter};
use chrono::DateTime;
use serde::Deserialize;

const MAX_SAMPLE_PLAN_BYTES: u32 = 256 * 1024;
const OWNER_AND_COLUMN: &str = concat!(
    "/* culprit */ SELECT owner.*, (SELECT count() FROM system.columns WHERE database='system' AND table='query_log' AND name='query_plan' AND type='JSON') AS present FROM (",
    include_str!("sql/identity.sql"),
    ") AS owner"
);
pub(crate) const TERMINAL_PLANS: &str = include_str!("sql/recorded_plans.sql");

#[derive(Deserialize)]
struct PlanSource {
    #[serde(flatten)]
    owner: Identity,
    present: u64,
}

#[derive(Deserialize)]
struct TerminalPlan {
    query_id: String,
    started_us: i64,
    ended_us: i64,
    plan_bytes: u64,
    payload: String,
}

impl TerminalPlan {
    fn matches(&self, request: &ClickHouseRequestIdentity) -> bool {
        self.query_id == request.query_id && self.started_us == request.started_us && self.ended_us == request.ended_us
    }
    fn plan(&self, max_bytes: u32) -> Result<Option<Plan>> {
        if self.plan_bytes > u64::from(max_bytes) {
            return if self.payload.is_empty() { Ok(None) } else { Err(invalid_response()) };
        }
        if self.plan_bytes != self.payload.len() as u64 {
            return Err(invalid_response());
        }
        culprit_plans::clickhouse::parse_recorded(&self.payload)
    }
}

pub(super) async fn sample(
    provider: &ClickHouseProvider,
    target: &culprit_core::DatabaseIdentity,
    query: &culprit_core::QueryStat,
) -> Result<Option<Plan>> {
    let Some(resources) = query.costs.as_ref().and_then(|costs| costs.clickhouse.as_ref()) else {
        return Ok(None);
    };
    let mut examples = resources.examples.iter().collect::<Vec<_>>();
    if examples.is_empty() {
        return Ok(None);
    }
    if examples.len() > 2
        || examples.iter().any(|point| !point.is_valid() || point.family != query.id || point.outcome != "QueryFinish")
    {
        return Err(invalid_response());
    }
    examples.sort_by_key(|e| std::cmp::Reverse(e.query_duration_ms));
    let client = &provider.client;
    let Some(mut sources) = optional_rows::<PlanSource>(client, OWNER_AND_COLUMN, vec![]).await? else {
        return Ok(None);
    };
    if sources.len() != 1 {
        return Err(invalid_response());
    }
    let source = sources.pop().ok_or_else(invalid_response)?;
    let owner = source.owner;
    if &owner.target(&provider.host, provider.port) != target
        || examples.iter().any(|point| point.focus.database != owner.database || point.focus.node != owner.node)
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    match source.present {
        0 => return Ok(None),
        1 => (),
        _ => return Err(invalid_response()),
    }
    read(client, &owner, &query.id, &examples).await
}

async fn read(
    client: &crate::client::Client,
    owner: &Identity,
    family: &str,
    examples: &[&ClickHouseExecution],
) -> Result<Option<Plan>> {
    let first = &examples[0].focus;
    let second = &examples.last().ok_or_else(invalid_response)?.focus;
    let params = parameters(owner, family, first, second, MAX_SAMPLE_PLAN_BYTES)?;
    let Some(rows) = optional_rows::<TerminalPlan>(client, TERMINAL_PLANS, params).await? else { return Ok(None) };
    select(&rows, examples)
}

fn parameters(
    owner: &Identity,
    family: &str,
    first: &ClickHouseRequestIdentity,
    second: &ClickHouseRequestIdentity,
    max_bytes: u32,
) -> Result<crate::client::Parameters> {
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

/// Both terminal rows must match their original clocks and the same normalized family.
/// Query text, descriptions, object names and the raw plan never enter the archived comparison.
pub(super) async fn comparison(
    client: &crate::client::Client,
    owner: &Identity,
    family: &str,
    earlier: &ClickHouseRequestIdentity,
    recent: &ClickHouseRequestIdentity,
    byte_budget: u32,
) -> Result<Option<ClickHousePlanComparison>> {
    let max_bytes = MAX_SAMPLE_PLAN_BYTES.min(byte_budget / 2);
    let rows: Vec<TerminalPlan> =
        client.rows(TERMINAL_PLANS, parameters(owner, family, earlier, recent, max_bytes)?).await?;
    if rows.len() > 2 || rows.iter().any(|row| !row.matches(earlier) && !row.matches(recent)) {
        return Err(invalid_response());
    }
    let shape = |request| -> Result<Option<ClickHouseOperatorShape>> {
        let mut hits = rows.iter().filter(|row| row.matches(request));
        let Some(row) = hits.next() else { return Ok(None) };
        if hits.next().is_some() {
            return Err(invalid_response());
        }
        let plan = row.plan(max_bytes).map_err(|_| invalid_response())?;
        Ok(plan.as_ref().and_then(Plan::clickhouse_facts).and_then(|facts| facts.operator_shape.clone()))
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

// Column visibility and permission to read the column can be granted independently.
async fn optional_rows<T: serde::de::DeserializeOwned>(
    client: &crate::client::Client,
    sql: &'static str,
    parameters: crate::client::Parameters,
) -> Result<Option<Vec<T>>> {
    match client.rows(sql, parameters).await {
        Ok(rows) => Ok(Some(rows)),
        Err(error)
            if error.code == culprit_core::ErrorCode::PermissionDenied
                && client.shutdown() == SourceShutdown::Quiescent =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn select(rows: &[TerminalPlan], examples: &[&ClickHouseExecution]) -> Result<Option<Plan>> {
    if rows.len() > examples.len() || rows.iter().any(|row| !examples.iter().any(|example| row.matches(&example.focus)))
    {
        return Err(invalid_response());
    }
    for sample in examples {
        let mut hits = rows.iter().filter(|row| row.matches(&sample.focus));
        let Some(row) = hits.next() else { continue };
        if hits.next().is_some() {
            return Err(invalid_response());
        }
        if let Some(mut plan) = row.plan(MAX_SAMPLE_PLAN_BYTES)? {
            plan.facts_mut().recorded_execution = Some(culprit_core::changes::Period {
                start: instant(clock(sample.focus.started_us)?),
                end: instant(clock(sample.focus.ended_us)?),
            });
            return Ok(Some(plan));
        }
    }
    Ok(None)
}

fn clock(us: i64) -> Result<DateTime<chrono::Utc>> {
    DateTime::from_timestamp_micros(us).ok_or_else(invalid_response)
}
