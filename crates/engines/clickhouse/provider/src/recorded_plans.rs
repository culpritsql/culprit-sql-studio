//! Terminal-plan acquisition keeps permissions and source settlement in the provider.
use super::*;
use crate::client::invalid_response;
use culprit_clickhouse_knowledge::evidence::{
    ClickHouseExecution, ClickHousePlanComparison, ClickHouseRequestIdentity,
};
use culprit_clickhouse_knowledge::reads::{
    DeclaredRead, Identity, MAX_SAMPLE_PLAN_BYTES, PlanComparison, TerminalPlanRow, compare_terminal_plans,
    recorded_plan_parameters, select_terminal_plan,
};
use culprit_model::ErrorCode;
use serde::Deserialize;

#[derive(Deserialize)]
struct PlanSource {
    #[serde(flatten)]
    owner: Identity,
    present: u64,
}

pub(super) async fn sample_examples(
    provider: &ClickHouseProvider,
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
    let client = &provider.client;
    let Some(mut sources) = optional_rows::<PlanSource>(client, PlanComparison::READ.statements[0], vec![]).await?
    else {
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
    read(client, &owner, query_id, &examples).await
}

async fn read(
    client: &crate::client::Client,
    owner: &Identity,
    family: &str,
    examples: &[&ClickHouseExecution],
) -> Result<Option<PlanWire<ClickHousePlanFacts>>> {
    let first = &examples[0].focus;
    let second = &examples.last().ok_or_else(invalid_response)?.focus;
    let params = recorded_plan_parameters(owner, family, first, second, MAX_SAMPLE_PLAN_BYTES)?;
    let Some(rows) = optional_rows::<TerminalPlanRow>(client, PlanComparison::READ.statements[1], params).await? else {
        return Ok(None);
    };
    select_terminal_plan(&rows, examples)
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
    let rows: Vec<TerminalPlanRow> = client
        .rows(PlanComparison::READ.statements[1], recorded_plan_parameters(owner, family, earlier, recent, max_bytes)?)
        .await?;
    compare_terminal_plans(&rows, family, earlier, recent, byte_budget)
}

// Column visibility and permission to read the column can be granted independently.
async fn optional_rows<T: serde::de::DeserializeOwned>(
    client: &crate::client::Client,
    sql: &'static str,
    parameters: crate::client::Parameters,
) -> Result<Option<Vec<T>>> {
    match client.rows(sql, parameters).await {
        Ok(rows) => Ok(Some(rows)),
        Err(error) if error.code == ErrorCode::PermissionDenied && client.shutdown() == SourceShutdown::Quiescent => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}
