use crate::client::{Client, QueryOutput};
use culprit_clickhouse_knowledge::reads::{
    Identity, LiveProcesses, LiveProcessesRead, Session, explain_statement, invalid_response, server_version,
    supports_pruning_plan_output,
};
use culprit_clickhouse_portable::plan::{self, ClickHousePlanFacts};
use culprit_model::plan::ParsedPlan;
use culprit_model::{
    Error, ErrorCode, ResolvedEngine, Result,
    interactive::{ExplainMode, ResultSet},
    limits, message, sql,
};
use serde::Deserialize;
use serde_json::Value;
use std::time::Instant;

const LIVE_SQL_BYTES: u32 = 4096;

/// Hold one HTTP session across identity and the interactive process listing.
pub(super) async fn live(session: &impl Session) -> Result<LiveProcessesRead> {
    let owner = Identity::read(session).await?;
    LiveProcesses::capture(session, &owner, LIVE_SQL_BYTES).await
}

fn read(sql: &str, engine: ResolvedEngine) -> Result<&str> {
    let statement = sql::single_statement_for_grammar(sql, engine.grammar())?;
    if !sql::reads_only_for_grammar(statement, engine) {
        return Err(Error::invalid(message!("provider.clickhouse.readonly")));
    }
    Ok(statement)
}
#[derive(Deserialize)]
struct Column {
    name: String,
}
#[derive(Deserialize)]
struct ResultTable {
    meta: Vec<Column>,
    data: Vec<Vec<Value>>,
}
async fn result_table(client: &Client, statement: &str, output: QueryOutput) -> Result<ResultTable> {
    let body = client.dispatch(format!("/* culprit */ {statement}\nFORMAT JSONCompact"), vec![], output).await?;
    serde_json::from_slice(&body).map_err(|_| invalid_response())
}

pub async fn run(client: &Client, statement: &str, requested: usize) -> Result<ResultSet> {
    let started = Instant::now();
    let statement = read(statement, client.engine())?;
    let limit = requested.clamp(1, limits::MAX_RESULT_ROWS);
    let table = result_table(client, statement, QueryOutput::Display { rows: limit + 1 }).await?;
    let mut budget = limits::ResultBudget::new(limit);
    let mut rows = Vec::new();
    for row in table.data {
        let bytes = serde_json::to_vec(&row).map_err(|_| invalid_response())?.len();
        if !budget.retain(bytes) {
            break;
        }
        rows.push(row);
    }
    Ok(ResultSet {
        columns: table.meta.into_iter().map(|c| c.name).collect(),
        rows,
        truncated: budget.truncated(),
        elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
        messages: budget.notice().into_iter().collect(),
    })
}
pub struct EstimatedPlan {
    pub parsed: ParsedPlan<ClickHousePlanFacts>,
    pub statement: String,
}

pub async fn explain(client: &Client, statement: &str, mode: ExplainMode) -> Result<EstimatedPlan> {
    if mode != ExplainMode::Estimated {
        return Err(Error::new(ErrorCode::Unsupported, message!("core.engines.clickhouse.plan_format")));
    }
    let statement = read(statement, client.engine())?;
    // ClickHouse applies the HTTP limit setting to the explained SELECT and can insert a synthetic Limit step.
    // The plan fits in one JSON cell. Transport and source budgets still bound this read.
    let version = match client.cached_version() {
        Some(v) => v.to_owned(),
        None => server_version(client).await?,
    };
    let output = if supports_pruning_plan_output(&version) { QueryOutput::PruningPlan } else { QueryOutput::Native };
    let result = result_table(client, &explain_statement(statement), output).await?;
    let [row] = result.data.as_slice() else { return Err(invalid_response()) };
    let [Value::String(raw)] = row.as_slice() else { return Err(invalid_response()) };
    Ok(EstimatedPlan { parsed: plan::parse(raw)?, statement: statement.into() })
}

#[cfg(test)]
mod tests;
