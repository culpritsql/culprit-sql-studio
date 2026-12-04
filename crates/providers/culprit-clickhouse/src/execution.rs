use crate::client::{Client, QueryOutput, invalid_response};
use culprit_core::{Error, ErrorCode, ExplainMode, Plan, Result, ResultSet, limits, message, sql};
use serde::Deserialize;
use serde_json::Value;
use std::time::Instant;

fn read(sql: &str, engine: culprit_core::ResolvedEngine) -> Result<&str> {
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
pub async fn explain(client: &Client, statement: &str, mode: ExplainMode) -> Result<Plan> {
    if mode != ExplainMode::Estimated {
        return Err(Error::new(ErrorCode::Unsupported, message!("core.engines.clickhouse.plan_format")));
    }
    let statement = read(statement, client.engine())?;
    // ClickHouse applies the HTTP limit setting to the explained SELECT and can insert a synthetic Limit step.
    // The plan fits in one JSON cell. Transport and source budgets still bound this read.
    let version = match client.cached_version() {
        Some(v) => v.to_owned(),
        None => {
            #[derive(Deserialize)]
            struct ServerVersion {
                version: String,
            }
            let versions = client.rows::<ServerVersion>("/* culprit */ SELECT version() AS version", vec![]).await?;
            let [owner] = versions.as_slice() else { return Err(invalid_response()) };
            client.remember_version(&owner.version);
            owner.version.clone()
        }
    };
    let output = if culprit_core::version_at_least(&version, [25, 9, 0]) {
        QueryOutput::PruningPlan
    } else {
        QueryOutput::Native
    };
    let result = result_table(client, &format!("EXPLAIN PLAN json=1, indexes=1 {statement}"), output).await?;
    let [row] = result.data.as_slice() else { return Err(invalid_response()) };
    let [Value::String(raw)] = row.as_slice() else { return Err(invalid_response()) };
    let mut plan = culprit_plans::clickhouse::parse(raw)?;
    plan.edit_portable(|plan| {
        plan.statement = Some(statement.into());
        Ok(())
    })?;
    Ok(plan)
}
