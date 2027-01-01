//! Record terminal plans only for observations proven to belong to the requested target.
use super::{
    DeclaredRead, Identity, MAX_SAMPLE_PLAN_BYTES, Parameters, PlanAvailabilityRow, PlanComparison, Session,
    TerminalPlanRow, compare_terminal_plans, decode_response, invalid_response, query_rows, recorded_plan_parameters,
    select_terminal_plan,
};
use crate::evidence::{ClickHouseExecution, ClickHousePlanComparison, ClickHouseRequestIdentity};
use culprit_clickhouse_portable::plan::ClickHousePlanFacts;
use culprit_model::error::{DatabaseCode, ErrorDiagnostic};
use culprit_model::{DatabaseIdentity, Error, ErrorCode, Result, plan::PlanWire};
use culprit_protocol::{CollectionStop, SourceShutdown};

/// ClickHouse's `UNKNOWN_IDENTIFIER`.
const UNKNOWN_COLUMN: DatabaseCode = DatabaseCode::Number(47);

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
    let Some(mut sources) =
        optional_rows::<PlanAvailabilityRow>(client, PlanComparison::READ.statements[0], vec![]).await?
    else {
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
    let Some(rows) = optional_rows::<TerminalPlanRow>(client, PlanComparison::READ.statements[1], params).await? else {
        return Ok(None);
    };
    select_terminal_plan(&rows, examples)
}

/// Both terminal rows must match their original clocks and the same normalized family.
/// Query text, descriptions, object names and the raw plan never enter the archived comparison.
/// It has no answer either if the server records no plans: then the log lacks their column, as on 26.8.
pub(crate) async fn comparison(
    client: &impl Session,
    owner: &Identity,
    family: &str,
    earlier: &ClickHouseRequestIdentity,
    recent: &ClickHouseRequestIdentity,
    byte_budget: u32,
) -> Result<Option<ClickHousePlanComparison>> {
    let max_bytes = MAX_SAMPLE_PLAN_BYTES.min(byte_budget / 2);
    let params = recorded_plan_parameters(owner, family, earlier, recent, max_bytes)?;
    let answer = query_rows::<PlanComparison>(client, PlanComparison::READ.statements[1], params).await;
    if answer.as_ref().is_err_and(lacks_a_column) && client.shutdown() == SourceShutdown::Quiescent {
        return Ok(None);
    }
    compare_terminal_plans(&answer?, family, earlier, recent, byte_budget)
}

/// The server's own text names the column, and only the person who asked may see that text. So only the code is left to go
/// by. The log's other columns are also in the statement for the run itself, which the server has answered by then.
fn lacks_a_column(error: &Error) -> bool {
    error.diagnostic().and_then(ErrorDiagnostic::native_code) == Some(UNKNOWN_COLUMN)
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
