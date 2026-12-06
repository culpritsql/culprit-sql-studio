//! Execute the generic-planning strategy selected by the admitted owner.

use crate::PlanPolicy;
use crate::read::QueryRead;
use culprit_model::{Error, Result, t};

use crate::read::{query, query_one};

const NAME: &str = "culprit_generic_plan";

/// The generic plan of one statement (already checked to be exactly one) as EXPLAIN JSON, planned the way
/// `crate::trust` says: in a read-only transaction that is rolled back, and for an elevated login only while no other
/// role's code is in reach.
pub async fn plan_json(
    client: &mut impl QueryRead,
    statement: &str,
    version_num: u32,
    elevated: bool,
    policy: &PlanPolicy,
) -> Result<String> {
    let strategy = (policy.generic)(version_num)?;
    crate::trust::begin(client, elevated, policy.withheld).await?;
    let planned = match strategy {
        crate::GenericPlan::Native => {
            query(client, &format!("EXPLAIN (FORMAT JSON, VERBOSE, GENERIC_PLAN) {statement}"))
                .await
                .and_then(first_plan)
        }
        crate::GenericPlan::PreparedFallback => via_prepared(client, statement).await,
    };
    crate::trust::end(client).await;
    planned
}

/// Inside [`plan_json`]'s transaction: the setting goes with it. A prepared statement outlives a rollback, so it is
/// deallocated whatever EXPLAIN does, from a savepoint a failed EXPLAIN can't take with it.
async fn via_prepared(client: &mut impl QueryRead, statement: &str) -> Result<String> {
    client.batch_execute("SET LOCAL plan_cache_mode = force_generic_plan").await?;
    // One left from a DEALLOCATE that failed would stop every PREPARE after it.
    if query_one(client, &format!("SELECT 1 AS left FROM pg_catalog.pg_prepared_statements WHERE name = '{NAME}'"))
        .await?
        .is_some()
    {
        client.batch_execute(&format!("DEALLOCATE {NAME}")).await?;
    }
    client.batch_execute(&format!("SAVEPOINT {NAME}")).await?;
    client.batch_execute(&format!("PREPARE {NAME} AS {statement}")).await?;
    let explained = async {
        let parameters = query_one(
            client,
            &format!("SELECT coalesce(pg_catalog.array_length(parameter_types, 1), 0) AS n FROM pg_catalog.pg_prepared_statements WHERE name = '{NAME}'"),
        )
        .await?
        .and_then(|r| r.number("n"))
        .unwrap_or(0.0) as usize;
        let args = if parameters == 0 { String::new() } else { format!("({})", vec!["NULL"; parameters].join(", ")) };
        first_plan(query(client, &format!("EXPLAIN (FORMAT JSON, VERBOSE) EXECUTE {NAME}{args}")).await?)
    }
    .await;
    if explained.is_err() {
        let _ = client.batch_execute(&format!("ROLLBACK TO SAVEPOINT {NAME}")).await;
    }
    let _ = client.batch_execute(&format!("DEALLOCATE {NAME}")).await;
    explained
}

pub(crate) fn first_plan(rows: Vec<culprit_pgwire::rows::Row>) -> Result<String> {
    rows.first()
        .and_then(|r| r.text("QUERY PLAN"))
        .ok_or_else(|| Error::internal(t!("provider.postgres.error.no_plan")))
}
