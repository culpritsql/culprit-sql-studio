//! Execute the generic-planning strategy selected by the admitted owner.

use crate::PlanPolicy;
use crate::read::QueryRead;
use culprit_model::{Error, Result, t};

use crate::read::query;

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
    crate::trust::begin(client, elevated, policy).await?;
    let planned = match strategy {
        crate::GenericPlan::Native => query(client, &(policy.native_generic)(statement)).await.and_then(first_plan),
        crate::GenericPlan::PreparedFallback => via_prepared(client, statement, &policy.prepared).await,
    };
    crate::trust::finish(client, planned).await
}

/// Inside [`plan_json`]'s transaction: the setting goes with it. A prepared statement outlives a rollback, so it is
/// deallocated whatever EXPLAIN does, from a savepoint a failed EXPLAIN can't take with it.
async fn via_prepared(client: &mut impl QueryRead, statement: &str, prepared: &crate::PreparedPlan) -> Result<String> {
    let name = prepared.name;
    client.batch_execute("SET LOCAL plan_cache_mode = force_generic_plan").await?;
    // One left from a DEALLOCATE that failed would stop every PREPARE after it.
    if (prepared.pending)(client).await? {
        client.batch_execute(&format!("DEALLOCATE {name}")).await?;
    }
    client.batch_execute(&format!("SAVEPOINT {name}")).await?;
    client.batch_execute(&format!("PREPARE {name} AS {statement}")).await?;
    let explained = async {
        let parameters = (prepared.parameters)(client).await?;
        first_plan(query(client, &(prepared.explain)(parameters)).await?)
    }
    .await;
    if explained.is_err() {
        let _ = crate::trust::clean_up(client, &format!("ROLLBACK TO SAVEPOINT {name}")).await;
    }
    let released = crate::trust::clean_up(client, &format!("DEALLOCATE {name}")).await;
    crate::trust::after_release(explained, released)
}

pub(crate) fn first_plan(rows: Vec<culprit_pgwire::rows::Row>) -> Result<String> {
    rows.first().and_then(|r| r.text("QUERY PLAN")).ok_or_else(|| Error::internal(t!("provider.pgwire.error.no_plan")))
}
