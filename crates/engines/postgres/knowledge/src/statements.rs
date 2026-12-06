//! PostgreSQL statement identity at an observed entry lifetime.

use crate::family::statements::StatementIdentity;
use culprit_model::{NativeQueryIdentity, Result, time::canonical_time};
use culprit_protocol::CollectionStop;

pub fn entry_identity(
    native: StatementIdentity,
    database_oid: &str,
    started_at: &str,
    stats_since: Option<&str>,
) -> Result<NativeQueryIdentity> {
    if native.database_oid.to_string() != database_oid {
        return Err(CollectionStop::InvalidPage.error());
    }
    let mut identity = native.qualified("dbid");
    identity.qualifiers.insert("postmaster_started_at".into(), canonical_time(started_at)?);
    if let Some(since) = stats_since {
        identity.qualifiers.insert("stats_since".into(), canonical_time(since)?);
    }
    Ok(identity)
}

fn ranked_sql(base: &str, requested: u32) -> String {
    let n = requested.max(1) as f64;
    let by_time = (n * 0.6).ceil() as u32;
    let by_other = (n * 0.2).ceil() as u32;
    format!(
        "WITH s AS ({base}),
         r AS (SELECT s.*,
                 row_number() OVER (ORDER BY total_ms DESC) AS by_time,
                 row_number() OVER (ORDER BY calls DESC) AS by_calls,
                 row_number() OVER (ORDER BY reads DESC) AS by_reads
               FROM s WHERE id IS NOT NULL AND query <> '<insufficient privilege>')
         SELECT * FROM r WHERE by_time <= {by_time} OR by_calls <= {by_other} OR by_reads <= {by_other}
         ORDER BY total_ms DESC LIMIT {limit}",
        limit = requested.max(1)
    )
}

/// The driver retains the existing hard wire cap while this read owns the ranked population.
pub async fn acquire_ranked<R, F>(base: &str, requested: u32, query: impl FnOnce(String, usize) -> F) -> Result<Vec<R>>
where
    R: culprit_protocol::NativeRow,
    F: std::future::Future<Output = Result<Vec<R>>>,
{
    query(ranked_sql(base, requested), culprit_model::limits::MAX_RESULT_ROWS).await
}

use culprit_model::{
    Counter,
    runtime_measurement::{RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
    workload::ParallelWorkerCounts,
};
pub const PG_WORKERS_REQUESTED: &str = "postgres.parallel-workers-requested";
pub const PG_WORKERS_LAUNCHED: &str = "postgres.parallel-workers-launched";

pub fn parallel_workers(counters: &[StatementCounter]) -> Option<ParallelWorkerCounts> {
    let count = |name| {
        let counter =
            counters.iter().find(|counter| matches!(&counter.key, RuntimeMetricKey::Native(key) if key == name))?;
        (counter.unit == RuntimeMetricUnit::Count).then(|| counter.total.integer()).flatten()
    };
    let requested = count(PG_WORKERS_REQUESTED)?;
    let launched = count(PG_WORKERS_LAUNCHED)?;
    (launched <= requested)
        .then(|| ParallelWorkerCounts { requested: Counter::new(requested), launched: Counter::new(launched) })
}
