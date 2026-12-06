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

/// Scan and exported points keep the same native entry dimensions. This is content identity, not permission,
/// acquisition ownership or a claim that an older source without stats_since exposes a reset witness.
pub fn scan_identity(row: &impl culprit_protocol::NativeRow) -> Result<NativeQueryIdentity> {
    let database_oid = crate::row_helpers::integer(row, "dbid")?.to_string();
    let started_at = crate::row_helpers::text(row, "postmaster_started_at")?;
    let native = crate::family::statements::identity(row)?;
    entry_identity(native, &database_oid, &started_at, row.value("stats_since").flatten())
}

/// The pg_stat_statements columns each version has: planning (13+), WAL (13+), JIT (15+, deform 17+).
/// Each aggregate is cast to text so bound array queries project cleanly without numeric driver coercion.
pub fn costs_columns(version_num: u32) -> Vec<&'static str> {
    let mut columns = Vec::new();
    if version_num >= 130_000 {
        columns.extend([
            "sum(total_plan_time)::text AS plan_ms",
            "sum(plans)::text AS plans",
            "sum(wal_bytes)::text AS wal_bytes",
            "sum(wal_fpi)::text AS wal_fpi",
            "sum(wal_records)::text AS wal_records",
        ]);
    }
    if version_num >= 170_000 {
        columns.push(
            "sum(jit_generation_time + jit_inlining_time + jit_optimization_time + jit_emission_time + jit_deform_time)::text AS jit_ms",
        );
        columns.push("sum(jit_functions)::text AS jit_functions");
    } else if version_num >= 150_000 {
        columns.push(
            "sum(jit_generation_time + jit_inlining_time + jit_optimization_time + jit_emission_time)::text AS jit_ms",
        );
        columns.push("sum(jit_functions)::text AS jit_functions");
    }
    columns
}

fn costs_scope(toplevel: bool) -> String {
    format!(
        "dbid = (SELECT oid FROM pg_database WHERE datname = current_database()){}",
        if toplevel { " AND toplevel" } else { "" }
    )
}

/// Query per-statement planning, WAL, and JIT costs for query IDs bound as `$1::bigint[]`.
pub fn statement_costs_sql(
    relation: &str,
    version_num: u32,
    toplevel: bool,
    identity_projection: &str,
    identity_group: &str,
) -> Option<String> {
    let columns = costs_columns(version_num);
    if columns.is_empty() {
        return None;
    }
    let scope = costs_scope(toplevel);
    Some(format!(
        "SELECT {identity_projection}, {} FROM {relation} WHERE {scope} AND queryid = ANY($1::bigint[]) GROUP BY {identity_group}",
        columns.join(", "),
    ))
}

pub fn total_wal_sql(relation: &str, version_num: u32, toplevel: bool) -> Option<String> {
    (version_num >= 170_000).then(|| {
        let scope = costs_scope(toplevel);
        format!(
            "SELECT sum(wal_bytes) AS wal, {} AS reset_from, {} AS reset_until, count(*) FILTER (WHERE stats_since IS NULL) AS unknown_reset FROM {relation} WHERE {scope}",
            crate::family::iso_seconds("min(stats_since)"),
            crate::family::iso_seconds("max(stats_since)"),
        )
    })
}

/// Optional cost enrichment cannot repair a changed or missing native entry. Different user/reset/process rows
/// remain independent even when their numeric queryid or representative SQL text happens to match.
pub fn attach_cost_rows<R: culprit_protocol::NativeRow>(
    queries: &mut [crate::scan::PostgresStatement],
    rows: &[R],
    total_wal: Option<&R>,
) -> Result<()> {
    use crate::row_helpers::{number, opt_text};
    let mut by_identity = std::collections::HashMap::new();
    for row in rows {
        let identity = scan_identity(row)?;
        if by_identity.insert(identity.native().key()?, row).is_some() {
            return Err(CollectionStop::InvalidPage.error());
        }
    }
    for query in queries {
        let Some(identity) = &query.native_identity else { continue };
        let Some(row) = by_identity.get(&identity.native().key()?) else { continue };
        let denominator = total_wal.and_then(|total| {
            let since = identity.qualifiers.get("stats_since")?;
            let canonical = |name| opt_text(total, name).and_then(|value| canonical_time(&value).ok());
            (number(total, "unknown_reset") == Some(0.0)
                && canonical("reset_from").as_ref() == Some(since)
                && canonical("reset_until").as_ref() == Some(since))
            .then(|| {
                number(total, "wal")
                    .filter(|value| *value > 0.0 && number(*row, "wal_bytes").is_some_and(|own| own <= *value))
            })
            .flatten()
        });
        let costs = statement_costs(query.costs.take().unwrap_or_default(), |name| number(*row, name), denominator);
        query.costs = (!costs.is_empty()).then_some(costs);
    }
    Ok(())
}

// Preserve measured zeroes: no JIT or WAL is evidence too. Missing columns on older versions stay unknown.
pub fn statement_costs(
    mut costs: culprit_model::workload::QueryCosts,
    number: impl Fn(&str) -> Option<f64>,
    total_wal: Option<f64>,
) -> culprit_model::workload::QueryCosts {
    // Zero plans means track_planning is off, not free planning.
    costs.plans = number("plans").filter(|n| *n > 0.0);
    costs.plan_ms = costs.plans.and(number("plan_ms"));
    costs.log_bytes = number("wal_bytes");
    costs.log_share = match (costs.log_bytes, total_wal) {
        (Some(own), Some(all)) if all > 0.0 => Some((own / all).min(1.0)),
        _ => None,
    };
    costs.log_full_pages = costs.log_bytes.and(number("wal_fpi"));
    costs.jit_functions = number("jit_functions");
    costs.jit_ms = costs.jit_functions.and(number("jit_ms"));
    costs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measured_zero_costs_survive_but_unsupported_costs_remain_unknown() {
        let costs = statement_costs(Default::default(), |_| Some(0.0), Some(500.0));
        assert_eq!(costs.log_bytes, Some(0.0));
        assert_eq!(costs.log_share, Some(0.0));
        assert_eq!(costs.log_full_pages, Some(0.0));
        assert_eq!(costs.jit_functions, Some(0.0));
        assert_eq!(costs.jit_ms, Some(0.0));
        assert_eq!(costs.plan_ms, None, "disabled planning instrumentation is still unknown");
        assert!(!costs.is_empty());
        let unavailable = statement_costs(costs, |_| None, None);
        assert!(unavailable.is_empty(), "a missing column must not inherit an older measurement");
        let no_wal = statement_costs(Default::default(), |_| Some(0.0), Some(0.0));
        assert_eq!(no_wal.log_share, None, "zero total WAL has no defined share");
    }

    #[test]
    fn cost_columns_follow_the_version() {
        assert!(costs_columns(120_000).is_empty());
        assert!(costs_columns(130_000).iter().any(|c| c.contains("total_plan_time")));
        assert!(!costs_columns(140_000).iter().any(|c| c.contains("jit")));
        assert!(costs_columns(150_000).iter().any(|c| c.contains("jit_emission_time")));
        assert!(costs_columns(170_000).iter().any(|c| c.contains("jit_deform_time")));
    }
}
