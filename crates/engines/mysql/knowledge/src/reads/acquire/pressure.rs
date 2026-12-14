//! Pressure signals and the "right now" wait sample: global status counters, InnoDB metrics and the oldest open
//! transaction, plus two readings of performance_schema's wait totals a few seconds apart.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use crate::reads::session::Value;
use culprit_model::{Coverage, Result, resources::Pressure, waits::WaitSample};

use crate::reads::session::TAG;
use crate::reads::session::{query, query_one, query_with};
use crate::reads::sources;

use crate::scan::pressure::{
    ConnectionLimit, MAX_CONNECTIONS_SQL, MAX_USED_CONNECTIONS_TIME_SQL, NOW_SQL, OWN_SESSIONS_NAMED_SQL,
    OWN_SESSIONS_TAGGED_SQL, PERFORMANCE_SCHEMA_SQL, PressureReadings, RUNNING_STATEMENTS_SQL, SESSIONS_SAMPLE_SQL,
    STATUS_NAMES, Sampled, TIMESTAMPDIFF_AGO_SQL, TRX_HISTORY_LEN_SQL, WAIT_TOTALS_SQL, WaitReading,
    decode_oldest_transaction, decode_wait_totals, fold, observation, oldest_sql, project_pressure,
};

async fn wait_totals(conn: &mut impl crate::reads::session::QueryRead) -> Result<HashMap<String, (f64, f64)>> {
    Ok(decode_wait_totals(&query(conn, WAIT_TOTALS_SQL).await?))
}

/// Server-wide wait totals since startup, folded into categories, each with its biggest event.
pub async fn waits(conn: &mut impl crate::reads::session::QueryRead) -> Result<Vec<WaitReading>> {
    Ok(fold(wait_totals(conn).await?.into_iter().map(|(e, (ms, n))| (e, ms, n))))
}

async fn status(conn: &mut impl crate::reads::session::QueryRead) -> Result<HashMap<String, f64>> {
    crate::reads::variables::status(conn, STATUS_NAMES).await
}

/// Seconds since connections peaked at Max_used_connections (MySQL 5.7.5+; MariaDB doesn't keep the time).
async fn peak_connections_ago(conn: &mut impl crate::reads::session::QueryRead) -> Option<f64> {
    let rows = query(conn, MAX_USED_CONNECTIONS_TIME_SQL).await.ok()?;
    let at = rows.first().and_then(|r| r.text("Value").or_else(|| r.text("value")))?;
    let rows = query_with(conn, TIMESTAMPDIFF_AGO_SQL, vec![Value::from(at)]).await.ok()?;
    rows.first().and_then(|r| r.number("ago")).filter(|s| *s >= 0.0)
}

/// Culprit's own connections: those named `program_name = culprit` where performance_schema shows connection
/// attributes, otherwise this session and any running a tagged statement.
async fn own_sessions(conn: &mut impl crate::reads::session::QueryRead) -> f64 {
    if let Ok(rows) = query(conn, OWN_SESSIONS_NAMED_SQL).await
        && let Some(n) = rows.first().and_then(|r| r.number("n")).filter(|n| *n >= 1.0)
    {
        return n;
    }
    query_with(conn, OWN_SESSIONS_TAGGED_SQL, vec![Value::from(format!("%{TAG}%"))])
        .await
        .ok()
        .and_then(|rows| rows.first().and_then(|r| r.number("n")))
        .unwrap_or(1.0)
}

/// Statements running right now, counted the way Live counts them: other sessions' work, never Culprit's own.
async fn running_statements(conn: &mut impl crate::reads::session::QueryRead) -> Option<f64> {
    let rows = query_with(conn, RUNNING_STATEMENTS_SQL, vec![Value::from(format!("%{TAG}%"))]).await.ok()?;
    rows.first().and_then(|r| r.number("n"))
}

/// The pressure counters, each source read through `Coverage::read` (`crate::reads::sources`).
pub async fn collect(conn: &mut impl crate::reads::session::QueryRead) -> (Pressure, Coverage) {
    let mut coverage = Coverage::default();
    let mut r = PressureReadings { running: running_statements(conn).await, ..PressureReadings::default() };
    r.status = coverage.read(&sources::GLOBAL_STATUS, status(conn).await);
    if let Some(s) = &r.status
        && let Ok(Some(row)) = query_one(conn, MAX_CONNECTIONS_SQL).await
        && let Some(max) = row.number("max").filter(|m| *m > 0.0)
    {
        let own = own_sessions(conn).await;
        let peak_ago = if s.contains_key("Max_used_connections") { peak_connections_ago(conn).await } else { None };
        r.connections = Some(ConnectionLimit { max, own, peak_ago });
    }
    r.history = query_one(conn, TRX_HISTORY_LEN_SQL).await.ok().flatten().and_then(|r| r.number("n"));
    // The program name comes from performance_schema's connection attributes, which a server without it lacks.
    let oldest = match query_one(conn, &oldest_sql(true)).await {
        Ok(found) => Ok(found),
        Err(_) => query_one(conn, &oldest_sql(false)).await,
    };
    if let Some(Some(row)) = coverage.read(&sources::OPEN_TRANSACTIONS, oldest) {
        r.oldest = Some(decode_oldest_transaction(&row));
    }
    (project_pressure(r), coverage)
}

pub async fn observed_at(conn: &mut impl crate::reads::session::QueryRead) -> Result<String> {
    Ok(query_one(conn, NOW_SQL).await?.and_then(|row| row.text("now")).unwrap_or_default())
}

/// Readings of performance_schema's wait totals `seconds` apart, with the process list sampled once a second in
/// between.
pub async fn sample<F: std::future::Future<Output = ()>>(
    conn: &mut impl crate::reads::session::QueryRead,
    seconds: u32,
    sleep: impl Fn(Duration) -> F,
) -> Result<WaitSample<WaitReading>> {
    let started = Instant::now();
    let taken_at = observed_at(conn).await?;
    let instruments_on = query_one(conn, PERFORMANCE_SCHEMA_SQL).await.ok().flatten().is_some_and(|r| r.flag("ps"));
    let first = if instruments_on { wait_totals(conn).await.ok() } else { None };
    let status_before = status(conn).await.unwrap_or_default();
    let mut observed: BTreeMap<(&'static str, String), f64> = BTreeMap::new();
    let ticks = seconds.max(1) + 1;
    for tick in 0..ticks {
        for r in query(conn, SESSIONS_SAMPLE_SQL).await? {
            *observed.entry(observation(r.text("state"), r.text("trx_state"))).or_default() += 1.0;
        }
        if tick + 1 < ticks {
            sleep(Duration::from_secs(1)).await;
        }
    }
    let second = if instruments_on { wait_totals(conn).await.ok() } else { None };
    let status_after = status(conn).await.unwrap_or_default();
    Ok(Sampled {
        taken_at,
        seconds,
        elapsed: started.elapsed().as_secs_f64().max(1.0),
        ticks,
        observed,
        first,
        second,
        status_before,
        status_after,
    }
    .summary())
}
