//! Pressure signals and the "right now" wait sample: global status counters, InnoDB metrics and the oldest open
//! transaction, plus two readings of performance_schema's wait totals a few seconds apart.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use culprit_model::{
    Coverage, Result,
    resources::{OpenTransaction, Pressure},
    waits::WaitSample,
};

use crate::reads::session::{QueryRead, TAG, Value, query, query_one, query_with};
use crate::reads::sources;

use crate::scan::pressure::readings::{ConnectionLimit, PressureReadings};
use crate::scan::pressure::{
    MAX_CONNECTIONS_SQL, MAX_USED_CONNECTIONS_TIME_SQL, NOW_SQL, OWN_SESSIONS_NAMED_SQL, OWN_SESSIONS_TAGGED_SQL,
    PERFORMANCE_SCHEMA_SQL, RUNNING_STATEMENTS_SQL, SESSIONS_SAMPLE_SQL, STATUS_NAMES, Sampled, TIMESTAMPDIFF_AGO_SQL,
    TRX_HISTORY_LEN_SQL, WAIT_TOTALS_SQL, WaitReading, decode_oldest_transaction, decode_wait_totals, fold,
    observation, oldest_sql,
};

async fn wait_totals(conn: &mut impl QueryRead) -> Result<HashMap<String, (f64, f64)>> {
    Ok(decode_wait_totals(&query(conn, WAIT_TOTALS_SQL).await?))
}

/// Server-wide wait totals since startup, folded into categories, each with its biggest event.
pub async fn waits(conn: &mut impl QueryRead) -> Result<Vec<WaitReading>> {
    Ok(fold(wait_totals(conn).await?.into_iter().map(|(e, (ms, n))| (e, ms, n))))
}

async fn status(conn: &mut impl QueryRead) -> Result<HashMap<String, f64>> {
    crate::reads::variables::status(conn, STATUS_NAMES).await
}

/// Seconds since connections peaked at Max_used_connections (MySQL 5.7.5+; MariaDB doesn't keep the time).
async fn peak_connections_ago(conn: &mut impl QueryRead) -> Option<f64> {
    let rows = query(conn, MAX_USED_CONNECTIONS_TIME_SQL).await.ok()?;
    let at = rows.first().and_then(|r| r.text("Value").or_else(|| r.text("value")))?;
    let rows = query_with(conn, TIMESTAMPDIFF_AGO_SQL, vec![Value::from(at)]).await.ok()?;
    rows.first().and_then(|r| r.number("ago")).filter(|s| *s >= 0.0)
}

/// Culprit's own connections: those named `program_name = culprit` where performance_schema shows connection
/// attributes, otherwise this session and any running a tagged statement.
async fn own_sessions(conn: &mut impl QueryRead) -> f64 {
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
async fn running_statements(conn: &mut impl QueryRead) -> Option<f64> {
    let rows = query_with(conn, RUNNING_STATEMENTS_SQL, vec![Value::from(format!("%{TAG}%"))]).await.ok()?;
    rows.first().and_then(|r| r.number("n"))
}

/// The pressure counters, each source read through `Coverage::read` (`crate::reads::sources`).
pub async fn collect(conn: &mut impl QueryRead) -> (Pressure, Coverage) {
    let mut coverage = Coverage::default();
    let running_statements = running_statements(conn).await;
    let status = coverage.read(&sources::GLOBAL_STATUS, status(conn).await);
    let connections = match &status {
        Some(counters) => connection_limit(conn, counters).await,
        None => None,
    };
    let history_length = query_one(conn, TRX_HISTORY_LEN_SQL).await.ok().flatten().and_then(|row| row.number("n"));
    let oldest_transaction = coverage.read(&sources::OPEN_TRANSACTIONS, oldest_transaction(conn).await).flatten();
    let readings = PressureReadings { status, running_statements, connections, history_length, oldest_transaction };
    (readings.into_pressure(), coverage)
}

async fn connection_limit(conn: &mut impl QueryRead, counters: &HashMap<String, f64>) -> Option<ConnectionLimit> {
    let row = query_one(conn, MAX_CONNECTIONS_SQL).await.ok()??;
    let max = row.number("max").filter(|max| *max > 0.0)?;
    let culprit_sessions = own_sessions(conn).await;
    let peak_age_seconds =
        if counters.contains_key("Max_used_connections") { peak_connections_ago(conn).await } else { None };
    Some(ConnectionLimit { max, culprit_sessions, peak_age_seconds })
}

async fn oldest_transaction(conn: &mut impl QueryRead) -> Result<Option<OpenTransaction>> {
    // Program names require performance_schema connection attributes.
    let row = match query_one(conn, &oldest_sql(true)).await {
        Ok(found) => found,
        Err(_) => query_one(conn, &oldest_sql(false)).await?,
    };
    Ok(row.as_ref().map(decode_oldest_transaction))
}

pub async fn observed_at(conn: &mut impl QueryRead) -> Result<String> {
    Ok(query_one(conn, NOW_SQL).await?.and_then(|row| row.text("now")).unwrap_or_default())
}

/// Readings of performance_schema's wait totals `seconds` apart, with the process list sampled once a second in
/// between.
pub async fn sample<F: std::future::Future<Output = ()>>(
    conn: &mut impl QueryRead,
    seconds: u32,
    sleep: impl Fn(Duration) -> F,
) -> Result<WaitSample<WaitReading>> {
    let started = Instant::now();
    let taken_at = observed_at(conn).await?;
    let instruments_on = query_one(conn, PERFORMANCE_SCHEMA_SQL).await.ok().flatten().map(|r| r.flag("ps"));
    let first = if instruments_on == Some(true) { wait_totals(conn).await.ok() } else { None };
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
    let second = if instruments_on == Some(true) { wait_totals(conn).await.ok() } else { None };
    let status_after = status(conn).await.unwrap_or_default();
    Ok(Sampled {
        taken_at,
        seconds,
        elapsed: started.elapsed().as_secs_f64().max(1.0),
        ticks,
        observed,
        instruments_on,
        first,
        second,
        status_before,
        status_after,
    }
    .summary())
}

#[cfg(test)]
mod tests {
    use super::{collect, sources};
    use crate::reads::{
        session::{Rec, Value},
        testing::{Read, complete},
    };
    use culprit_model::{
        Error,
        coverage::{SourceState, source_outcome},
        resources::signal_id,
    };

    #[test]
    fn a_failed_status_read_keeps_the_process_list_and_its_own_coverage_gap() {
        let process_list = Rec::from_values(vec![("n", Value::UInt(0))]);
        let mut reader = Read::with(vec![
            Ok(vec![process_list]),
            Err(Error::invalid("global status unavailable")),
            Ok(vec![]),
            Ok(vec![]),
        ]);
        let (pressure, coverage) = complete(collect(&mut reader));
        assert!(reader.replies.is_empty());
        let [signal] = pressure.signals.as_slice() else { panic!("expected the observed process list count") };
        assert_eq!(signal.key, signal_id::THREADS_RUNNING);
        assert_eq!(signal.value, 0.0);
        let (_, _, _, outcomes) = coverage.into_parts();
        let status = source_outcome(&outcomes, sources::GLOBAL_STATUS.name).unwrap();
        assert_eq!(status.state, SourceState::Unavailable);
        let oldest = source_outcome(&outcomes, sources::OPEN_TRANSACTIONS.name).unwrap();
        assert_eq!(oldest.state, SourceState::Collected);
    }
}
