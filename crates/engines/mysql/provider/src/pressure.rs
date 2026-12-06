//! Pressure signals and the "right now" wait sample: global status counters, InnoDB metrics and the oldest open
//! transaction, plus two readings of performance_schema's wait totals a few seconds apart.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use culprit_core::{
    CleanupHolder, Coverage, OpenTransaction, Result, Signal, SignalScope, SignalUnit, TransactionActivity, WaitSample,
    WaitStat, format, t,
};
use culprit_model::resources::Pressure;
use mysql_async::Value;

use crate::connect::TAG;
use crate::rows::{query, query_one, query_with};
use crate::sources;

const PICOS_PER_MS: f64 = 1e9;

pub use culprit_mysql_knowledge::activity::wait_category as category;
use culprit_mysql_knowledge::scan::pressure::{ConnectionLimit, PressureReadings, oldest_sql, project_pressure};

/// Event name → (wait ms, count) from performance_schema's server-wide wait totals.
/// Wait totals since startup. `wait/io/table/sql/handler` is left out: it times row reads inside the storage engine,
/// the statements' own work rather than waiting, and would otherwise dwarf every real wait.
async fn wait_totals(conn: &mut impl crate::read::QueryRead) -> Result<HashMap<String, (f64, f64)>> {
    Ok(query(
        conn,
        "SELECT EVENT_NAME AS event, COUNT_STAR AS tasks, SUM_TIMER_WAIT AS wait_ps
           FROM performance_schema.events_waits_summary_global_by_event_name
          WHERE SUM_TIMER_WAIT > 0 AND EVENT_NAME NOT IN ('idle', 'wait/io/table/sql/handler')",
    )
    .await?
    .iter()
    .map(|r| (r.string("event"), (r.number("wait_ps").unwrap_or(0.0) / PICOS_PER_MS, r.number("tasks").unwrap_or(0.0))))
    .collect())
}

/// Server-wide wait totals since startup, folded into categories, each with its biggest event.
pub async fn waits(conn: &mut impl crate::read::QueryRead) -> Result<Vec<WaitStat>> {
    Ok(fold(wait_totals(conn).await?.into_iter().map(|(e, (ms, n))| (e, ms, n))))
}

fn fold(items: impl IntoIterator<Item = (String, f64, f64)>) -> Vec<WaitStat> {
    let mut by_category: BTreeMap<&'static str, (f64, f64, String, f64)> = BTreeMap::new();
    for (event, ms, tasks) in items {
        if ms <= 0.0 {
            continue;
        }
        let entry = by_category.entry(category(&event)).or_default();
        entry.0 += ms;
        entry.1 += tasks;
        if ms > entry.3 {
            entry.2 = event;
            entry.3 = ms;
        }
    }
    let mut out: Vec<WaitStat> = by_category
        .into_iter()
        .map(|(category, (ms, tasks, top, _))| WaitStat {
            mechanism: None,
            category: category.into(),
            wait_type: Some(top),
            wait_ms: Some(ms),
            tasks: Some(tasks),
        })
        .collect();
    out.sort_by(|a, b| b.compare_duration(a));
    out
}

async fn status(conn: &mut impl crate::read::QueryRead) -> Result<HashMap<String, f64>> {
    crate::vars::status(
        conn,
        &[
            "Uptime",
            "Innodb_buffer_pool_reads",
            "Innodb_buffer_pool_read_requests",
            "Innodb_buffer_pool_wait_free",
            "Created_tmp_disk_tables",
            "Created_tmp_tables",
            "Questions",
            "Threads_running",
            "Threads_connected",
            "Max_used_connections",
            "Innodb_row_lock_waits",
            "Innodb_row_lock_time",
            "Innodb_row_lock_time_avg",
        ],
    )
    .await
}

/// Seconds since connections peaked at Max_used_connections (MySQL 5.7.5+; MariaDB doesn't keep the time). The status
/// value is written in the session's time zone, which Culprit sets to UTC.
async fn peak_connections_ago(conn: &mut impl crate::read::QueryRead) -> Option<f64> {
    let rows = query(conn, "SHOW GLOBAL STATUS LIKE 'Max_used_connections_time'").await.ok()?;
    let at = rows.first().and_then(|r| r.text("Value").or_else(|| r.text("value")))?;
    let rows = query_with(conn, "SELECT TIMESTAMPDIFF(SECOND, ?, UTC_TIMESTAMP()) AS ago", vec![Value::from(at)])
        .await
        .ok()?;
    rows.first().and_then(|r| r.number("ago")).filter(|s| *s >= 0.0)
}

/// Culprit's own connections: those named `program_name = culprit` where performance_schema shows connection
/// attributes, otherwise this session and any running a tagged statement.
async fn own_sessions(conn: &mut impl crate::read::QueryRead) -> f64 {
    let named = "SELECT COUNT(DISTINCT PROCESSLIST_ID) AS n FROM performance_schema.session_connect_attrs
                  WHERE ATTR_NAME = 'program_name' AND ATTR_VALUE = 'culprit'";
    if let Ok(rows) = query(conn, named).await
        && let Some(n) = rows.first().and_then(|r| r.number("n")).filter(|n| *n >= 1.0)
    {
        return n;
    }
    let tagged = "SELECT COUNT(*) AS n FROM information_schema.PROCESSLIST WHERE ID = CONNECTION_ID() OR INFO LIKE ?";
    query_with(conn, tagged, vec![Value::from(format!("%{TAG}%"))])
        .await
        .ok()
        .and_then(|rows| rows.first().and_then(|r| r.number("n")))
        .unwrap_or(1.0)
}

/// Statements running right now, counted the way Live counts them: other sessions' work, never Culprit's own (a scan
/// runs several collectors at once, each on its own session, so `Threads_running - 1` still counts some of them).
async fn running_statements(conn: &mut impl crate::read::QueryRead) -> Option<f64> {
    let sql = "SELECT COUNT(*) AS n FROM information_schema.PROCESSLIST
                WHERE ID <> CONNECTION_ID() AND COMMAND NOT IN ('Sleep', 'Daemon', 'Binlog Dump', 'Binlog Dump GTID')
                  AND USER <> 'system user' AND (INFO IS NULL OR INFO NOT LIKE ?)";
    let rows = query_with(conn, sql, vec![Value::from(format!("%{TAG}%"))]).await.ok()?;
    rows.first().and_then(|r| r.number("n"))
}

/// The pressure counters, each source read through `Coverage::read` (`crate::sources`).
pub async fn collect(conn: &mut impl crate::read::QueryRead) -> (Pressure, Coverage) {
    let mut coverage = Coverage::default();
    let mut r = PressureReadings { running: running_statements(conn).await, ..PressureReadings::default() };
    r.status = coverage.read(&sources::GLOBAL_STATUS, status(conn).await);
    if let Some(s) = &r.status
        && let Ok(Some(row)) = query_one(conn, "SELECT @@max_connections AS max").await
        && let Some(max) = row.number("max").filter(|m| *m > 0.0)
    {
        let own = own_sessions(conn).await;
        let peak_ago = if s.contains_key("Max_used_connections") { peak_connections_ago(conn).await } else { None };
        r.connections = Some(ConnectionLimit { max, own, peak_ago });
    }
    r.history = query_one(
        conn,
        "SELECT `COUNT` AS n FROM information_schema.INNODB_METRICS WHERE NAME = 'trx_rseg_history_len'",
    )
    .await
    .ok()
    .flatten()
    .and_then(|r| r.number("n"));
    // The program name comes from performance_schema's connection attributes, which a server without it lacks.
    let oldest = match query_one(conn, &oldest_sql(true)).await {
        Ok(found) => Ok(found),
        Err(_) => query_one(conn, &oldest_sql(false)).await,
    };
    if let Some(Some(row)) = coverage.read(&sources::OPEN_TRANSACTIONS, oldest) {
        r.oldest = Some(OpenTransaction {
            session: row.string("session"),
            seconds: row.number("seconds").unwrap_or(0.0),
            program: row.text("program").filter(|s| !s.is_empty()),
            activity: if row.text("command").as_deref() == Some("Sleep") {
                TransactionActivity::IdleInTransaction
            } else {
                TransactionActivity::Running
            },
            holder: CleanupHolder::Session,
            wrote: row.number("modified").map(|m| m > 0.0),
            database: row.text("db").filter(|d| !d.is_empty()),
            ..OpenTransaction::default()
        });
    }
    (project_pressure(r), coverage)
}

/// What each busy session is doing, from the process list: the state text and whether InnoDB has it waiting for a lock.
const SESSIONS_SQL: &str = "SELECT p.STATE AS state, t.trx_state AS trx_state
   FROM information_schema.PROCESSLIST p
   LEFT JOIN information_schema.INNODB_TRX t ON t.trx_mysql_thread_id = p.ID
  WHERE p.ID <> CONNECTION_ID() AND p.COMMAND NOT IN ('Sleep', 'Daemon', 'Binlog Dump', 'Binlog Dump GTID')
    AND p.USER <> 'system user' AND (p.INFO IS NULL OR p.INFO NOT LIKE '%/* culprit */%')";

/// The shared category for a process-list state (`Waiting for table metadata lock`, `Sending to client`, …).
pub fn state_category(state: &str, lock_wait: bool) -> &'static str {
    let s = state.to_ascii_lowercase();
    if lock_wait || s.contains("lock") {
        "Lock"
    } else if s.contains("commit") || s.contains("binlog") || s.contains("semi-sync") {
        "Log"
    } else if s.contains(" net") || s.contains("to client") {
        "Network"
    } else if s.contains("on disk") || s.contains("ondisk") || s.contains("opening tables") || s.contains("flushing") {
        "IO"
    } else if s.contains("sleep") {
        "Other"
    } else {
        "Running"
    }
}

/// Readings of performance_schema's wait totals `seconds` apart, with the process list sampled once a second in
/// between. The instruments time waits precisely but most are off by default (and all of them are without
/// performance_schema, MariaDB's default); the samples show what busy sessions were doing either way.
pub async fn sample(conn: &mut impl crate::read::QueryRead, seconds: u32) -> Result<WaitSample> {
    let started = Instant::now();
    let taken_at = query_one(conn, "SELECT DATE_FORMAT(UTC_TIMESTAMP(), '%Y-%m-%dT%H:%i:%sZ') AS now")
        .await?
        .and_then(|r| r.text("now"))
        .unwrap_or_default();
    let instruments_on =
        query_one(conn, "SELECT @@performance_schema AS ps").await.ok().flatten().is_some_and(|r| r.flag("ps"));
    let first = if instruments_on { wait_totals(conn).await.ok() } else { None };
    let status_before = status(conn).await.unwrap_or_default();
    let mut observed: BTreeMap<(&'static str, String), f64> = BTreeMap::new();
    let ticks = seconds.max(1) + 1;
    for tick in 0..ticks {
        for r in query(conn, SESSIONS_SQL).await? {
            *observed.entry(observation(r.text("state"), r.text("trx_state"))).or_default() += 1.0;
        }
        if tick + 1 < ticks {
            tokio::time::sleep(Duration::from_secs(1)).await;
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

/// One busy session's sample: its category and what it was doing, from its process-list state and whether InnoDB has
/// it waiting for a row lock.
fn observation(state: Option<String>, trx_state: Option<String>) -> (&'static str, String) {
    // Decided on the server's own words; a session without a state is executing.
    let state = state.filter(|s| !s.is_empty());
    let lock_wait = trx_state.is_some_and(|t| t.eq_ignore_ascii_case("LOCK WAIT"));
    let category = state_category(state.as_deref().unwrap_or_default(), lock_wait);
    let names_a_lock = state.as_deref().is_some_and(|s| s.to_ascii_lowercase().contains("lock"));
    let doing = state.unwrap_or_else(|| t!("provider.mysql.wait.executing"));
    let label = if lock_wait && !names_a_lock { t!("provider.mysql.wait.row_lock_wait", state = doing) } else { doing };
    (category, label)
}

/// What [`sample`] read: two readings of the wait totals and of global status, and the busy sessions it saw between.
struct Sampled {
    taken_at: String,
    seconds: u32,
    /// Seconds the sample took, measured.
    elapsed: f64,
    /// How many times the process list was read.
    ticks: u32,
    /// Busy sessions seen, by (category, what they were doing).
    observed: BTreeMap<(&'static str, String), f64>,
    first: Option<HashMap<String, (f64, f64)>>,
    second: Option<HashMap<String, (f64, f64)>>,
    status_before: HashMap<String, f64>,
    status_after: HashMap<String, f64>,
}

impl Sampled {
    fn summary(self) -> WaitSample {
        let Sampled { taken_at, seconds, elapsed, ticks, observed, first, second, status_before, status_after } = self;
        let instrumented = match (&first, &second) {
            (Some(first), Some(second)) => fold(second.iter().filter_map(|(event, (ms, n))| {
                let (ms0, n0) = first.get(event).copied().unwrap_or((0.0, 0.0));
                let delta = ms - ms0;
                (delta > 0.0).then(|| (event.clone(), delta, (n - n0).max(0.0)))
            })),
            _ => Vec::new(),
        };
        let samples = f64::from(ticks);
        let busy: f64 = observed.values().sum();
        let mut notes = vec![t!("provider.mysql.wait_sample.whole_server")];
        let span = t!("common.duration.s", n = format::digits(seconds.to_string()));
        let (categories, method) = if instrumented.iter().filter_map(|c| c.measured_wait_ms()).sum::<f64>() > 0.0 {
            (instrumented, t!("provider.mysql.wait_sample.method.instruments", span = &span))
        } else {
            // Each observation stands for one second of one session's time.
            let mut by_category: BTreeMap<&'static str, (f64, String, f64)> = BTreeMap::new();
            for ((category, label), n) in &observed {
                let entry = by_category.entry(category).or_default();
                entry.0 += n;
                if *n > entry.2 {
                    entry.1 = label.clone();
                    entry.2 = *n;
                }
            }
            let mut sampled: Vec<WaitStat> = by_category
                .into_iter()
                .map(|(category, (n, top, _))| WaitStat {
                    mechanism: None,
                    category: category.into(),
                    wait_type: Some(top),
                    wait_ms: Some(n / samples * elapsed * 1000.0),
                    tasks: Some(n),
                })
                .collect();
            sampled.sort_by(|a, b| b.compare_duration(a));
            notes.push(match first {
                Some(_) => t!("provider.mysql.wait_sample.no_instrument_recorded"),
                None => t!("provider.mysql.wait_sample.performance_schema_off"),
            });
            (sampled, t!("provider.mysql.wait_sample.method.process_list", span = &span))
        };
        let total_ms: f64 = categories.iter().filter_map(|c| c.measured_wait_ms()).sum();
        let delta = |k: &str| {
            let d = status_after.get(k)? - status_before.get(k)?;
            (d >= 0.0).then_some(d)
        };
        let rate = |k: &str| delta(k).map(|d| d / elapsed);
        let mut signals = Vec::new();
        if let Some(q) = rate("Questions") {
            signals.push(Signal::new(
                "questions",
                culprit_core::message!("provider.mysql.signal.statements"),
                q,
                SignalUnit::PerSecond,
                SignalScope::Sampled,
            ));
        }
        if let Some(w) = delta("Innodb_row_lock_waits") {
            signals.push(Signal::new(
                "row-lock-waits",
                culprit_core::message!("provider.mysql.signal.row_lock_waits_sampled"),
                w,
                SignalUnit::Count,
                SignalScope::Sampled,
            ));
        }
        if total_ms == 0.0 {
            notes.push(t!("provider.mysql.wait_sample.nothing_seen"));
        }
        WaitSample {
            engine: culprit_core::engine_ids::MYSQL,
            taken_at,
            seconds: elapsed,
            method,
            total_ms,
            categories,
            signals,
            active_sessions: Some(busy / samples),
            notes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_list_states_fold_into_categories() {
        assert_eq!(state_category("Waiting for table metadata lock", false), "Lock");
        assert_eq!(state_category("Updating", true), "Lock");
        assert_eq!(state_category("Sending to client", false), "Network");
        assert_eq!(state_category("waiting for handler commit", false), "Log");
        assert_eq!(state_category("Copying to tmp table on disk", false), "IO");
        assert_eq!(state_category("User sleep", false), "Other");
        assert_eq!(state_category("Sending data", false), "Running");
    }

    #[test]
    fn events_fold_into_categories_with_their_biggest_event() {
        assert_eq!(category("wait/io/file/innodb/innodb_log_file"), "Log");
        assert_eq!(category("wait/io/file/innodb/innodb_data_file"), "IO");
        assert_eq!(category("wait/io/table/sql/handler"), "Table IO");
        assert_eq!(category("wait/lock/metadata/sql/mdl"), "Lock");
        let folded = fold(vec![
            ("wait/io/file/innodb/innodb_data_file".into(), 30.0, 3.0),
            ("wait/io/file/sql/binlog".into(), 50.0, 1.0),
            ("wait/lock/table/sql/handler".into(), 5.0, 2.0),
        ]);
        assert_eq!(folded[0].category, "IO");
        assert_eq!(folded[0].wait_ms, Some(80.0));
        assert_eq!(folded[0].wait_type.as_deref(), Some("wait/io/file/sql/binlog"));
    }

    fn map(pairs: &[(&str, f64)]) -> HashMap<String, f64> {
        pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    }

    /// Each signal's key, label and healthy range, as a person reads them.
    fn words(signals: &[Signal]) -> Vec<(String, String, Option<String>)> {
        signals.iter().map(|s| (s.key.clone(), s.label.clone(), s.healthy.clone())).collect()
    }

    #[test]
    fn a_wait_sample_says_how_it_was_taken_in_english() {
        assert_eq!(observation(Some("Sending data".into()), None), ("Running", "Sending data".into()));
        assert_eq!(
            observation(Some("updating".into()), Some("LOCK WAIT".into())),
            ("Lock", "row lock wait (updating)".into())
        );
        assert_eq!(observation(None, Some("LOCK WAIT".into())), ("Lock", "row lock wait (executing)".into()));
        assert_eq!(observation(Some(String::new()), None), ("Running", "executing".into()));
        assert_eq!(
            observation(Some("Waiting for table metadata lock".into()), Some("LOCK WAIT".into())),
            ("Lock", "Waiting for table metadata lock".into())
        );
        let whole_server = "These wait and connection counters cover the whole server, including other databases. \
                            They do not establish pressure in the selected database.";
        let observed: BTreeMap<(&'static str, String), f64> =
            [(("Lock", "row lock wait (updating)".to_string()), 3.0)].into();
        let sampled = |first: Option<HashMap<String, (f64, f64)>>,
                       second: Option<HashMap<String, (f64, f64)>>,
                       observed: BTreeMap<(&'static str, String), f64>| {
            Sampled {
                taken_at: "2026-11-08T10:00:00Z".into(),
                seconds: 5,
                elapsed: 6.0,
                ticks: 6,
                observed,
                first,
                second,
                status_before: map(&[("Questions", 100.0), ("Innodb_row_lock_waits", 1.0)]),
                status_after: map(&[("Questions", 160.0), ("Innodb_row_lock_waits", 4.0)]),
            }
            .summary()
        };
        let timed = sampled(
            Some([("wait/lock/table/sql/handler".to_string(), (10.0, 1.0))].into()),
            Some([("wait/lock/table/sql/handler".to_string(), (30.0, 3.0))].into()),
            observed.clone(),
        );
        assert_eq!(
            timed.method,
            "Whole-server difference of two readings of performance_schema.events_waits_summary_global_by_event_name \
             5 s apart"
        );
        assert_eq!(timed.notes, [whole_server]);
        assert_eq!(
            words(&timed.signals),
            [
                ("questions".into(), "Statements".into(), None),
                ("row-lock-waits".into(), "Row-lock waits during sample (whole server)".into(), None),
            ]
        );
        let untimed = sampled(Some(HashMap::new()), Some(HashMap::new()), observed.clone());
        assert_eq!(
            untimed.method,
            "The whole server's process list sampled once a second for 5 s; observations are weighted over the \
             measured sample duration"
        );
        assert_eq!(
            untimed.notes,
            [
                whole_server,
                "No enabled performance_schema wait instrument recorded anything, so these come from sampling what \
                 each busy session was doing once a second."
            ]
        );
        assert_eq!(untimed.categories[0].wait_type.as_deref(), Some("row lock wait (updating)"));
        let off = sampled(None, None, BTreeMap::new());
        assert_eq!(
            off.notes,
            [
                whole_server,
                "performance_schema is off, so the server times no waits; these come from sampling what each busy \
                 session was doing once a second.",
                "No enabled wait instrument recorded anything and no session was busy. Many instruments are off by \
                 default; enable them in performance_schema.setup_instruments to see more."
            ]
        );
    }
}
