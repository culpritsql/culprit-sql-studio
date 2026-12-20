//! Operator meaning of native scan counters. The driver lends measurements with their original availability.
use std::collections::{BTreeMap, HashMap};

use crate::{activity::wait_category, reads::ScanRow};
use culprit_model::{
    SignalScope, format,
    resources::{CleanupHolder, OpenTransaction, Pressure, Signal, SignalUnit, TransactionActivity, signal_id},
    t,
    waits::WaitSample,
};

pub const PICOS_PER_MS: f64 = 1e9;

pub const WAIT_TOTALS_SQL: &str = "SELECT EVENT_NAME AS event, COUNT_STAR AS tasks, SUM_TIMER_WAIT AS wait_ps
   FROM performance_schema.events_waits_summary_global_by_event_name
  WHERE SUM_TIMER_WAIT > 0 AND EVENT_NAME NOT IN ('idle', 'wait/io/table/sql/handler')";

pub const STATUS_NAMES: &[&str] = &[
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
];

pub const MAX_USED_CONNECTIONS_TIME_SQL: &str = "SHOW GLOBAL STATUS LIKE 'Max_used_connections_time'";
pub const TIMESTAMPDIFF_AGO_SQL: &str = "SELECT TIMESTAMPDIFF(SECOND, ?, UTC_TIMESTAMP()) AS ago";

pub const OWN_SESSIONS_NAMED_SQL: &str =
    "SELECT COUNT(DISTINCT PROCESSLIST_ID) AS n FROM performance_schema.session_connect_attrs
                  WHERE ATTR_NAME = 'program_name' AND ATTR_VALUE = 'culprit'";

pub const OWN_SESSIONS_TAGGED_SQL: &str =
    "SELECT COUNT(*) AS n FROM information_schema.PROCESSLIST WHERE ID = CONNECTION_ID() OR INFO LIKE ?";

pub const RUNNING_STATEMENTS_SQL: &str = "SELECT COUNT(*) AS n FROM information_schema.PROCESSLIST
                WHERE ID <> CONNECTION_ID() AND COMMAND NOT IN ('Sleep', 'Daemon', 'Binlog Dump', 'Binlog Dump GTID')
                  AND USER <> 'system user' AND (INFO IS NULL OR INFO NOT LIKE ?)";

pub const MAX_CONNECTIONS_SQL: &str = "SELECT @@max_connections AS max";

pub const TRX_HISTORY_LEN_SQL: &str =
    "SELECT `COUNT` AS n FROM information_schema.INNODB_METRICS WHERE NAME = 'trx_rseg_history_len'";

/// What each busy session is doing, from the process list: the state text and whether InnoDB has it waiting for a lock.
pub const SESSIONS_SAMPLE_SQL: &str = "SELECT p.STATE AS state, t.trx_state AS trx_state
   FROM information_schema.PROCESSLIST p
   LEFT JOIN information_schema.INNODB_TRX t ON t.trx_mysql_thread_id = p.ID
  WHERE p.ID <> CONNECTION_ID() AND p.COMMAND NOT IN ('Sleep', 'Daemon', 'Binlog Dump', 'Binlog Dump GTID')
    AND p.USER <> 'system user' AND (p.INFO IS NULL OR p.INFO NOT LIKE '%/* culprit */%')";

pub const NOW_SQL: &str = "SELECT DATE_FORMAT(UTC_TIMESTAMP(), '%Y-%m-%dT%H:%i:%sZ') AS now";
pub const PERFORMANCE_SCHEMA_SQL: &str = "SELECT @@performance_schema AS ps";

pub fn decode_wait_totals(rows: &[impl ScanRow]) -> HashMap<String, (f64, f64)> {
    rows.iter()
        .map(|r| {
            (r.string("event"), (r.number("wait_ps").unwrap_or(0.0) / PICOS_PER_MS, r.number("tasks").unwrap_or(0.0)))
        })
        .collect()
}

pub fn fold(items: impl IntoIterator<Item = (String, f64, f64)>) -> Vec<WaitReading> {
    let mut by_category: BTreeMap<&'static str, (f64, f64, String, f64)> = BTreeMap::new();
    for (event, ms, tasks) in items {
        if ms <= 0.0 {
            continue;
        }
        let entry = by_category.entry(wait_category(&event)).or_default();
        entry.0 += ms;
        entry.1 += tasks;
        if ms > entry.3 {
            entry.2 = event;
            entry.3 = ms;
        }
    }
    let mut out: Vec<WaitReading> = by_category
        .into_iter()
        .map(|(category, (milliseconds, tasks, top_wait, _))| WaitReading { category, top_wait, milliseconds, tasks })
        .collect();
    out.sort_by(|a, b| b.compare_duration(a));
    out
}

pub fn decode_oldest_transaction(row: &impl ScanRow) -> OpenTransaction {
    OpenTransaction {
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
    }
}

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

/// One busy session's sample: its category and what it was doing, from its process-list state and whether InnoDB has
/// it waiting for a row lock.
pub fn observation(state: Option<String>, trx_state: Option<String>) -> (&'static str, String) {
    // Decided on the server's own words; a session without a state is executing.
    let state = state.filter(|s| !s.is_empty());
    let lock_wait = trx_state.is_some_and(|t| t.eq_ignore_ascii_case("LOCK WAIT"));
    let category = state_category(state.as_deref().unwrap_or_default(), lock_wait);
    let names_a_lock = state.as_deref().is_some_and(|s| s.to_ascii_lowercase().contains("lock"));
    let doing = state.unwrap_or_else(|| t!("provider.mysql.wait.executing"));
    let label = if lock_wait && !names_a_lock { t!("provider.mysql.wait.row_lock_wait", state = doing) } else { doing };
    (category, label)
}

/// Two readings of the wait totals and of global status, and the busy sessions seen between them.
pub struct Sampled {
    pub taken_at: String,
    pub seconds: u32,
    /// Seconds the sample took, measured.
    pub elapsed: f64,
    /// How many times the process list was read.
    pub ticks: u32,
    /// Busy sessions seen, by (category, what they were doing).
    pub observed: BTreeMap<(&'static str, String), f64>,
    pub first: Option<HashMap<String, (f64, f64)>>,
    pub second: Option<HashMap<String, (f64, f64)>>,
    pub status_before: HashMap<String, f64>,
    pub status_after: HashMap<String, f64>,
}

impl Sampled {
    pub fn summary(self) -> WaitSample<WaitReading> {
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
            let mut sampled: Vec<WaitReading> = by_category
                .into_iter()
                .map(|(category, (n, top_wait, _))| WaitReading {
                    category,
                    top_wait,
                    milliseconds: n / samples * elapsed * 1000.0,
                    tasks: n,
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
                culprit_model::message!("provider.mysql.signal.statements"),
                q,
                SignalUnit::PerSecond,
                SignalScope::Sampled,
            ));
        }
        if let Some(w) = delta("Innodb_row_lock_waits") {
            signals.push(Signal::new(
                "row-lock-waits",
                culprit_model::message!("provider.mysql.signal.row_lock_waits_sampled"),
                w,
                SignalUnit::Count,
                SignalScope::Sampled,
            ));
        }
        if total_ms == 0.0 {
            notes.push(t!("provider.mysql.wait_sample.nothing_seen"));
        }
        WaitSample {
            engine: crate::ID,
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

/// Independently recorded inputs to scan pressure: global status, and what the signals beyond it need.
#[derive(Default)]
pub struct PressureReadings {
    /// SHOW GLOBAL STATUS, when it could be read.
    pub status: Option<HashMap<String, f64>>,
    /// Other sessions' statements running now.
    pub running: Option<f64>,
    pub connections: Option<ConnectionLimit>,
    /// Undo logs purge hasn't removed yet (the history list length).
    pub history: Option<f64>,
    pub oldest: Option<OpenTransaction>,
}

/// max_connections, with what the connection signals set against it.
pub struct ConnectionLimit {
    pub max: f64,
    /// Culprit's own sessions: this scan opens several.
    pub own: f64,
    /// Seconds since connections peaked, where the server keeps when.
    pub peak_ago: Option<f64>,
}

/// Interpret current pressure without filling in absent native measurements.
pub fn project_pressure(r: PressureReadings) -> Pressure {
    let mut p = Pressure::default();
    if let Some(s) = &r.status {
        let get = |k: &str| s.get(k).copied();
        let uptime_s = get("Uptime").filter(|u| *u > 0.0);
        p.uptime_hours = uptime_s.map(|u| u / 3600.0);
        if let (Some(reads), Some(requests)) =
            (get("Innodb_buffer_pool_reads"), get("Innodb_buffer_pool_read_requests").filter(|r| *r > 0.0))
        {
            p.signals.push(
                Signal::new(
                    signal_id::BUFFER_POOL_HIT,
                    culprit_model::message!("provider.mysql.signal.buffer_pool_hit"),
                    (1.0 - reads / requests) * 100.0,
                    SignalUnit::Percent,
                    SignalScope::SinceStartup,
                )
                .graded(
                    culprit_model::message!("provider.mysql.signal.buffer_pool_hit.healthy"),
                    99.0,
                    95.0,
                    false,
                ),
            );
            // How much reading from disk that miss rate is: a 98% hit rate can be 1 read a second or 10,000.
            if let Some(u) = uptime_s {
                p.signals.push(Signal::new(
                    signal_id::BUFFER_POOL_READS,
                    culprit_model::message!("provider.mysql.signal.buffer_pool_reads"),
                    reads / u,
                    SignalUnit::PerSecond,
                    SignalScope::SinceStartup,
                ));
            }
        }
        if let Some(waits) = get("Innodb_buffer_pool_wait_free").filter(|w| *w > 0.0) {
            p.signals.push(Signal::new(
                "buffer-pool-wait-free",
                culprit_model::message!("provider.mysql.signal.buffer_pool_wait_free"),
                waits,
                SignalUnit::Count,
                SignalScope::SinceStartup,
            ));
        }
        if let (Some(disk), Some(all)) =
            (get("Created_tmp_disk_tables"), get("Created_tmp_tables").filter(|t| *t > 0.0))
        {
            p.signals.push(
                Signal::new(
                    signal_id::TMP_DISK_TABLES,
                    culprit_model::message!("provider.mysql.signal.tmp_disk_tables"),
                    disk / all * 100.0,
                    SignalUnit::Percent,
                    SignalScope::SinceStartup,
                )
                .graded(
                    culprit_model::message!("provider.mysql.signal.tmp_disk_tables.healthy"),
                    10.0,
                    25.0,
                    true,
                ),
            );
        }
        if let (Some(q), Some(u)) = (get("Questions"), uptime_s) {
            p.signals.push(Signal::new(
                "questions",
                culprit_model::message!("provider.mysql.signal.statements"),
                q / u,
                SignalUnit::PerSecond,
                SignalScope::SinceStartup,
            ));
        }
        // The process list without Culprit's sessions; the counter (minus this session) if it can't be read.
        if let Some(running) = r.running.or_else(|| get("Threads_running").map(|r| (r - 1.0).max(0.0))) {
            p.signals.push(Signal::new(
                "threads-running",
                culprit_model::message!("provider.mysql.signal.statements_running"),
                running,
                SignalUnit::Count,
                SignalScope::Now,
            ));
        }
        if let (Some(waits), Some(u)) = (get("Innodb_row_lock_waits"), uptime_s) {
            // Under an hour of uptime, a rate per hour would be an extrapolation: report the plain count.
            let hours = u / 3600.0;
            let (label, value, unit) = if hours >= 1.0 {
                (culprit_model::message!("provider.mysql.signal.row_lock_waits"), waits / hours, SignalUnit::PerHour)
            } else {
                (culprit_model::message!("provider.mysql.signal.row_lock_waits_since_start"), waits, SignalUnit::Count)
            };
            p.signals.push(Signal::new(signal_id::ROW_LOCK_WAITS, &label, value, unit, SignalScope::SinceStartup));
        }
        // The whole server's time waiting for row locks since it started (every database's).
        if let Some(total) = get("Innodb_row_lock_time") {
            p.signals.push(Signal::new(
                signal_id::ROW_LOCK_TIME,
                culprit_model::message!("provider.mysql.signal.row_lock_time"),
                total,
                SignalUnit::Milliseconds,
                SignalScope::SinceStartup,
            ));
        }
        if let Some(avg) = get("Innodb_row_lock_time_avg") {
            p.signals.push(
                Signal::new(
                    signal_id::ROW_LOCK_AVG,
                    culprit_model::message!("provider.mysql.signal.row_lock_avg"),
                    avg,
                    SignalUnit::Milliseconds,
                    SignalScope::SinceStartup,
                )
                .graded(
                    culprit_model::message!("provider.mysql.signal.row_lock_avg.healthy"),
                    50.0,
                    500.0,
                    true,
                ),
            );
        }
        if let Some(ConnectionLimit { max, own, peak_ago }) = r.connections {
            // The application's connections: Culprit's own (this scan opens several) don't count.
            if let Some(used) = get("Threads_connected").map(|u| (u - own).max(0.0)) {
                p.signals.push(
                    Signal::new(
                        signal_id::CONNECTIONS,
                        culprit_model::message!("provider.mysql.signal.connections"),
                        used / max * 100.0,
                        SignalUnit::Percent,
                        SignalScope::Now,
                    )
                    .graded(
                        culprit_model::message!("provider.mysql.signal.connections.healthy"),
                        80.0,
                        90.0,
                        true,
                    ),
                );
            }
            if let Some(peak) = get("Max_used_connections") {
                p.signals.push(
                    Signal::new(
                        signal_id::MAX_USED_CONNECTIONS,
                        culprit_model::message!("provider.mysql.signal.max_used_connections"),
                        peak / max * 100.0,
                        SignalUnit::Percent,
                        SignalScope::SinceStartup,
                    )
                    .graded(
                        culprit_model::message!("provider.mysql.signal.max_used_connections.healthy"),
                        90.0,
                        100.0,
                        true,
                    ),
                );
                if let Some(ago) = peak_ago {
                    p.signals.push(Signal::new(
                        signal_id::MAX_USED_CONNECTIONS_AGO,
                        culprit_model::message!("provider.mysql.signal.max_used_connections_ago"),
                        ago,
                        SignalUnit::Seconds,
                        SignalScope::Now,
                    ));
                }
            }
        }
    }
    // Its own signal, not the oldest transaction's: the history list is the whole server's, and it counts the undo
    // logs of committed transactions purge hasn't removed yet (each one any number of rows), not row versions.
    if let Some(h) = r.history {
        p.signals.push(
            Signal::new(
                signal_id::HISTORY_LENGTH,
                culprit_model::message!("provider.mysql.signal.history_length"),
                h,
                SignalUnit::Count,
                SignalScope::Now,
            )
            .graded(
                culprit_model::message!("provider.mysql.signal.history_length.healthy"),
                100_000.0,
                1_000_000.0,
                true,
            ),
        );
    }
    if let Some(oldest) = r.oldest {
        p.signals.push(
            Signal::new(
                signal_id::OLDEST_TRANSACTION,
                culprit_model::message!("provider.mysql.signal.oldest_transaction"),
                oldest.seconds,
                SignalUnit::Seconds,
                SignalScope::Now,
            )
            .graded(
                culprit_model::message!("provider.mysql.signal.oldest_transaction.healthy"),
                600.0,
                1800.0,
                true,
            ),
        );
        p.oldest_transaction = Some(oldest);
    }
    p
}

/// The oldest transaction that holds InnoDB's purge back, with the connecting program's name when performance_schema
/// has it. Purge is the whole server's, so a transaction in any database counts; what holds it is a read view, which a
/// REPEATABLE READ or SERIALIZABLE transaction keeps until it ends and a READ COMMITTED one only while a statement
/// runs. A READ COMMITTED transaction sitting idle holds no read view, so it isn't the one.
pub fn oldest_sql(with_program: bool) -> String {
    let (column, join) = match with_program {
        true => (
            "a.ATTR_VALUE AS program",
            "LEFT JOIN performance_schema.session_connect_attrs a
                    ON a.PROCESSLIST_ID = t.trx_mysql_thread_id AND a.ATTR_NAME = 'program_name'",
        ),
        false => ("NULL AS program", ""),
    };
    format!(
        "SELECT CAST(t.trx_mysql_thread_id AS CHAR) AS session, TIMESTAMPDIFF(SECOND, t.trx_started, NOW()) AS seconds,
                p.COMMAND AS command, p.DB AS db, t.trx_rows_modified AS modified, {column}
           FROM information_schema.INNODB_TRX t
           LEFT JOIN information_schema.PROCESSLIST p ON p.ID = t.trx_mysql_thread_id
           {join}
          WHERE t.trx_mysql_thread_id <> CONNECTION_ID()
            AND (t.trx_isolation_level IN ('REPEATABLE READ', 'SERIALIZABLE') OR p.COMMAND <> 'Sleep')
          ORDER BY t.trx_started LIMIT 1"
    )
}

/// Keep the native label beside the measurement. "Table IO" and "Running" have no identical portable label.
pub struct WaitReading {
    pub category: &'static str,
    pub top_wait: String,
    pub milliseconds: f64,
    pub tasks: f64,
}

impl WaitReading {
    pub fn measured_wait_ms(&self) -> Option<f64> {
        (self.milliseconds.is_finite() && self.milliseconds >= 0.0).then_some(self.milliseconds)
    }

    pub fn compare_duration(&self, other: &Self) -> std::cmp::Ordering {
        culprit_model::waits::compare_wait_duration(self.measured_wait_ms(), other.measured_wait_ms())
    }
}

impl From<WaitReading> for culprit_model::waits::NamedWait {
    fn from(wait: WaitReading) -> Self {
        Self {
            mechanism: None,
            category: wait.category.into(),
            wait_type: Some(wait.top_wait),
            wait_ms: Some(wait.milliseconds),
            tasks: Some(wait.tasks),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, f64)]) -> HashMap<String, f64> {
        pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    }

    /// Each signal's key, label and healthy range, as a person reads them.
    fn words(signals: &[Signal]) -> Vec<(String, String, Option<String>)> {
        signals.iter().map(|s| (s.key.clone(), s.label.clone(), s.healthy.clone())).collect()
    }

    // What the scan's pressure signals say, word for word: their messages come from locales/en.json.
    #[test]
    fn pressure_signals_say_what_they_measure_in_english() {
        let status = map(&[
            ("Uptime", 7_200.0),
            ("Innodb_buffer_pool_reads", 10.0),
            ("Innodb_buffer_pool_read_requests", 1_000.0),
            ("Innodb_buffer_pool_wait_free", 3.0),
            ("Created_tmp_disk_tables", 1.0),
            ("Created_tmp_tables", 10.0),
            ("Questions", 72_000.0),
            ("Innodb_row_lock_waits", 20.0),
            ("Innodb_row_lock_time", 900.0),
            ("Innodb_row_lock_time_avg", 45.0),
            ("Threads_connected", 12.0),
            ("Max_used_connections", 40.0),
        ]);
        let p = project_pressure(PressureReadings {
            status: Some(status),
            running: Some(2.0),
            connections: Some(ConnectionLimit { max: 151.0, own: 2.0, peak_ago: Some(600.0) }),
            history: Some(1_200.0),
            oldest: Some(OpenTransaction { session: "42".into(), seconds: 90.0, ..OpenTransaction::default() }),
        });
        let healthy = |s: &str| Some(s.to_string());
        assert_eq!(
            words(&p.signals),
            [
                (
                    "buffer-pool-hit".into(),
                    "Reads served from memory".into(),
                    healthy("above 99% is healthy for most workloads")
                ),
                ("buffer-pool-reads".into(), "Pages read from disk".into(), None),
                ("buffer-pool-wait-free".into(), "Buffer pool free-page waits".into(), None),
                (
                    "tmp-disk-tables".into(),
                    "Temporary tables on disk".into(),
                    healthy("under 10% of temporary tables is healthy")
                ),
                ("questions".into(), "Statements".into(), None),
                ("threads-running".into(), "Statements running now".into(), None),
                ("row-lock-waits".into(), "Row-lock waits".into(), None),
                ("row-lock-time".into(), "Time waiting for row locks since start (whole server)".into(), None),
                ("row-lock-avg".into(), "Average row-lock wait".into(), healthy("under 50 ms is healthy")),
                ("connections".into(), "Connections in use".into(), healthy("under 80% of max_connections is healthy")),
                (
                    "max-used-connections".into(),
                    "Busiest moment".into(),
                    healthy("under 90% of max_connections is healthy")
                ),
                ("max-used-connections-ago".into(), "Since the busiest moment".into(), None),
                (
                    "history-length".into(),
                    "Undo logs not yet purged (whole server)".into(),
                    healthy(
                        "under 100K is healthy; a long history means purge is behind or a long transaction holds it"
                    )
                ),
                (
                    "oldest-transaction".into(),
                    "Oldest transaction to inspect for locks or a retained read view".into(),
                    healthy("seconds or minutes, not hours")
                ),
            ]
        );
        assert_eq!(p.oldest_transaction.map(|t| t.session), Some("42".into()));
        // Under an hour of uptime, row-lock waits are a count since start.
        let early = project_pressure(PressureReadings {
            status: Some(map(&[("Uptime", 600.0), ("Innodb_row_lock_waits", 4.0)])),
            ..PressureReadings::default()
        });
        assert_eq!(words(&early.signals), [("row-lock-waits".into(), "Row-lock waits since start".into(), None)]);
    }

    #[test]
    fn saved_history_threshold_follows_the_reader_language() {
        let pressure = project_pressure(PressureReadings { history: Some(0.0), ..Default::default() });
        let saved = serde_json::to_value(&pressure.signals[0]).unwrap();
        let mut signal: Signal = serde_json::from_value(saved).unwrap();
        culprit_model::i18n::scope("de", || {
            signal.render_messages();
            assert_eq!(signal.healthy, Some(t!("provider.mysql.signal.history_length.healthy")));
            assert_eq!(signal.value, 0.0);
        });
    }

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
        assert_eq!(wait_category("wait/io/file/innodb/innodb_log_file"), "Log");
        assert_eq!(wait_category("wait/io/file/innodb/innodb_data_file"), "IO");
        assert_eq!(wait_category("wait/io/table/sql/handler"), "Table IO");
        use crate::activity::native_wait_class;
        use culprit_model::WaitClass;
        assert_eq!(native_wait_class("wait/io/table/sql/handler"), Some(WaitClass::Rows));
        assert_eq!(native_wait_class("wait/io/file/innodb/innodb_data_file"), Some(WaitClass::Io));
        assert_eq!(native_wait_class("wait/not_instrumented"), None);
        assert_eq!(wait_category("wait/lock/metadata/sql/mdl"), "Lock");
        let folded = fold(vec![
            ("wait/io/file/innodb/innodb_data_file".into(), 30.0, 3.0),
            ("wait/io/file/sql/binlog".into(), 50.0, 1.0),
            ("wait/lock/table/sql/handler".into(), 5.0, 2.0),
        ]);
        assert_eq!(folded[0].category, "IO");
        assert_eq!(folded[0].milliseconds, 80.0);
        assert_eq!(folded[0].top_wait, "wait/io/file/sql/binlog");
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
        assert_eq!(untimed.categories[0].top_wait, "row lock wait (updating)");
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
