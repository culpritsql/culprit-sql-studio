//! Operator meaning of native scan counters. The driver lends measurements with their original availability.
use std::collections::HashMap;

use culprit_model::{
    SignalScope,
    resources::{OpenTransaction, Pressure, Signal, SignalUnit, signal_id},
    t,
};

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
                .graded(&t!("provider.mysql.signal.buffer_pool_hit.healthy"), 99.0, 95.0, false),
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
                .graded(&t!("provider.mysql.signal.tmp_disk_tables.healthy"), 10.0, 25.0, true),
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
                .graded(&t!("provider.mysql.signal.row_lock_avg.healthy"), 50.0, 500.0, true),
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
                    .graded(&t!("provider.mysql.signal.connections.healthy"), 80.0, 90.0, true),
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
                        &t!("provider.mysql.signal.max_used_connections.healthy"),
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
            .graded(&t!("provider.mysql.signal.history_length.healthy"), 100_000.0, 1_000_000.0, true),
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
            .graded(&t!("provider.mysql.signal.oldest_transaction.healthy"), 600.0, 1800.0, true),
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

    pub fn into_portable(self) -> culprit_model::waits::WaitStat {
        culprit_model::waits::WaitStat {
            category: culprit_model::waits::WaitClass::from_recorded_category(self.category),
            mechanism: None,
            wait_type: Some(self.top_wait),
            wait_ms: Some(self.milliseconds),
            tasks: Some(self.tasks),
        }
    }
}
