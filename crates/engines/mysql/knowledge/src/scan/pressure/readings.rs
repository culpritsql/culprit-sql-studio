//! Interpret each MySQL or MariaDB pressure signal using only the readings it needs.
use std::collections::HashMap;

use crate::{
    checks::MINUTE_MS,
    operations::{FLUSH_AGE, INNODB_HISTORY_LENGTH},
};
use culprit_model::{
    SignalScope, UtcInstant, message,
    native_counters::{NativeCounterSet, counter_number},
    resources::{OpenTransaction, Pressure, Signal, SignalThresholds, SignalUnit, signal_id},
};

const SECONDS_PER_HOUR: f64 = 3_600.0;
const MIN_HOURS_FOR_LOCK_RATE: f64 = 1.0;

#[derive(Default)]
pub(crate) struct PressureReadings {
    /// SHOW GLOBAL STATUS, when it could be read.
    pub status: Option<HashMap<String, f64>>,
    /// From the process list, without Culprit's own sessions. `None` for a login that sees only its own there.
    pub running_statements: Option<f64>,
    pub connections: Option<ConnectionLimit>,
    /// Server-wide undo logs awaiting purge, independent of the oldest open transaction.
    pub history_length: Option<f64>,
    pub oldest_transaction: Option<OpenTransaction>,
    /// How long sessions waited for the definitions of tables since the server started. `None` if it doesn't measure it.
    pub metadata_lock_ms: Option<f64>,
}

pub(crate) struct ConnectionLimit {
    pub max: f64,
    /// `None` where they couldn't be counted. The connections of the applications are then unknown.
    pub culprit_sessions: Option<f64>,
    /// Elapsed time since the peak, on servers that record its timestamp.
    pub peak_age_seconds: Option<f64>,
}

impl PressureReadings {
    /// From a saved read of the status and the InnoDB metrics. How many connections were Culprit's own isn't saved, so
    /// the connections of the applications stay unknown.
    pub(crate) fn from_saved<'a>(
        status: impl Iterator<Item = &'a NativeCounterSet>,
        mut metrics: impl Iterator<Item = &'a NativeCounterSet>,
    ) -> Self {
        let mut status: HashMap<_, _> =
            status.filter_map(|set| Some((set.identity.id.clone(), counter_number(set, &set.identity.id)?))).collect();
        // The server works out its average the same way, with 0 if nobody waited. Only the time and the waits are saved.
        if let (Some(&time), Some(&waits)) = (status.get("Innodb_row_lock_time"), status.get("Innodb_row_lock_waits")) {
            status.insert("Innodb_row_lock_time_avg".into(), if waits > 0.0 { time / waits } else { 0.0 });
        }
        let history = metrics.find(|set| set.identity.id == INNODB_HISTORY_LENGTH);
        Self {
            history_length: history.and_then(|set| counter_number(set, INNODB_HISTORY_LENGTH)),
            status: (!status.is_empty()).then_some(status),
            ..Self::default()
        }
    }

    /// When the server started, by its uptime at the time of the read.
    pub(crate) fn started_at(&self, read_at: &UtcInstant) -> Option<UtcInstant> {
        let up_ms = self.positive("Uptime")? * 1_000.0;
        UtcInstant::from_millis(read_at.millis() - up_ms as i64).ok()
    }

    pub(crate) fn into_pressure(self) -> Pressure {
        let uptime_seconds = self.positive("Uptime");
        let uptime_hours = self.hours("Uptime");
        let signals = [
            self.buffer_pool_hit(),
            self.disk_reads(uptime_seconds),
            self.free_page_waits(),
            self.temp_tables_on_disk(),
            self.statements_per_second(uptime_seconds),
            self.statements_running(),
            self.row_lock_waits(uptime_hours),
            self.row_lock_time(),
            self.average_row_lock_time(),
            self.metadata_lock_time(uptime_hours),
            self.connections_in_use(),
            self.peak_connections(),
            self.peak_age(),
            self.undo_history(),
            self.oldest_transaction_age(),
        ]
        .into_iter()
        .flatten()
        .collect();
        Pressure { signals, oldest_transaction: self.oldest_transaction, ..Pressure::default() }
    }

    fn counter(&self, name: &str) -> Option<f64> {
        self.status.as_ref()?.get(name).copied()
    }

    fn positive(&self, name: &str) -> Option<f64> {
        self.counter(name).filter(|n| *n > 0.0)
    }

    fn hours(&self, name: &str) -> Option<f64> {
        self.positive(name).map(|seconds| seconds / SECONDS_PER_HOUR)
    }

    fn buffer_pool_hit(&self) -> Option<Signal> {
        let reads = self.counter("Innodb_buffer_pool_reads")?;
        let requests = self.positive("Innodb_buffer_pool_read_requests")?;
        let hit = Signal::new(
            signal_id::BUFFER_POOL_HIT,
            message!("provider.mysql.signal.buffer_pool_hit"),
            (1.0 - reads / requests) * 100.0,
            SignalUnit::Percent,
            SignalScope::SinceStartup,
        );
        Some(hit.graded(
            message!("provider.mysql.signal.buffer_pool_hit.healthy"),
            SignalThresholds::AtMost { watch: 99.0, bad: 95.0 },
        ))
    }

    fn disk_reads(&self, uptime_seconds: Option<f64>) -> Option<Signal> {
        Some(Signal::new(
            signal_id::BUFFER_POOL_READS,
            message!("provider.mysql.signal.buffer_pool_reads"),
            self.counter("Innodb_buffer_pool_reads")? / uptime_seconds?,
            SignalUnit::PerSecond,
            SignalScope::SinceStartup,
        ))
    }

    fn free_page_waits(&self) -> Option<Signal> {
        Some(Signal::new(
            signal_id::BUFFER_POOL_WAIT_FREE,
            message!("provider.mysql.signal.buffer_pool_wait_free"),
            self.positive("Innodb_buffer_pool_wait_free")?,
            SignalUnit::Count,
            SignalScope::SinceStartup,
        ))
    }

    fn temp_tables_on_disk(&self) -> Option<Signal> {
        let on_disk = self.counter("Created_tmp_disk_tables")?;
        let total = self.positive("Created_tmp_tables")?;
        let ratio = Signal::new(
            signal_id::TMP_DISK_TABLES,
            message!("provider.mysql.signal.tmp_disk_tables"),
            on_disk / total * 100.0,
            SignalUnit::Percent,
            SignalScope::SinceStartup,
        );
        Some(ratio.graded(
            message!("provider.mysql.signal.tmp_disk_tables.healthy"),
            SignalThresholds::AtLeast { watch: 10.0, bad: 25.0 },
        ))
    }

    fn statements_per_second(&self, uptime_seconds: Option<f64>) -> Option<Signal> {
        Some(Signal::new(
            signal_id::QUESTIONS,
            message!("provider.mysql.signal.statements"),
            self.counter("Questions")? / uptime_seconds?,
            SignalUnit::PerSecond,
            SignalScope::SinceStartup,
        ))
    }

    fn statements_running(&self) -> Option<Signal> {
        // The global counter includes the connection reading it.
        let running =
            self.running_statements.or_else(|| self.counter("Threads_running").map(|n| (n - 1.0).max(0.0)))?;
        Some(Signal::new(
            signal_id::THREADS_RUNNING,
            message!("provider.mysql.signal.statements_running"),
            running,
            SignalUnit::Count,
            SignalScope::Now,
        ))
    }

    fn row_lock_waits(&self, uptime_hours: Option<f64>) -> Option<Signal> {
        let waits = self.counter("Innodb_row_lock_waits")?;
        let (label, value, unit) = match uptime_hours {
            Some(hours) if hours >= MIN_HOURS_FOR_LOCK_RATE => {
                (message!("provider.mysql.signal.row_lock_waits"), waits / hours, SignalUnit::PerHour)
            }
            _ => (message!("provider.mysql.signal.row_lock_waits_since_start"), waits, SignalUnit::Count),
        };
        Some(self.of_innodb(Signal::new(signal_id::ROW_LOCK_WAITS, label, value, unit, SignalScope::SinceStartup)))
    }

    /// Only a restart takes InnoDB's own counters back to zero.
    fn of_innodb(&self, counted: Signal) -> Signal {
        counted.counted_for(self.hours("Uptime"))
    }

    fn row_lock_time(&self) -> Option<Signal> {
        Some(self.of_innodb(Signal::new(
            signal_id::ROW_LOCK_TIME,
            message!("provider.mysql.signal.row_lock_time"),
            self.counter("Innodb_row_lock_time")?,
            SignalUnit::Milliseconds,
            SignalScope::SinceStartup,
        )))
    }

    fn average_row_lock_time(&self) -> Option<Signal> {
        let average = Signal::new(
            signal_id::ROW_LOCK_AVG,
            message!("provider.mysql.signal.row_lock_avg"),
            self.counter("Innodb_row_lock_time_avg")?,
            SignalUnit::Milliseconds,
            SignalScope::SinceStartup,
        );
        Some(self.of_innodb(average).graded(
            message!("provider.mysql.signal.row_lock_avg.healthy"),
            SignalThresholds::AtLeast { watch: 50.0, bad: 500.0 },
        ))
    }

    /// The time in an average hour. Nothing says anything about an hour before one has passed.
    fn metadata_lock_time(&self, uptime_hours: Option<f64>) -> Option<Signal> {
        let hours = uptime_hours.filter(|hours| *hours >= MIN_HOURS_FOR_LOCK_RATE)?;
        let waited = Signal::new(
            signal_id::METADATA_LOCK_TIME,
            message!("provider.mysql.signal.metadata_lock_time"),
            self.metadata_lock_ms? / hours,
            SignalUnit::Milliseconds,
            SignalScope::SinceStartup,
        );
        // GET_LOCK waits here too, and an application may queue with it on purpose. So no amount is bad for sure.
        Some(waited.graded(
            message!("provider.mysql.signal.metadata_lock_time.healthy"),
            SignalThresholds::AtLeast { watch: MINUTE_MS, bad: f64::INFINITY },
        ))
    }

    fn connections_in_use(&self) -> Option<Signal> {
        let limit = self.connections.as_ref()?;
        let used = (self.counter("Threads_connected")? - limit.culprit_sessions?).max(0.0);
        let current = Signal::new(
            signal_id::CONNECTIONS,
            message!("provider.mysql.signal.connections"),
            used / limit.max * 100.0,
            SignalUnit::Percent,
            SignalScope::Now,
        );
        Some(current.graded(
            message!("provider.mysql.signal.connections.healthy"),
            SignalThresholds::AtLeast { watch: 80.0, bad: 90.0 },
        ))
    }

    fn peak_connections(&self) -> Option<Signal> {
        let limit = self.connections.as_ref()?;
        let peak = Signal::new(
            signal_id::MAX_USED_CONNECTIONS,
            message!("provider.mysql.signal.max_used_connections"),
            self.counter("Max_used_connections")? / limit.max * 100.0,
            SignalUnit::Percent,
            SignalScope::SinceStartup,
        );
        // FLUSH STATUS starts the peak again from the connections that are open.
        Some(peak.counted_for(self.hours(FLUSH_AGE)).graded(
            message!("provider.mysql.signal.max_used_connections.healthy"),
            SignalThresholds::AtLeast { watch: 90.0, bad: 100.0 },
        ))
    }

    fn peak_age(&self) -> Option<Signal> {
        self.counter("Max_used_connections")?;
        Some(Signal::new(
            signal_id::MAX_USED_CONNECTIONS_AGO,
            message!("provider.mysql.signal.max_used_connections_ago"),
            self.connections.as_ref()?.peak_age_seconds?,
            SignalUnit::Seconds,
            SignalScope::Now,
        ))
    }

    fn undo_history(&self) -> Option<Signal> {
        let history = Signal::new(
            signal_id::HISTORY_LENGTH,
            message!("provider.mysql.signal.history_length"),
            self.history_length?,
            SignalUnit::Count,
            SignalScope::Now,
        );
        Some(history.graded(
            message!("provider.mysql.signal.history_length.healthy"),
            SignalThresholds::AtLeast { watch: 100_000.0, bad: 1_000_000.0 },
        ))
    }

    fn oldest_transaction_age(&self) -> Option<Signal> {
        let age = Signal::new(
            signal_id::OLDEST_TRANSACTION,
            message!("provider.mysql.signal.oldest_transaction"),
            self.oldest_transaction.as_ref()?.seconds,
            SignalUnit::Seconds,
            SignalScope::Now,
        );
        Some(age.graded(
            message!("provider.mysql.signal.oldest_transaction.healthy"),
            SignalThresholds::AtLeast { watch: 600.0, bad: 1_800.0 },
        ))
    }
}
