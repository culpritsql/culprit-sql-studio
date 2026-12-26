//! Operator meaning of native scan counters. The driver lends measurements with their original availability.

pub(crate) mod readings;

use std::collections::{BTreeMap, HashMap};

use crate::{
    activity::wait_category,
    innodb_transactions::{
        gaps::{self, ListGap},
        lists::{self, InnodbLists, TRANSACTIONS},
        waits_for_a_row,
    },
    instance::PROCESS_WIDE,
    operations::measured_metadata_locks,
    reads::{Flavor, NativeEvidenceRow, ScanRow},
    server_clock,
};
use culprit_check_kit::settings::digests_begin_with_the_server;
use culprit_model::{
    ClientName, MetricKey, Result, ServerInfo, SignalScope,
    i18n::{MessageValue, ReportText},
    message,
    native_counters::{NativeCounterSet, counter_number},
    resources::{CleanupHolder, OpenTransaction, Pressure, Signal, SignalUnit, TransactionActivity, signal_id},
    t,
    waits::WaitSample,
    workload::Workload,
};

pub const PICOS_PER_MS: f64 = 1e9;

/// performance_schema doesn't say since when it counts the waits for definitions. Whoever empties it empties the
/// statements with it, so they show whether it counts since the server started.
pub(crate) fn date_metadata_locks(pressure: &mut Pressure, server: &ServerInfo, workload: Option<&Workload>) {
    let since_start = digests_begin_with_the_server(server, workload).unwrap_or(false);
    let hours = pressure.uptime_hours.filter(|_| since_start);
    if let Some(waited) = pressure.signal_mut(&MetricKey::from_static(signal_id::METADATA_LOCK_TIME)) {
        *waited = waited.clone().counted_for(hours);
    }
}

pub const WAIT_TOTALS_SQL: &str = concat!(
    "SELECT EVENT_NAME AS event, COUNT_STAR AS tasks, SUM_TIMER_WAIT AS wait_ps
   FROM performance_schema.events_waits_summary_global_by_event_name
  WHERE (SUM_TIMER_WAIT > 0 OR EVENT_NAME = ",
    measured_metadata_locks!(),
    ") AND EVENT_NAME NOT IN ('idle', 'wait/io/table/sql/handler')"
);

pub const STATUS_NAMES: &[&str] = &[
    "Uptime",
    crate::operations::FLUSH_AGE,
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

/// Bind the time that `MAX_USED_CONNECTIONS_TIME_SQL` showed. MySQL shows it in the zone of the session, MariaDB by the
/// server's own clock.
pub fn peak_age_sql(flavor: Flavor) -> String {
    let age = match flavor {
        Flavor::Mysql => "TIMESTAMPDIFF(SECOND,p.at,UTC_TIMESTAMP())".to_owned(),
        Flavor::Mariadb => server_clock::age("SECOND", "p.at"),
    };
    format!("SELECT {age} AS ago FROM (SELECT CAST(? AS DATETIME) AS at) p")
}

pub const OWN_SESSIONS_NAMED_SQL: &str =
    "SELECT COUNT(DISTINCT PROCESSLIST_ID) AS n FROM performance_schema.session_connect_attrs
                  WHERE ATTR_NAME = 'program_name' AND ATTR_VALUE = 'culprit'";

pub const OWN_SESSIONS_TAGGED_SQL: &str =
    "SELECT COUNT(*) AS n FROM information_schema.PROCESSLIST WHERE ID = CONNECTION_ID() OR INFO LIKE ?";

/// Bind `(grantee, own_statements)`.
pub fn running_statements_sql() -> String {
    format!(
        "SELECT {PROCESS_WIDE}, (SELECT COUNT(*) FROM information_schema.PROCESSLIST
                WHERE ID <> CONNECTION_ID() AND COMMAND NOT IN ('Sleep', 'Daemon', 'Binlog Dump', 'Binlog Dump GTID')
                  AND USER <> 'system user' AND (INFO IS NULL OR INFO NOT LIKE ?)) AS n"
    )
}

pub const MAX_CONNECTIONS_SQL: &str = "SELECT @@max_connections AS max";

pub const TRX_HISTORY_LEN_SQL: &str =
    "SELECT `COUNT` AS n FROM information_schema.INNODB_METRICS WHERE NAME = 'trx_rseg_history_len'";

/// What each busy session is doing, from the process list: the state text and whether InnoDB has it waiting for a lock.
pub fn sessions_sample_sql(lists: InnodbLists) -> String {
    format!(
        "SELECT p.STATE AS state, trx.trx_state AS trx_state, {waits}
           FROM information_schema.PROCESSLIST p
           {transactions}
          WHERE p.ID <> CONNECTION_ID() AND p.COMMAND NOT IN ('Sleep', 'Daemon', 'Binlog Dump', 'Binlog Dump GTID')
            AND p.USER <> 'system user' AND (p.INFO IS NULL OR p.INFO NOT LIKE '%/* culprit */%')",
        waits = gaps::waits_now_and_listed(lists),
        transactions = crate::innodb_transactions::join("p.ID", lists),
    )
}

/// Whether the server was told to do without the list of those who wait for a row.
pub fn left_out(rows: &[impl NativeEvidenceRow]) -> Result<bool> {
    let gap = rows.first().map(ListGap::of).transpose()?.flatten();
    Ok(matches!(gap, Some(ListGap::LeftOut { .. })))
}

pub const NOW_SQL: &str = "SELECT DATE_FORMAT(UTC_TIMESTAMP(), '%Y-%m-%dT%H:%i:%sZ') AS now";
pub const PERFORMANCE_SCHEMA_SQL: &str = "SELECT @@performance_schema AS ps";

/// An event whose time can't be read isn't one that nobody waited for.
pub fn decode_wait_totals(rows: &[impl ScanRow]) -> HashMap<String, (f64, f64)> {
    let total = |row: &_| {
        let milliseconds = ScanRow::number(row, "wait_ps")? / PICOS_PER_MS;
        Some((ScanRow::string(row, "event"), (milliseconds, ScanRow::number(row, "tasks").unwrap_or(0.0))))
    };
    rows.iter().filter_map(total).collect()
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

/// Without an age it can't be told whether the transaction is a problem, so the read has no answer.
pub fn decode_oldest_transaction(row: &impl ScanRow) -> Result<OpenTransaction> {
    Ok(OpenTransaction {
        session: row.string("session"),
        seconds: row.number("seconds").ok_or_else(crate::invalid)?,
        program: row.text("program").filter(|s| !s.is_empty()).map(ClientName::from),
        activity: if row.text("command").as_deref() == Some("Sleep") {
            TransactionActivity::IdleInTransaction
        } else {
            TransactionActivity::Running
        },
        holder: CleanupHolder::Session,
        wrote: row.number("modified").map(|m| m > 0.0),
        database: row.text("db").filter(|d| !d.is_empty()),
        ..OpenTransaction::default()
    })
}

/// The oldest of the saved transactions that surely keep a read view, and so hold InnoDB's purge back (`oldest_sql`).
/// A READ COMMITTED transaction keeps one only while a statement runs, and the saved row doesn't say whether one did.
pub fn oldest_saved_transaction<'a>(rows: impl Iterator<Item = &'a NativeCounterSet>) -> Option<OpenTransaction> {
    rows.filter_map(|row| {
        let isolation = row.properties.get("isolation_level")?;
        if !matches!(isolation.replace('-', " ").to_ascii_uppercase().as_str(), "REPEATABLE READ" | "SERIALIZABLE") {
            return None;
        }
        Some(OpenTransaction {
            session: row.properties.get("session_id")?.clone(),
            seconds: counter_number(row, "age_ms")? / 1000.0,
            activity: TransactionActivity::Reported,
            holder: CleanupHolder::Session,
            wrote: counter_number(row, "rows_modified").map(|rows| rows > 0.0),
            ..OpenTransaction::default()
        })
    })
    .max_by(|a, b| a.seconds.total_cmp(&b.seconds))
}

/// The shared category for a process-list state (`Waiting for table metadata lock`, `Sending to client`, …).
pub fn state_category(state: &str, lock_wait: bool) -> &'static str {
    let s = state.to_ascii_lowercase();
    if crate::activity::waiting_on_lock(Some(state), lock_wait).is_some() || s.contains("lock") {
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

/// What a busy session is doing, with its category: from its process-list state, and whether InnoDB has it waiting for a
/// row lock.
pub fn observation(state: Option<String>, trx_state: Option<String>) -> (&'static str, String) {
    // Decided on the server's own words; a session without a state is executing.
    let state = state.filter(|s| !s.is_empty());
    let lock_wait = waits_for_a_row(trx_state.as_deref());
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
    /// Whether so many waited for a row that the server was told to do without the list that says who they are.
    pub left_out: bool,
    /// Whether performance_schema is on. `None` when that couldn't be read.
    pub instruments_on: Option<bool>,
    pub first: Option<HashMap<String, (f64, f64)>>,
    pub second: Option<HashMap<String, (f64, f64)>>,
    /// Global status at both ends. `None` when it couldn't be read.
    pub status_before: Option<HashMap<String, f64>>,
    pub status_after: Option<HashMap<String, f64>>,
}

impl Sampled {
    pub fn summary(self) -> WaitSample<WaitReading> {
        let Sampled {
            taken_at,
            seconds,
            elapsed,
            ticks,
            observed,
            left_out,
            instruments_on,
            first,
            second,
            status_before,
            status_after,
        } = self;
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
        let mut notes: Vec<ReportText> = vec![message!("provider.mysql.wait_sample.whole_server").into()];
        let span = message!("common.duration.s", n = MessageValue::Digits(seconds.to_string()));
        let (categories, method) = if instrumented.iter().filter_map(|c| c.measured_wait_ms()).sum::<f64>() > 0.0 {
            (instrumented, message!("provider.mysql.wait_sample.method.instruments", span = span))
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
            let why = match (instruments_on, &first, &second) {
                (Some(false), ..) => message!("provider.mysql.wait_sample.performance_schema_off"),
                (_, Some(_), Some(_)) => message!("provider.mysql.wait_sample.no_instrument_recorded"),
                _ => message!("provider.mysql.wait_sample.instruments_unread"),
            };
            notes.push(why.into());
            if left_out {
                notes.push(lists::left_out().message_source().into());
            }
            (sampled, message!("provider.mysql.wait_sample.method.process_list", span = span))
        };
        let total_ms: f64 = categories.iter().filter_map(|c| c.measured_wait_ms()).sum();
        if status_before.is_none() || status_after.is_none() {
            notes.push(message!("provider.mysql.wait_sample.status_unread").into());
        }
        let delta = |k: &str| {
            let d = status_after.as_ref()?.get(k)? - status_before.as_ref()?.get(k)?;
            (d >= 0.0).then_some(d)
        };
        let rate = |k: &str| delta(k).map(|d| d / elapsed);
        let mut signals = Vec::new();
        if let Some(q) = rate("Questions") {
            signals.push(Signal::new(
                signal_id::QUESTIONS,
                culprit_model::message!("provider.mysql.signal.statements"),
                q,
                SignalUnit::PerSecond,
                SignalScope::Sampled,
            ));
        }
        if let Some(w) = delta("Innodb_row_lock_waits") {
            signals.push(Signal::new(
                signal_id::ROW_LOCK_WAITS,
                culprit_model::message!("provider.mysql.signal.row_lock_waits_sampled"),
                w,
                SignalUnit::Count,
                SignalScope::Sampled,
            ));
        }
        if total_ms == 0.0 {
            notes.push(message!("provider.mysql.wait_sample.nothing_seen").into());
        }
        WaitSample {
            engine: crate::ID,
            taken_at,
            seconds: elapsed,
            method: method.into(),
            total_ms,
            categories,
            signals,
            active_sessions: Some(busy / samples),
            notes,
        }
    }
}

/// The oldest transaction that holds InnoDB's purge back, with the connecting program's name when performance_schema
/// has it. Purge is the whole server's, so a transaction in any database counts; what holds it is a read view, which a
/// REPEATABLE READ or SERIALIZABLE transaction keeps until it ends and a READ COMMITTED one only while a statement
/// runs. A READ COMMITTED transaction sitting idle holds no read view, so it isn't the one.
///
/// Both joined lists are read once. With 3,000 open transactions it took 122 to 762 ms while it joined the tables
/// themselves, and takes 8 to 10 ms this way.
///
/// InnoDB gives the start in whole seconds. Of several that began in the same one, each scan names the same session.
pub fn oldest_sql(lists: InnodbLists, with_program: bool) -> String {
    let (column, join) = match with_program {
        true => (
            "a.ATTR_VALUE AS program",
            "LEFT JOIN (SELECT PROCESSLIST_ID, ATTR_VALUE FROM performance_schema.session_connect_attrs
                       WHERE ATTR_NAME = 'program_name' LIMIT 100000) a ON a.PROCESSLIST_ID = t.trx_mysql_thread_id",
        ),
        false => ("NULL AS program", ""),
    };
    let columns = "trx_id, trx_mysql_thread_id, trx_started, trx_rows_modified, trx_isolation_level";
    let transactions = format!("({} LIMIT 100000) t", lists.select(columns, TRANSACTIONS, None));
    let (from, only) = lists.told(
        &transactions,
        "t.trx_id",
        "t.trx_mysql_thread_id <> CONNECTION_ID()
            AND (t.trx_isolation_level IN ('REPEATABLE READ', 'SERIALIZABLE') OR p.COMMAND <> 'Sleep')",
    );
    format!(
        "SELECT CAST(t.trx_mysql_thread_id AS CHAR) AS session, {age} AS seconds,
                p.COMMAND AS command, p.DB AS db, t.trx_rows_modified AS modified, {column}{waiting}
           FROM {from}
           LEFT JOIN (SELECT ID, COMMAND, DB FROM information_schema.PROCESSLIST LIMIT 100000) p
                  ON p.ID = t.trx_mysql_thread_id
           {join}
          WHERE {only}
          ORDER BY t.trx_started, t.trx_mysql_thread_id LIMIT 1",
        age = crate::server_clock::age("SECOND", "t.trx_started"),
        waiting = lists.waiting_column()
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
    use super::readings::{ConnectionLimit, PressureReadings};
    use super::*;
    use crate::{
        operations::FLUSH_AGE,
        reads::session::{Rec, Value},
    };
    use culprit_check_kit::test_support::ScanFixture;
    use culprit_model::WorkloadKind;

    #[test]
    fn an_open_transaction_of_unknown_age_is_no_answer_and_never_a_new_one() {
        let row = |seconds| Rec::from_values(vec![("session", Value::from("42")), ("seconds", seconds)]);
        assert_eq!(decode_oldest_transaction(&row(Value::Int(7_200))).unwrap().seconds, 7_200.0);
        assert!(decode_oldest_transaction(&row(Value::Null)).is_err());
    }

    /// One saved row with these measurements.
    fn saved(id: &str, counters: &[(&str, u64)], properties: &[(&str, &str)]) -> NativeCounterSet {
        use culprit_model::{MeasurementScope, NativeIdentity, native_counters::CounterUnit};
        let scope = MeasurementScope::Server;
        let gauge = |&(name, value): &(&str, u64)| {
            culprit_model::native_counters::NativeCounterSample::gauge(name, value, CounterUnit::Count, scope, id, name)
        };
        NativeCounterSet {
            identity: NativeIdentity::new(id),
            scope,
            counters: counters.iter().map(gauge).collect(),
            properties: properties.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect(),
            ratios: vec![],
            ratio_gaps: vec![],
        }
    }

    #[test]
    fn the_oldest_saved_transaction_that_surely_keeps_a_read_view_is_the_holder() {
        let transaction = |session: &str, isolation: &str, age_ms| {
            saved(session, &[("age_ms", age_ms)], &[("session_id", session), ("isolation_level", isolation)])
        };
        let rows = [
            transaction("1", "READ COMMITTED", 9_000_000),
            transaction("2", "REPEATABLE READ", 60_000),
            transaction("3", "repeatable-read", 7_200_000),
            transaction("4", "SERIALIZABLE", 7_199_000),
            saved("5", &[], &[("session_id", "5"), ("isolation_level", "SERIALIZABLE")]),
            saved("6", &[("age_ms", 9_000_000)], &[("isolation_level", "SERIALIZABLE")]),
        ];
        let oldest = oldest_saved_transaction(rows.iter()).unwrap();
        assert_eq!((oldest.session.as_str(), oldest.seconds, oldest.wrote), ("3", 7_200.0, None));
        assert!(oldest_saved_transaction(rows[..1].iter()).is_none());

        for (rows_modified, wrote) in [(0, false), (1, true)] {
            let row = saved(
                "7",
                &[("age_ms", 1), ("rows_modified", rows_modified)],
                &[("session_id", "7"), ("isolation_level", "SERIALIZABLE")],
            );
            assert_eq!(oldest_saved_transaction([&row].into_iter()).unwrap().wrote, Some(wrote));
        }
    }

    #[test]
    fn a_saved_status_gives_the_average_lock_wait_that_the_server_would_give() {
        let status = |name: &str, value| saved(name, &[(name, value)], &[]);
        let average = |time, waits| {
            let rows = [status("Innodb_row_lock_time", time), status("Innodb_row_lock_waits", waits)];
            let read = PressureReadings::from_saved(rows.iter(), std::iter::empty());
            read.status.unwrap().get("Innodb_row_lock_time_avg").copied()
        };
        assert_eq!(average(600, 4), Some(150.0));
        assert_eq!(average(0, 0), Some(0.0));

        let undo =
            saved(crate::operations::INNODB_HISTORY_LENGTH, &[(crate::operations::INNODB_HISTORY_LENGTH, 7)], &[]);
        let read = PressureReadings::from_saved(std::iter::empty(), [&undo].into_iter());
        assert_eq!(read.history_length, Some(7.0));
        assert!(read.status.is_none(), "no saved status is not a status without values");
    }

    /// Without it, MariaDB 11.8 named three sessions in six reads of the same transactions.
    #[test]
    fn of_transactions_that_began_in_the_same_second_every_scan_names_the_same_one() {
        for sql in [true, false].map(|with_program| oldest_sql(InnodbLists::Cheap, with_program)) {
            assert!(sql.ends_with("ORDER BY t.trx_started, t.trx_mysql_thread_id LIMIT 1"), "{sql}");
        }
    }

    fn map(pairs: &[(&str, f64)]) -> HashMap<String, f64> {
        pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    }

    /// Each signal's key, label and healthy range, as a person reads them.
    fn words(signals: &[Signal]) -> Vec<(String, String, Option<String>)> {
        signals.iter().map(|s| (s.key.clone(), s.label.clone(), s.healthy.as_ref().map(ToString::to_string))).collect()
    }

    #[test]
    fn a_process_list_count_survives_an_unavailable_global_status() {
        for observed in [0.0, 3.0] {
            let pressure =
                PressureReadings { running_statements: Some(observed), ..Default::default() }.into_pressure();
            let [running] = pressure.signals.as_slice() else { panic!("expected only the process list measurement") };
            assert_eq!(running.key, signal_id::THREADS_RUNNING);
            assert_eq!(running.value, observed);
            assert_eq!(running.scope, SignalScope::Now);
            assert_eq!(running.unit, SignalUnit::Count);
            assert_eq!(pressure.uptime_hours, None);
        }
    }

    #[test]
    fn only_a_missing_process_list_uses_the_thread_counter() {
        for (running_statements, threads, expected) in [(Some(0.0), 8.0, 0.0), (None, 8.0, 7.0), (None, 0.0, 0.0)] {
            let pressure = PressureReadings {
                running_statements,
                status: Some(map(&[("Threads_running", threads)])),
                ..Default::default()
            }
            .into_pressure();
            let [running] = pressure.signals.as_slice() else { panic!("expected exactly one running count") };
            assert_eq!(running.key, signal_id::THREADS_RUNNING);
            assert_eq!(running.value, expected);
        }
        assert!(PressureReadings::default().into_pressure().signals.is_empty());
    }

    #[test]
    fn disk_read_rate_does_not_require_a_buffer_pool_hit_ratio() {
        for requests in [None, Some(0.0)] {
            let mut counters = map(&[("Uptime", 60.0), ("Innodb_buffer_pool_reads", 120.0)]);
            if let Some(requests) = requests {
                counters.insert("Innodb_buffer_pool_read_requests".into(), requests);
            }
            let pressure = PressureReadings { status: Some(counters), ..Default::default() }.into_pressure();
            let [rate] = pressure.signals.as_slice() else { panic!("expected only measured disk reads per second") };
            assert_eq!(rate.key, signal_id::BUFFER_POOL_READS);
            assert_eq!(rate.unit, SignalUnit::PerSecond);
            assert_eq!(rate.value, 2.0);
        }
    }

    #[test]
    fn lock_waits_remain_counts_until_a_full_hour_is_observed() {
        for (uptime, unit, value) in [
            (None, SignalUnit::Count, 12.0),
            (Some(0.0), SignalUnit::Count, 12.0),
            (Some(3_599.0), SignalUnit::Count, 12.0),
            (Some(3_600.0), SignalUnit::PerHour, 12.0),
            (Some(7_200.0), SignalUnit::PerHour, 6.0),
        ] {
            let mut counters = map(&[("Innodb_row_lock_waits", 12.0)]);
            if let Some(seconds) = uptime {
                counters.insert("Uptime".into(), seconds);
            }
            let pressure = PressureReadings { status: Some(counters), ..Default::default() }.into_pressure();
            let [waits] = pressure.signals.as_slice() else { panic!("expected one lock measurement") };
            assert_eq!(waits.key, signal_id::ROW_LOCK_WAITS);
            assert_eq!(waits.unit, unit);
            assert_eq!(waits.value, value);
        }
    }

    /// FLUSH STATUS starts the busiest moment again. InnoDB's counters go on.
    #[test]
    fn each_number_says_for_how_long_the_server_has_counted_it() {
        let counted = |since_flush: Option<f64>| {
            let mut status = map(&[
                ("Uptime", 36_000.0),
                ("Innodb_row_lock_waits", 0.0),
                ("Innodb_row_lock_time", 0.0),
                ("Innodb_row_lock_time_avg", 0.0),
                ("Threads_connected", 1.0),
                ("Max_used_connections", 1.0),
            ]);
            status.extend(since_flush.map(|seconds| (FLUSH_AGE.to_string(), seconds)));
            let connections = Some(ConnectionLimit { max: 100.0, culprit_sessions: Some(1.0), peak_age_seconds: None });
            let readings = PressureReadings { status: Some(status), connections, ..Default::default() };
            let signals = readings.into_pressure().signals;
            signals.into_iter().map(|signal| (signal.key, signal.counted_hours)).collect::<Vec<_>>()
        };
        let expected = |peak| {
            [
                (signal_id::ROW_LOCK_WAITS, Some(10.0)),
                (signal_id::ROW_LOCK_TIME, Some(10.0)),
                (signal_id::ROW_LOCK_AVG, Some(10.0)),
                (signal_id::CONNECTIONS, None),
                (signal_id::MAX_USED_CONNECTIONS, peak),
            ]
            .map(|(key, hours)| (key.to_string(), hours))
        };
        assert_eq!(counted(Some(1_800.0)), expected(Some(0.5)));
        assert_eq!(counted(None), expected(None));
    }

    #[test]
    fn metadata_locks_count_since_the_start_only_if_the_statements_do() {
        let hours = |digests: Option<&str>| {
            let scan = ScanFixture::shipped(&culprit_mysql_portable::PROFILE).with_uptime().workload(|workload| {
                workload.kind = Some(WorkloadKind::PerformanceSchema);
                workload.window_start = digests.map(Into::into);
            });
            let scan = scan.admit();
            let fields = scan.base().fields();
            let status = Some(map(&[("Uptime", 864_000.0)]));
            let readings = PressureReadings { status, metadata_lock_ms: Some(0.0), ..Default::default() };
            let mut pressure = readings.into_pressure();
            date_metadata_locks(&mut pressure, &fields.server, fields.workload.as_ref());
            let [waited] = pressure.signals.as_slice() else { panic!("only the metadata locks were measured") };
            waited.counted_hours
        };
        assert_eq!(hours(Some(ScanFixture::WINDOW_START)), Some(240.0));
        assert_eq!(hours(Some("2026-10-05T12:00:00Z")), None, "somebody emptied performance_schema");
        assert_eq!(hours(None), None, "nobody knows since when it counts");
    }

    #[test]
    fn a_wait_whose_time_cannot_be_read_is_missing_and_not_zero() {
        use crate::operations::METADATA_LOCKS;
        let row = |time| Rec::from_values(vec![("event", Value::from(METADATA_LOCKS)), ("wait_ps", time)]);
        assert!(decode_wait_totals(&[row(Value::Null)]).is_empty());
        assert_eq!(decode_wait_totals(&[row(Value::UInt(0))]).get(METADATA_LOCKS), Some(&(0.0, 0.0)));
    }

    /// Without that row a healthy server would look like one that doesn't measure.
    #[test]
    fn both_reads_of_the_waits_have_the_metadata_locks_even_if_nobody_waited() {
        use crate::operations::{METADATA_LOCKS, WAITS_QUERY};
        for query in [WAITS_QUERY, WAIT_TOTALS_SQL] {
            assert!(query.contains(&format!("NAME='{METADATA_LOCKS}' AND ENABLED='YES' AND TIMED='YES'")), "{query}");
        }
    }

    /// A server that doesn't measure the waits for definitions says nothing about them, and neither does the first hour.
    #[test]
    fn metadata_locks_are_healthy_below_a_minute_an_hour_and_unknown_without_a_measurement() {
        use culprit_model::resources::SignalStatus;
        let status = |waited: Option<f64>, seconds| {
            let status = Some(map(&[("Uptime", seconds)]));
            let pressure = PressureReadings { status, metadata_lock_ms: waited, ..Default::default() }.into_pressure();
            pressure.signals.first().map(|signal| (signal.key.clone(), signal.value, signal.status))
        };
        let measured = |value, status| Some((signal_id::METADATA_LOCK_TIME.to_string(), value, status));
        assert_eq!(status(Some(0.0), 7_200.0), measured(0.0, SignalStatus::Good));
        assert_eq!(status(Some(119_998.0), 7_200.0), measured(59_999.0, SignalStatus::Good));
        assert_eq!(status(Some(120_000.0), 7_200.0), measured(60_000.0, SignalStatus::Watch));
        assert_eq!(status(Some(7_200_000.0), 7_200.0), measured(3_600_000.0, SignalStatus::Watch));
        assert_eq!(status(Some(120_000.0), 3_599.0), None);
        assert_eq!(status(None, 7_200.0), None);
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
        let p = PressureReadings {
            status: Some(status),
            running_statements: Some(2.0),
            connections: Some(ConnectionLimit {
                max: 151.0,
                culprit_sessions: Some(2.0),
                peak_age_seconds: Some(600.0),
            }),
            history_length: Some(1_200.0),
            oldest_transaction: Some(OpenTransaction {
                session: "42".into(),
                seconds: 90.0,
                ..OpenTransaction::default()
            }),
            metadata_lock_ms: Some(600.0),
        }
        .into_pressure();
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
                (
                    "metadata-lock-time".into(),
                    "Waiting for metadata locks, in an average hour".into(),
                    healthy("under a minute an hour is healthy")
                ),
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
        let early = PressureReadings {
            status: Some(map(&[("Uptime", 600.0), ("Innodb_row_lock_waits", 4.0)])),
            ..PressureReadings::default()
        }
        .into_pressure();
        assert_eq!(words(&early.signals), [("row-lock-waits".into(), "Row-lock waits since start".into(), None)]);
    }

    #[test]
    fn saved_history_threshold_follows_the_reader_language() {
        let pressure = PressureReadings { history_length: Some(0.0), ..Default::default() }.into_pressure();
        let saved = serde_json::to_value(&pressure.signals[0]).unwrap();
        let mut signal: Signal = serde_json::from_value(saved).unwrap();
        culprit_model::i18n::scope("de", || {
            signal.render_messages();
            assert_eq!(
                signal.healthy,
                Some(culprit_model::message!("provider.mysql.signal.history_length.healthy").into())
            );
            assert_eq!(signal.value, 0.0);
        });
    }

    #[test]
    fn process_list_states_fold_into_categories() {
        assert_eq!(state_category("Waiting for table metadata lock", false), "Lock");
        assert_eq!(state_category("Waiting for table flush", false), "Lock");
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
        let sampled = |instruments_on: Option<bool>,
                       first: Option<HashMap<String, (f64, f64)>>,
                       second: Option<HashMap<String, (f64, f64)>>,
                       observed: BTreeMap<(&'static str, String), f64>| {
            Sampled {
                taken_at: "2026-11-08T10:00:00Z".into(),
                seconds: 5,
                elapsed: 6.0,
                ticks: 6,
                observed,
                left_out: false,
                instruments_on,
                first,
                second,
                status_before: Some(map(&[("Questions", 100.0), ("Innodb_row_lock_waits", 1.0)])),
                status_after: Some(map(&[("Questions", 160.0), ("Innodb_row_lock_waits", 4.0)])),
            }
            .summary()
        };
        let timed = sampled(
            Some(true),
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
        let untimed = sampled(Some(true), Some(HashMap::new()), Some(HashMap::new()), observed.clone());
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
        for (instruments_on, second) in [(None, None), (Some(true), None)] {
            let unread = sampled(instruments_on, instruments_on.map(|_| HashMap::new()), second, observed.clone());
            assert_eq!(
                unread.notes,
                [
                    whole_server,
                    "performance_schema's wait totals couldn't be read, so these come from sampling what each busy \
                     session was doing once a second."
                ]
            );
        }
        let off = sampled(Some(false), None, None, BTreeMap::new());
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
    #[test]
    fn a_sample_during_a_long_queue_says_that_it_does_not_know_who_waits_for_a_row() {
        let look = |now: u64, listed: Value| {
            left_out(&[Rec::from_values(vec![("row_waits_now", now.into()), ("row_waits_listed", listed)])]).unwrap()
        };
        assert!(look(1_000, Value::Null) && !look(1_000, 1_000u64.into()) && !look(0, 0u64.into()));
        assert!(!left_out(&Vec::<Rec>::new()).unwrap(), "nobody was busy");
        let sample = Sampled {
            taken_at: "2026-11-08T10:00:00Z".into(),
            seconds: 5,
            elapsed: 6.0,
            ticks: 6,
            observed: [(("Running", "updating".to_string()), 900.0)].into(),
            left_out: true,
            instruments_on: Some(false),
            first: None,
            second: None,
            status_before: Some(HashMap::new()),
            status_after: Some(HashMap::new()),
        };
        let notes = sample.summary().notes;
        assert!(notes.contains(&lists::left_out().message_source().into()), "{notes:?}");
    }
}
