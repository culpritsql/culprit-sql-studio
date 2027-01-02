//! PostgreSQL pressure keeps each original read alongside the shared measurements it supports.
use std::collections::BTreeMap;

use crate::{
    connection_outcomes::{DatabaseOutcomes, database_profile},
    family::{iso_seconds, session::IS_HIDDEN},
    maintenance::Checkpoints,
    replication::ReplicationRead,
    retention::{CleanupHorizon, RetentionSnapshot, read as cleanup_read},
    row_helpers::{invalid, number, opt_text},
};
use culprit_model::{
    CountedFrom, Counter, CounterStart, Coverage, Result, Source, SourceState, UtcInstant,
    counter_rates::AdmittedCounterRate,
    i18n::Message,
    message,
    native_counters::NativeCounterSet,
    resources::{CleanupHolder, Signal, SignalThresholds, SignalUnit, signal_id},
    t,
    waits::{SignalScope, WaitClass, WaitSample, WaitStat, compare_wait_duration},
};
use culprit_protocol::{CollectionStop, NativeRow};

#[derive(Default)]
pub struct ScanPressure {
    pub base: culprit_model::resources::Pressure,
    pub native: PressureReads,
}

#[derive(Default)]
pub struct PressureReads {
    pub connection_outcomes: Option<DatabaseOutcomes>,
    pub replication: Option<ReplicationRead>,
    pub retention: Option<RetentionSnapshot>,
    pub resource_counters: Option<Vec<NativeCounterSet>>,
}

pub fn connections_sql() -> String {
    format!(
        "SELECT count(*) FILTER (WHERE backend_type = 'client backend' AND application_name IS DISTINCT FROM 'culprit') AS used,
        current_setting('max_connections')::float8 - current_setting('superuser_reserved_connections')::float8 AS max,
        count(*) FILTER (WHERE {IS_HIDDEN}) AS hidden
   FROM pg_stat_activity"
    )
}

pub const SAMPLE_COMMITS_SQL: &str =
    "SELECT xact_commit + xact_rollback AS commits FROM pg_stat_database WHERE datname = current_database()";

/// The sessions that the server hides from this login have a row of their own.
pub fn sample_waits_sql() -> String {
    format!(
        "SELECT wait_event_type AS type, wait_event AS event, {IS_HIDDEN} AS hidden, count(*) AS n
   FROM pg_stat_activity
  WHERE (state = 'active' AND backend_type = 'client backend' OR {IS_HIDDEN}) AND pid <> pg_backend_pid()
    AND datname = current_database() AND application_name IS DISTINCT FROM 'culprit'
  GROUP BY 1, 2, 3"
    )
}

pub fn sample_now_sql() -> String {
    format!("SELECT {} AS now", iso_seconds("now()"))
}

/// pg_stat_statements I/O time columns per version (milliseconds; zero unless track_io_timing is on).
pub fn statements_io_column(version_num: u32) -> &'static str {
    if version_num >= 170_000 {
        "(shared_blk_read_time + shared_blk_write_time + local_blk_read_time + local_blk_write_time + temp_blk_read_time + temp_blk_write_time)"
    } else if version_num >= 150_000 {
        "(blk_read_time + blk_write_time + temp_blk_read_time + temp_blk_write_time)"
    } else {
        "(blk_read_time + blk_write_time)"
    }
}

impl ScanPressure {
    /// Adds the totals of the database, which began to count at `start` at the earliest.
    pub fn record_database(&mut self, start: Option<&CountedFrom>) {
        let Some(read) = &mut self.native.connection_outcomes else { return };
        read.keep_reset_at(start.map(|from| &from.at));
        self.base.signals.splice(0..0, database_signals(read, start));
    }
}

/// The totals of this database. A rate needs their start. The reset that the database names isn't it if somebody reset a
/// single table: that moves the reset, and leaves these totals.
fn database_signals(read: &DatabaseOutcomes, start: Option<&CountedFrom>) -> Vec<Signal> {
    let Some(row) = read.observation.as_ref() else { return Vec::new() };
    let counters = &row.counters.counters;
    let value = |key: &str| Some(counters.iter().find(|counter| counter.key == key)?.value.rounded());
    let hours = database_profile(row)
        .and_then(|profile| profile.observed_at(&row.counters))
        .and_then(|at| start?.hours_until(at));
    let per_second = |total: f64| {
        hours.and_then(|hours| AdmittedCounterRate::new(total, hours * 3600.0)).map(AdmittedCounterRate::per_second)
    };
    let share = |part: f64, of: f64| (of > 0.0).then_some(part / of * 100.0);
    let total = |key: &str, label: Message, value: f64, unit: SignalUnit| Signal {
        counted_from: start.cloned(),
        ..Signal::new(key, label, value, unit, SignalScope::Cumulative)
    };
    let written = value("temp_bytes").map(|bytes| match (per_second(bytes), start.map(|from| from.proof)) {
        (Some(rate), _) => (rate * 3600.0, message!("provider.postgres.signal.temp_per_hour")),
        (None, Some(CounterStart::StatisticsReset)) => (bytes, message!("provider.postgres.signal.temp_since_reset")),
        (None, _) => (bytes, message!("provider.postgres.signal.temp_since_began")),
    });
    let hits = value("blks_hit").zip(value("blks_read")).and_then(|(hit, missed)| share(hit, hit + missed));
    let (commits, rollbacks) = (value("xact_commit"), value("xact_rollback"));
    let rolled_back = commits.zip(rollbacks).and_then(|(commits, back)| share(back, commits + back));
    let sessions = value("sessions");
    let lost = sessions.zip(value("sessions_abandoned")).and_then(|(sessions, lost)| share(lost, sessions));
    [
        hits.map(|hits| {
            total(signal_id::CACHE_HIT, message!("provider.postgres.signal.cache_hit"), hits, SignalUnit::Percent)
        }),
        written.map(|(bytes, label)| total(signal_id::TEMP_BYTES, label, bytes, SignalUnit::Bytes)),
        commits
            .and_then(per_second)
            .map(|rate| total("commits", message!("provider.postgres.signal.commits"), rate, SignalUnit::PerSecond)),
        rolled_back.map(|share| {
            total("rollbacks", message!("provider.postgres.signal.rollbacks"), share, SignalUnit::Percent)
        }),
        value("deadlocks").map(|deadlocks| {
            total("deadlocks", message!("provider.postgres.signal.deadlocks"), deadlocks, SignalUnit::Count)
        }),
        sessions.and_then(per_second).map(|rate| {
            let label = message!("provider.postgres.signal.new_connections");
            total(signal_id::NEW_CONNECTIONS, label, rate, SignalUnit::PerSecond)
        }),
        lost.map(|share| {
            let label = message!("view.connection_outcomes.metric.sessions_lost_client");
            total(signal_id::SESSIONS_ABANDONED, label, share, SignalUnit::Percent)
        }),
    ]
    .into_iter()
    .flatten()
    .collect()
}

pub fn checkpoint_counts(row: &impl NativeRow) -> Result<Checkpoints> {
    let count = |alias| row.value(alias).ok_or_else(invalid)?.map(Counter::parse).transpose();
    Ok(Checkpoints {
        timed: count("timed")?,
        requested: count("requested")?,
        reset: opt_text(row, "stats_reset").as_deref().map(UtcInstant::parse).transpose()?,
    })
}

/// The view was reset then, or began to count. Nothing else moves this moment.
fn since_reset(reset: &UtcInstant) -> CountedFrom {
    CountedFrom { at: reset.clone(), proof: CounterStart::StatisticsReset }
}

pub fn push_checkpoint_signals(counts: &Checkpoints, taken_at: &str, p: &mut ScanPressure) {
    let since = counts.reset.as_ref().map(since_reset);
    if let (Some(timed), Some(requested)) = (counts.timed, counts.requested) {
        let (timed, requested) = (timed.get() as f64, requested.get() as f64);
        if timed + requested > 0.0 {
            p.base.signals.push(
                Signal::new(
                    signal_id::CHECKPOINTS,
                    culprit_model::message!("provider.postgres.signal.checkpoints"),
                    timed + requested,
                    SignalUnit::Count,
                    SignalScope::SinceStartup,
                )
                .counted_since(since.clone(), taken_at),
            );
            p.base.signals.push(
                Signal::new(
                    signal_id::CHECKPOINTS_REQUESTED,
                    culprit_model::message!("provider.postgres.signal.checkpoints_requested"),
                    requested / (timed + requested) * 100.0,
                    SignalUnit::Percent,
                    SignalScope::SinceStartup,
                )
                .graded(
                    culprit_model::message!("provider.postgres.signal.checkpoints_requested_healthy"),
                    SignalThresholds::AtLeast { watch: 10.0, bad: 30.0 },
                )
                .counted_since(since, taken_at),
            );
        }
    }
}

pub fn push_wal_buffers_full_signal(row: &impl NativeRow, taken_at: &str, p: &mut ScanPressure) {
    if let Some(full) = number(row, "wal_buffers_full").filter(|n| *n > 0.0) {
        let reset = opt_text(row, "stats_reset").and_then(|at| UtcInstant::parse(&at).ok());
        p.base.signals.push(
            Signal::new(
                signal_id::WAL_BUFFERS_FULL,
                culprit_model::message!("provider.postgres.signal.wal_buffers_full"),
                full,
                SignalUnit::Count,
                SignalScope::SinceStartup,
            )
            .counted_since(reset.as_ref().map(since_reset), taken_at),
        );
    }
}

pub fn push_connections_signal(row: &impl NativeRow, p: &mut ScanPressure) {
    if let (Some(used), Some(max)) = (number(row, "used"), number(row, "max").filter(|m| *m > 0.0)) {
        p.base.signals.push(
            Signal::new(
                signal_id::CONNECTIONS,
                culprit_model::message!("provider.postgres.signal.connections"),
                used / max * 100.0,
                SignalUnit::Percent,
                SignalScope::Now,
            )
            .graded(
                culprit_model::message!("provider.postgres.signal.connections_healthy"),
                SignalThresholds::AtLeast { watch: 80.0, bad: 90.0 },
            ),
        );
    }
}

pub fn project_cleanup(p: &mut ScanPressure, retention: RetentionSnapshot) {
    let data = retention.oldest_observed(CleanupHorizon::Data);
    let catalog = retention.oldest_observed(CleanupHorizon::Catalog);
    let selected = data
        .first()
        .map(|holder| (*holder, CleanupHorizon::Data, data.len()))
        .or_else(|| catalog.first().map(|holder| (*holder, CleanupHorizon::Catalog, catalog.len())));
    if let Some((holder, horizon, tied)) = selected {
        // Display-only unknown ages never become measured zero seconds or a graded global oldest.
        if holder.holder != CleanupHolder::ReplicationSlot
            && retention.is_horizon_complete(horizon)
            && tied == 1
            && holder.scope == culprit_model::MeasurementScope::Database
            && let Some(seconds) = holder.age_seconds
        {
            p.base.signals.push(
                Signal::new(
                    signal_id::OLDEST_TRANSACTION,
                    culprit_model::message!("provider.postgres.signal.oldest_transaction"),
                    seconds,
                    SignalUnit::Seconds,
                    SignalScope::Now,
                )
                .graded(
                    culprit_model::message!("provider.postgres.signal.oldest_transaction_healthy"),
                    SignalThresholds::AtLeast { watch: 600.0, bad: 1800.0 },
                ),
            );
        }
        // The old duration card cannot express an unknown session age. The typed retainer stays available.
        if holder.holder == CleanupHolder::ReplicationSlot || holder.age_seconds.is_some() {
            p.base.oldest_transaction = Some(holder.display(horizon));
        }
    }
    p.native.retention = Some(retention);
}

pub fn cleanup_coverage(
    coverage: &mut Coverage,
    source: &Source,
    native_source: &str,
    standby: bool,
    reading: &cleanup_read::Reading,
) -> SourceState {
    let scope_complete = cleanup_read::scope_complete(native_source, standby);
    coverage.completed(source, reading.holders.len());
    if reading.truncated {
        coverage.partial(source, CollectionStop::RowLimit.error().message_source());
    }
    if !scope_complete {
        coverage.partial(source, culprit_model::message!("provider.postgres.cleanup.recovery_horizon"));
    }
    if reading.truncated || !scope_complete {
        SourceState::Partial
    } else if reading.holders.is_empty() {
        SourceState::Empty
    } else {
        SourceState::Collected
    }
}

/// The shared category for a PostgreSQL wait event. A session with no wait event is running on CPU.
pub fn wait_category(event_type: Option<&str>, event: Option<&str>) -> &'static str {
    let class = event_type.map_or(Some(WaitClass::Cpu), |kind| {
        crate::family::activity::wait_class(&format!("{kind}: {}", event.unwrap_or_default()))
    });
    class.unwrap_or(WaitClass::Other).category()
}

#[allow(clippy::too_many_arguments)]
pub fn assemble_wait_sample(
    taken_at: String,
    seconds: u32,
    elapsed: f64,
    before_commits: Option<f64>,
    after_commits: Option<f64>,
    observed: &BTreeMap<(String, String), f64>,
    samples: f64,
    busy: f64,
) -> WaitSample {
    let mut by_category: BTreeMap<&'static str, (f64, String, f64)> = BTreeMap::new();
    for ((event_type, event), n) in observed {
        let key = wait_category(Some(event_type.as_str()).filter(|t| !t.is_empty()), Some(event.as_str()));
        let entry = by_category.entry(key).or_default();
        entry.0 += n;
        if *n > entry.2 {
            entry.1 = if event_type.is_empty() {
                t!("provider.postgres.wait.running")
            } else {
                format!("{event_type}: {event}")
            };
            entry.2 = *n;
        }
    }
    let mut categories: Vec<WaitStat> = by_category
        .into_iter()
        .map(|(category, (n, top, _))| WaitStat {
            mechanism: None,
            category: WaitClass::from_recorded_category(category),
            wait_type: Some(top),
            wait_ms: Some(n / samples * elapsed * 1000.0),
            tasks: Some(n),
        })
        .collect();
    categories.sort_by(|a, b| compare_wait_duration(b.wait_ms, a.wait_ms));
    let mut signals = Vec::new();
    if let (Some(a), Some(b)) = (before_commits, after_commits) {
        signals.push(Signal::new(
            "commits",
            culprit_model::message!("provider.postgres.signal.transactions"),
            ((b - a) / elapsed).max(0.0),
            SignalUnit::PerSecond,
            SignalScope::Sampled,
        ));
    }
    let mut notes = Vec::new();
    if busy == 0.0 {
        notes.push(culprit_model::message!("provider.postgres.sample.idle").into());
    }
    WaitSample {
        engine: culprit_postgres_portable::ID,
        taken_at,
        seconds: elapsed,
        method: culprit_model::message!(
            "provider.postgres.sample.method",
            seconds = culprit_model::i18n::MessageValue::Digits(seconds.to_string())
        )
        .into(),
        total_ms: busy / samples * elapsed * 1000.0,
        categories,
        signals,
        active_sessions: Some(if samples > 0.0 { busy / samples } else { 0.0 }),
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::statement_io_waits;

    #[test]
    fn saved_checkpoint_threshold_requires_both_counters_and_follows_the_reader_language() {
        let mut pressure = ScanPressure::default();
        let reset = UtcInstant::parse("2026-10-10T06:00:00Z").ok();
        let mut counts = Checkpoints { timed: Some(Counter::new(4)), requested: None, reset: reset.clone() };
        push_checkpoint_signals(&counts, "2026-10-11T12:00:00Z", &mut pressure);
        assert!(pressure.base.signals.is_empty());

        counts.requested = Some(Counter::new(1));
        push_checkpoint_signals(&counts, "2026-10-11T12:00:00Z", &mut pressure);
        let requested =
            pressure.base.signals.iter().find(|signal| signal.key == signal_id::CHECKPOINTS_REQUESTED).unwrap();
        let mut signal: Signal = serde_json::from_value(serde_json::to_value(requested).unwrap()).unwrap();
        culprit_model::i18n::scope("fr", || {
            signal.render_messages();
            assert_eq!(
                signal.healthy,
                Some(culprit_model::message!("provider.postgres.signal.checkpoints_requested_healthy").into())
            );
            assert_eq!((signal.value, signal.counted_hours), (20.0, Some(30.0)));
            assert_eq!(signal.counted_from.map(|from| from.at), reset);
        });
    }

    #[test]
    fn events_fold_into_shared_categories() {
        assert_eq!(wait_category(None, None), "CPU");
        assert_eq!(wait_category(Some("IO"), Some("DataFileRead")), "IO");
        assert_eq!(wait_category(Some("IO"), Some("WalSync")), "Log");
        assert_eq!(wait_category(Some("LWLock"), Some("WALWrite")), "Log");
        assert_eq!(wait_category(Some("LWLock"), Some("BufferMapping")), "Latch");
        assert_eq!(wait_category(Some("Lock"), Some("transactionid")), "Lock");
        assert_eq!(wait_category(Some("Client"), Some("ClientWrite")), "Network");
        assert_eq!(wait_category(Some("IPC"), Some("ExecuteGather")), "Parallelism");
        assert_eq!(wait_category(Some("IPC"), Some("SyncRep")), "Other");
        assert_eq!(wait_category(Some("Timeout"), Some("PgSleep")), "Other");
    }

    #[test]
    fn io_columns_follow_the_version() {
        assert!(statements_io_column(170_000).contains("shared_blk_read_time"));
        assert!(statements_io_column(150_000).contains("temp_blk_read_time"));
        assert_eq!(statements_io_column(130_000), "(blk_read_time + blk_write_time)");
    }

    fn category_ms(waits: &[WaitStat], category: &str) -> f64 {
        waits
            .iter()
            .filter(|w| w.category.is_some_and(|kind| kind.category() == category))
            .filter_map(|wait| wait.wait_ms.filter(|ms| ms.is_finite() && *ms >= 0.0))
            .sum()
    }

    #[test]
    fn native_io_totals_do_not_invent_wal_cpu_lock_or_untimed_residuals() {
        let waits = statement_io_waits(750.6);
        assert_eq!(waits.len(), 1);
        assert_eq!(category_ms(&waits, "Log"), 0.0);
        assert_eq!(category_ms(&waits, "IO"), 750.6);
        assert_eq!(category_ms(&waits, "Other"), 0.0);
        assert_eq!(category_ms(&waits, "CPU"), 0.0);
        assert_eq!(category_ms(&waits, "Lock"), 0.0);
        assert!(waits.iter().all(|w| !w.wait_type.as_deref().unwrap_or_default().contains("WAL")));
    }

    #[test]
    fn parallel_io_totals_above_query_elapsed_are_preserved_without_clamping() {
        let waits = statement_io_waits(150.0);
        assert_eq!(waits.len(), 1);
        assert_eq!(waits[0].wait_ms, Some(150.0));
        assert!(waits[0].tasks.is_none());
    }

    #[test]
    fn unavailable_io_timing_never_becomes_a_fabricated_zero_or_residual() {
        for timing in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            assert!(statement_io_waits(timing).is_empty());
        }
    }

    #[test]
    fn native_statement_io_names_in_english() {
        let waits = statement_io_waits(40.0);
        let named: Vec<(&str, &str)> =
            waits.iter().map(|w| (w.category.unwrap().category(), w.wait_type.as_deref().unwrap())).collect();
        assert_eq!(named, [("IO", "data file reads and writes")]);
    }

    #[test]
    fn display_only_unknown_or_incomplete_retention_ages_never_become_graded_zeroes() {
        use crate::retention::*;
        use culprit_model::{
            MeasurementScope, NativeActivityIdentity, NativeIdentity,
            plan::PayloadUnavailable,
            resources::{CleanupHolder, TransactionActivity},
        };
        let holder = RetentionObservation {
            source: "pg_stat_activity".into(),
            identity: NativeIdentity::new("session-42"),
            observed_at: "2026-11-13T08:00:00Z".into(),
            scope: MeasurementScope::Database,
            holder: CleanupHolder::Session,
            name: "42".into(),
            horizons: vec![RetentionHorizon {
                protects: vec![CleanupHorizon::Data, CleanupHorizon::Catalog, CleanupHorizon::SharedCatalog],
                native_name: "backend_xmin".into(),
                native_value: "100".into(),
                transactions_behind: Some(Counter::new(10)),
            }],
            session: Some(NativeActivityIdentity { id: "42".into(), generation: "2026-11-13T07:00:00Z".into() }),
            unresolved_session_id: None,
            transaction: None,
            query: None,
            client: None,
            activity: TransactionActivity::Reported,
            native_state: None,
            age_seconds: None,
            database: Some("application".into()),
            code_ownership: PayloadUnavailable::NotCollected,
        };
        let original = RetentionSnapshot {
            coverage: RetentionCoverage {
                native_sources: vec!["pg_stat_activity".into()],
                qualified_horizons: vec![CleanupHorizon::Data, CleanupHorizon::Catalog],
            },
            holders: vec![holder],
            sources: vec![RetentionSourceCoverage { source: "pg_stat_activity".into(), state: SourceState::Collected }],
        };
        let mut pressure = ScanPressure::default();
        project_cleanup(&mut pressure, original.clone());
        assert!(
            pressure.base.oldest_transaction.is_none(),
            "the duration display cannot express an unknown native age"
        );
        assert_eq!(
            pressure.native.retention.as_ref().unwrap().holders.len(),
            1,
            "typed retainer context remains available"
        );
        assert!(pressure.base.signals.is_empty(), "display seconds=0 is not a native age measurement");
        let mut measured = original.clone();
        measured.holders[0].age_seconds = Some(7200.0);
        let mut pressure = ScanPressure::default();
        project_cleanup(&mut pressure, measured.clone());
        assert_eq!(pressure.base.signals[0].value, 7200.0);
        for state in [SourceState::Partial, SourceState::Unavailable] {
            let mut partial = measured.clone();
            partial.sources[0].state = state;
            let mut pressure = ScanPressure::default();
            project_cleanup(&mut pressure, partial);
            assert!(pressure.base.signals.is_empty(), "{state:?} cannot establish a graded oldest");
        }
        let mut tied = measured.clone();
        let mut second = tied.holders[0].clone();
        second.identity = NativeIdentity::new("session-43");
        second.name = "43".into();
        tied.holders.push(second);
        let mut pressure = ScanPressure::default();
        project_cleanup(&mut pressure, tied);
        assert!(pressure.base.signals.is_empty(), "ties cannot select an arbitrary measured oldest age");
        measured.holders[0].scope = MeasurementScope::Server;
        let mut pressure = ScanPressure::default();
        project_cleanup(&mut pressure, measured);
        assert!(pressure.base.signals.is_empty(), "shared feedback cannot become database-specific pressure");
    }
}
