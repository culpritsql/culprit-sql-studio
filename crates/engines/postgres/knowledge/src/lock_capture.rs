//! Describe the engine's lock recording settings without opening a connection.

use culprit_check_kit::lock_advice::LockHolder;
use culprit_model::{
    Profile, ServerInfo,
    catalog::Setting,
    i18n::{Message, MessageValue},
    message,
    native_counters::{NativeCounterSet, counter_number},
    plan::DeadlockReport,
    t,
};

pub fn log_next_waits(
    server: &ServerInfo,
    settings: &[Setting],
    slower_than: Option<f64>,
    profile: &Profile,
) -> LockHolder {
    let setting = |name: &str| settings.iter().find(|setting| setting.name.eq_ignore_ascii_case(name));
    let on = |name: &str| {
        setting(name).is_some_and(|setting| {
            matches!(setting.value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes")
        })
    };
    let deadlock = match setting("deadlock_timeout").map(|s| s.value.trim().to_string()) {
        Some(v) if v.parse::<f64>().is_ok() => t!("common.duration.ms", n = v),
        Some(v) => v,
        None => t!("support.lock_holder.postgres.deadlock_default"),
    };
    // A value for the setting, as PostgreSQL reads it (never translated): "2.5s", "800ms".
    let threshold = slower_than.map(|ms| if ms >= 1_000.0 { format!("{}s", ms / 1_000.0) } else { format!("{ms}ms") });
    use culprit_model::SettingValue;
    let mut changes = Vec::new();
    let already = on("log_lock_waits");
    if !already {
        changes.push((
            "log_lock_waits",
            SettingValue::static_fragment(culprit_postgres_portable::advice_fragments::SETTING_ON),
        ));
    }
    if let Some(t) = threshold.as_deref() {
        changes.push(("log_min_duration_statement", SettingValue::user(t)));
    }
    if changes.is_empty() {
        return LockHolder { lead: t!("support.lock_holder.postgres.on_already", deadlock = deadlock), sql: None };
    }
    let on = if already { "yes" } else { "no" };
    let logs = match threshold.as_deref() {
        Some(threshold) => {
            t!(
                "support.lock_holder.postgres.logs_slow",
                on = on,
                deadlock = deadlock,
                threshold = culprit_model::format::name(threshold)
            )
        }
        None => t!("support.lock_holder.postgres.logs", on = on, deadlock = deadlock),
    };
    let change = culprit_check_kit::settings::settings_change(server, &changes, profile);
    let lead = [t!("support.lock_holder.logged_instead"), change.how, logs].join(" ");
    LockHolder { lead, sql: change.sql }
}

/// The lock each waiting backend asked for. A row-lock wait is a wait on another transaction's id; the table comes from
/// the tuple lock the waiter holds (or queues on). An insert that waits for a transaction with the same key has no such
/// lock. It has one on each table that its transaction wrote, and nothing says which of several it waits in. So only a
/// transaction that wrote a single table has a name there. A partitioned table never counts, because its partition does.
pub const LOCK_WAITS_SQL: &str = "
SELECT w.pid::text AS session, w.mode, w.locktype,
       coalesce(rel.name, tup.name, mod.name) AS object
  FROM pg_locks w
  LEFT JOIN LATERAL (SELECT n.nspname || '.' || c.relname AS name FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                      WHERE c.oid = w.relation) rel ON true
  LEFT JOIN LATERAL (SELECT n.nspname || '.' || c.relname AS name FROM pg_locks t
                       JOIN pg_class c ON c.oid = t.relation JOIN pg_namespace n ON n.oid = c.relnamespace
                      WHERE t.pid = w.pid AND t.locktype = 'tuple' LIMIT 1) tup ON true
  LEFT JOIN LATERAL (SELECT min(n.nspname || '.' || c.relname) AS name FROM pg_locks t
                       JOIN pg_class c ON c.oid = t.relation JOIN pg_namespace n ON n.oid = c.relnamespace
                      WHERE w.locktype IN ('transactionid', 'spectoken')
                        AND t.pid = w.pid AND t.locktype = 'relation' AND t.mode = 'RowExclusiveLock' AND c.relkind = 'r'
                        AND n.nspname NOT IN ('pg_catalog', 'information_schema') HAVING count(*) = 1) mod ON true
 WHERE NOT w.granted AND w.pid <> pg_backend_pid()";

pub fn decode_lock_waits(
    rows: &[impl culprit_protocol::NativeRow],
) -> Vec<culprit_protocol::activity::LockWait<std::convert::Infallible>> {
    use crate::row_helpers::{opt_text, string};
    let mut out: Vec<culprit_protocol::activity::LockWait<std::convert::Infallible>> = Vec::new();
    for r in rows {
        let session = string(r, "session");
        if out.iter().any(|l| l.session == session) {
            continue;
        }
        out.push(culprit_protocol::activity::LockWait {
            session,
            mode: opt_text(r, "mode"),
            resource: opt_text(r, "locktype"),
            object: opt_text(r, "object"),
            index: None,
            native: None,
        });
    }
    out
}

pub fn deadlocks_sql() -> String {
    format!(
        "SELECT deadlocks, {} AS since, current_setting('log_lock_waits') AS log_lock_waits
           FROM pg_stat_database WHERE datname = current_database()",
        crate::family::iso_seconds("stats_reset")
    )
}

pub fn decode_deadlock_report(row: Option<&impl culprit_protocol::NativeRow>, since_hours: f64) -> DeadlockReport {
    use crate::row_helpers::{number, opt_text};
    let counted = row.and_then(|r| number(r, "deadlocks"));
    let since = row.and_then(|r| opt_text(r, "since"));
    let log_waits = row.and_then(|r| opt_text(r, "log_lock_waits")).is_some_and(|v| v == "on");
    let note = counted_note(counted, since.as_deref(), log_waits);
    report(counted, since, since_hours, note, Some(log_waits))
}

/// The same counter in a saved capture that was read `at` this time. Whether waits are logged is known only from saved
/// settings.
pub fn saved_deadlocks(counters: &NativeCounterSet, log_waits: Option<bool>, at: &str) -> Option<DeadlockReport> {
    let counter = counters.counters.iter().find(|counter| counter.key == DEADLOCKS)?;
    let counted = counter_number(counters, DEADLOCKS)?;
    let since = counter.reset.at().map(str::to_owned);
    let hours = culprit_model::counter_rates::counter_span_seconds(&counter.reset, at).unwrap_or(0.0) / 3600.0;
    let date = since.as_deref().map(|since| culprit_model::format::friendly_date_value(since, at));
    let mut note = vec![counted_since(Some(counted), date), message!("provider.postgres.deadlocks.saved_details")];
    if log_waits == Some(false) {
        note.push(message!("provider.postgres.deadlocks.log_lock_waits"));
    }
    Some(report(Some(counted), since, hours, Message::paragraph(note), log_waits))
}

const DEADLOCKS: &str = "deadlocks";

fn report(
    counted: Option<f64>,
    counted_since: Option<String>,
    since_hours: f64,
    note: Message,
    lock_waits_logged: Option<bool>,
) -> DeadlockReport {
    DeadlockReport {
        scope: counted.map(|_| culprit_model::MeasurementScope::Database),
        deadlocks: Vec::new(),
        source: crate::operational::SESSIONS_SOURCE.into(),
        since_hours,
        counted,
        counted_since,
        note: Some(note.into()),
        recent_only: false,
        lock_waits_logged,
    }
}

/// What the deadlock counter says, where the details are, and (with `log_lock_waits` off) how to log waits too.
pub fn counted_note(counted: Option<f64>, since: Option<&str>, log_waits: bool) -> Message {
    let date = since.map(culprit_model::format::friendly_date_today);
    let mut note = vec![counted_since(counted, date), message!("provider.postgres.deadlocks.details")];
    if !log_waits {
        note.push(message!("provider.postgres.deadlocks.log_lock_waits"));
    }
    Message::paragraph(note)
}

fn counted_since(counted: Option<f64>, date: Option<MessageValue>) -> Message {
    let count = |n: f64| culprit_model::format::digits(format!("{n:.0}"));
    match (counted, date) {
        (Some(n), None) => message!("provider.postgres.deadlocks.counted", n = n, count = count(n)),
        (Some(n), Some(date)) => {
            message!("provider.postgres.deadlocks.counted_since", n = n, count = count(n), date = date)
        }
        (None, None) => message!("provider.postgres.deadlocks.not_counted"),
        (None, Some(date)) => message!("provider.postgres.deadlocks.not_counted_since", date = date),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{
        MeasurementScope, ResetMarker,
        identity::NativeIdentity,
        native_counters::{CounterNature, CounterUnit, NativeCounterSample},
    };

    fn saved_counters(deadlocks: Option<u64>, reset: ResetMarker) -> NativeCounterSet {
        let source = crate::operational::SESSIONS_SOURCE;
        let counter = |name, value| NativeCounterSample {
            nature: CounterNature::Cumulative,
            reset: reset.clone(),
            ..NativeCounterSample::gauge(name, value, CounterUnit::Count, MeasurementScope::Database, source, name)
        };
        NativeCounterSet {
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
            identity: NativeIdentity::new(source),
            scope: MeasurementScope::Database,
            counters: deadlocks.map(|count| counter("deadlocks", count)).into_iter().collect(),
            properties: Default::default(),
        }
    }

    #[test]
    fn a_saved_counter_says_since_when_it_counts_and_that_it_names_no_statement() {
        let at = "2024-10-03T00:00:00Z";
        let since = || ResetMarker::At("2024-10-01T00:00:00Z".into());
        let found = saved_deadlocks(&saved_counters(Some(3), since()), Some(true), at).unwrap();
        assert_eq!((found.counted, found.since_hours), (Some(3.0), 48.0));
        assert_eq!(found.counted_since.as_deref(), Some("2024-10-01T00:00:00Z"));
        assert_eq!((found.scope, found.lock_waits_logged), (Some(MeasurementScope::Database), Some(true)));
        assert_eq!(
            found.note.unwrap().text(),
            "PostgreSQL counted 3 deadlocks in this database since statistics were reset on Oct 1. The counter \
             names no statement. PostgreSQL writes who waited for whom, and the statements, only to its server log. A \
             collector that picks up this log saves each lock cycle with the errors of the server."
        );

        let advice = "Turning on log_lock_waits also logs any lock wait longer than deadlock_timeout.";
        for (log_waits, advised) in [(Some(false), true), (Some(true), false), (None, false)] {
            let found = saved_deadlocks(&saved_counters(Some(3), ResetMarker::Unknown), log_waits, at).unwrap();
            assert_eq!((found.counted_since, found.since_hours), (None, 0.0));
            assert_eq!(found.lock_waits_logged, log_waits);
            assert_eq!(found.note.unwrap().text().ends_with(advice), advised, "{log_waits:?}");
        }
        assert!(saved_deadlocks(&saved_counters(None, since()), None, at).is_none());
    }

    // What the counter's note says, word for word.
    #[test]
    fn the_counter_note_in_english() {
        let details = "It writes the details (who waited for whom, and the statements) only to the server log, which \
                       SQL can't read: paste those log lines here to have them explained.";
        let log = "Turning on log_lock_waits also logs any lock wait longer than deadlock_timeout.";
        assert_eq!(
            counted_note(Some(3.0), None, true).render(),
            format!("PostgreSQL counted 3 deadlocks in this database. {details}")
        );
        assert_eq!(
            counted_note(Some(1.0), Some("2024-10-01T00:00:00Z"), false).render(),
            format!(
                "PostgreSQL counted 1 deadlock in this database since statistics were reset on Oct 1, 2024. {details} {log}"
            )
        );
        assert_eq!(
            counted_note(Some(0.0), Some("2024-10-01T00:00:00Z"), true).render(),
            format!(
                "PostgreSQL counted 0 deadlocks in this database since statistics were reset on Oct 1, 2024. {details}"
            )
        );
        assert_eq!(
            counted_note(None, None, false).render(),
            format!("PostgreSQL counted no deadlocks in this database. {details} {log}")
        );
        assert_eq!(
            counted_note(None, Some("2024-10-01T00:00:00Z"), true).render(),
            format!(
                "PostgreSQL counted no deadlocks in this database since statistics were reset on Oct 1, 2024. {details}"
            )
        );
    }
}
