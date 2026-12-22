//! Operator projection of the native asynchronous channel.
use culprit_model::{
    format,
    native_counters::NativeCounterSet,
    resources::{Replica, ReplicaCondition, ReplicaRole},
    t,
};

pub(super) fn project_channel(row: &NativeCounterSet) -> Option<Replica> {
    replica(ChannelRow::from(row))
}

/// A fixed name for error codes a statement commonly fails with. The server's message can carry row values, so it is
/// never kept.
fn error_name(code: u32) -> Option<String> {
    Some(match code {
        1205 => t!("provider.mysql.error_name.lock_wait_timeout"),
        1213 => t!("provider.mysql.error_name.deadlock"),
        3024 => t!("provider.mysql.error_name.max_execution_time"),
        1969 => t!("provider.mysql.error_name.max_statement_time"),
        1317 => t!("provider.mysql.error_name.query_interrupted"),
        3572 => t!("provider.mysql.error_name.nowait"),
        1062 => t!("provider.mysql.error_name.duplicate_key"),
        1451 => t!("provider.mysql.error_name.row_referenced"),
        1452 => t!("provider.mysql.error_name.no_parent_row"),
        1048 => t!("provider.mysql.error_name.column_not_null"),
        1406 => t!("provider.mysql.error_name.data_too_long"),
        1264 | 1690 => t!("provider.mysql.error_name.out_of_range"),
        1292 | 1366 => t!("provider.mysql.error_name.incorrect_value"),
        1064 => t!("provider.mysql.error_name.syntax_error"),
        1054 => t!("provider.mysql.error_name.unknown_column"),
        1146 => t!("provider.mysql.error_name.no_such_table"),
        1114 => t!("provider.mysql.error_name.table_full"),
        1206 => t!("provider.mysql.error_name.lock_table_full"),
        _ => return None,
    })
}

/// An error as a statement's costs and a replica name it: its code first, then its name. Checks read the code at the
/// start, so it stays first in every language.
pub fn error_label(code: u32) -> String {
    match error_name(code) {
        Some(name) => format!("{code} {name}"),
        None => t!("provider.mysql.error_name.unnamed", code = format::digits(code.to_string())),
    }
}

#[derive(Default)]
struct ChannelRow {
    channel: Option<String>,
    source: String,
    io: String,
    sql: String,
    io_errno: Option<f64>,
    sql_errno: Option<f64>,
    behind: Option<f64>,
    /// SQL_Delay: seconds the replica waits on purpose before applying (CHANGE REPLICATION SOURCE TO SOURCE_DELAY).
    delay: Option<f64>,
}

impl From<&NativeCounterSet> for ChannelRow {
    fn from(r: &NativeCounterSet) -> ChannelRow {
        let property = |key: &str| r.properties.get(key).cloned();
        let number = |key: &str| {
            r.counters
                .iter()
                .find(|counter| counter.key == key)
                .and_then(|counter| counter.value.integer())
                .map(|value| value as f64)
        };
        ChannelRow {
            channel: property("channel").filter(|c| !c.is_empty()),
            source: property("source_host").unwrap_or_default(),
            io: property("io_running").unwrap_or_default(),
            sql: property("sql_running").unwrap_or_default(),
            io_errno: number("io-error-code").filter(|n| *n > 0.0),
            sql_errno: number("sql-error-code").filter(|n| *n > 0.0),
            behind: number("lag-seconds"),
            delay: number("configured-delay").filter(|d| *d > 0.0),
        }
    }
}

/// A channel as replica-lag reads it. Group Replication's own channels (group_replication_applier, …_recovery) are
/// left out: they sit idle by design and the group reports its members elsewhere. A stopped thread and a
/// historical error code remain separate point facts; neither establishes stop intent or promotion.
fn replica(r: ChannelRow) -> Option<Replica> {
    if r.channel.as_deref().is_some_and(|c| c.to_ascii_lowercase().starts_with("group_replication_")) {
        return None;
    }
    let error = r.sql_errno.or(r.io_errno);
    // How it stands is a fact replica-lag decides on and the catalog words; the I/O thread's own value is the engine's.
    // The name stays one string in every language: it is the finding's id.
    let (condition, state) = match (r.io.to_ascii_lowercase().as_str(), r.sql.to_ascii_lowercase().as_str()) {
        ("yes", "yes") => (ReplicaCondition::Replicating, None),
        ("no" | "connecting", "yes") => (ReplicaCondition::ReceivingStopped, Some(r.io.clone())),
        ("yes" | "connecting", "no") => (ReplicaCondition::ApplyingStopped, None),
        ("no", "no") if error.is_some() => (ReplicaCondition::Stopped, None),
        ("no", "no") => (ReplicaCondition::ThreadsStopped, None),
        _ => (ReplicaCondition::Reported, None),
    };
    Some(Replica {
        condition,
        state,
        // Seconds_Behind_Source counts the configured delay too: only what is beyond it is lag.
        lag_seconds: r.behind.map(|s| (s - r.delay.unwrap_or(0.0)).max(0.0)),
        delay_seconds: r.delay,
        error: error.map(|n| error_label(n as u32)),
        ..Replica::new(
            match r.channel {
                Some(c) => format!("{c} (from {})", r.source),
                None => format!("from {}", r.source),
            },
            ReplicaRole::ThisServer,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::super::needs_replica_privilege;
    use super::*;

    fn channel(io: &str, sql: &str) -> ChannelRow {
        ChannelRow { source: "10.0.0.5".into(), io: io.into(), sql: sql.into(), ..Default::default() }
    }

    // SOURCE_DELAY = 3600 keeps the replica an hour behind on purpose: only what is beyond it is lag.
    #[test]
    fn a_delayed_replica_counts_only_the_lag_beyond_its_delay() {
        let r = replica(ChannelRow { behind: Some(3_630.0), delay: Some(3_600.0), ..channel("Yes", "Yes") }).unwrap();
        assert_eq!((r.lag_seconds, r.delay_seconds), (Some(30.0), Some(3_600.0)));
    }

    #[test]
    fn stopped_threads_do_not_establish_manual_stop_promotion_or_application_failure() {
        let stopped = replica(channel("No", "No")).unwrap();
        assert_eq!(stopped.condition, ReplicaCondition::ThreadsStopped);
        assert!(!stopped.condition.is_stopped());
        assert_eq!(stopped.state_words().as_deref(), Some("stopped"));
        assert!(stopped.error.is_none());
        let failed = replica(ChannelRow { sql_errno: Some(1062.0), ..channel("No", "No") }).unwrap();
        assert_eq!(
            (failed.condition, failed.error.as_deref()),
            (ReplicaCondition::Stopped, Some("1062 duplicate key"))
        );
        assert_eq!(failed.state_words().as_deref(), Some("stopped"));
        // The I/O thread's own value is the engine's word, kept as it is.
        let receiving = replica(channel("Connecting", "Yes")).unwrap();
        assert_eq!(
            (receiving.condition, receiving.state.as_deref()),
            (ReplicaCondition::ReceivingStopped, Some("Connecting"))
        );
        assert_eq!(receiving.state_words().as_deref(), Some("receiving stopped (I/O thread: Connecting)"));
        // What it decides on holds in another language: the condition is a fact, not its words.
        culprit_model::i18n::scope("fr", || {
            let stopped = replica(channel("No", "No")).unwrap();
            assert_eq!(stopped.condition, ReplicaCondition::ThreadsStopped);
        });
        // Group Replication's own channels idle by design.
        let gr = ChannelRow { channel: Some("group_replication_recovery".into()), ..channel("No", "No") };
        assert!(replica(gr).is_none());
        for (io, sql) in [("", ""), ("No", ""), ("", "No"), ("Unknown", "No")] {
            assert_eq!(replica(channel(io, sql)).unwrap().condition, ReplicaCondition::Reported);
        }
    }

    #[test]
    fn error_codes_have_fixed_names() {
        assert_eq!(error_name(1205).as_deref(), Some("lock wait timeout"));
        assert_eq!(error_name(1969).as_deref(), Some("statement timeout (max_statement_time)"));
        assert_eq!(error_name(4242), None);
    }

    // Native error-code labels stay word for word when connection outcomes move to their shared view.
    #[test]
    fn native_error_codes_say_what_they_are_in_english() {
        let names: Vec<(u32, String)> =
            [1205, 1213, 3024, 1969, 1317, 3572, 1062, 1451, 1452, 1048, 1406, 1264, 1690, 1292, 1366, 1064, 1054]
                .into_iter()
                .chain([1146, 1114, 1206, 4242])
                .map(|code| (code, error_label(code)))
                .collect();
        assert_eq!(
            names,
            [
                (1205, "1205 lock wait timeout".to_string()),
                (1213, "1213 deadlock".into()),
                (3024, "3024 statement timeout (max_execution_time)".into()),
                (1969, "1969 statement timeout (max_statement_time)".into()),
                (1317, "1317 query interrupted".into()),
                (3572, "3572 lock not available (NOWAIT)".into()),
                (1062, "1062 duplicate key".into()),
                (1451, "1451 row is referenced by a foreign key".into()),
                (1452, "1452 foreign key has no parent row".into()),
                (1048, "1048 column cannot be null".into()),
                (1406, "1406 data too long".into()),
                (1264, "1264 value out of range".into()),
                (1690, "1690 value out of range".into()),
                (1292, "1292 incorrect value".into()),
                (1366, "1366 incorrect value".into()),
                (1064, "1064 syntax error".into()),
                (1054, "1054 unknown column".into()),
                (1146, "1146 table doesn't exist".into()),
                (1114, "1114 table is full".into()),
                (1206, "1206 lock table full".into()),
                (4242, "error 4242".into()),
            ]
        );
        assert_eq!(
            replica(ChannelRow { io_errno: Some(2003.0), ..channel("No", "Yes") }).unwrap().error.as_deref(),
            Some("error 2003")
        );
        assert_eq!(
            needs_replica_privilege("Access denied.", true, "10.11.6-MariaDB"),
            "Access denied. Reading replica status needs the REPLICA MONITOR privilege; it only matters if this server \
             is a replica."
        );
        assert_eq!(
            needs_replica_privilege("Access denied.", true, "10.5.4-MariaDB"),
            "Access denied. Reading replica status needs the REPLICATION SLAVE ADMIN privilege; it only matters if \
             this server is a replica."
        );
        assert_eq!(
            needs_replica_privilege("Access denied.", false, "8.4.3"),
            "Access denied. Reading replica status needs the REPLICATION CLIENT privilege; it only matters if this \
             server is a replica."
        );
    }
}
